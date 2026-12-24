import XCTest
import Foundation
@testable import LimenCore

final class PacketCaptureAndDissectorTests: XCTestCase {
    // MARK: - Frame Builders

    private func buildEthernetFrame(dst: [UInt8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                                    src: [UInt8] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
                                    etherType: UInt16,
                                    payload: [UInt8]) -> [UInt8] {
        dst + src + [UInt8(etherType >> 8), UInt8(etherType & 0xFF)] + payload
    }

    private func buildIPv4(proto: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> [UInt8] {
        let total = UInt16(20 + payload.count)
        return [
            0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF),
            0x12, 0x34, 0x40, 0x00, 64, proto, 0x00, 0x00,
        ] + src + dst + payload
    }

    private func buildIPv6(nextHeader: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> [UInt8] {
        let plen = UInt16(payload.count)
        return [
            0x60, 0x00, 0x00, 0x00,
            UInt8(plen >> 8), UInt8(plen & 0xFF),
            nextHeader, 64,
        ] + src + dst + payload
    }

    private func buildTCP(srcPort: UInt16, dstPort: UInt16, flags: UInt8, options: [UInt8] = [], payload: [UInt8] = []) -> [UInt8] {
        var opts = options
        while opts.count % 4 != 0 { opts.append(0x01) } // NOP padding
        let hdrLen = 20 + opts.count
        let dataOffByte = UInt8((hdrLen / 4) << 4)
        return [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
            UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x02,
            dataOffByte, flags, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00,
        ] + opts + payload
    }

    private func buildUDP(srcPort: UInt16, dstPort: UInt16, payload: [UInt8]) -> [UInt8] {
        let len = UInt16(8 + payload.count)
        return [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
            UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            UInt8(len >> 8), UInt8(len & 0xFF),
            0x00, 0x00,
        ] + payload
    }

    private func buildTLSClientHello(sni: String, alpn: String) -> [UInt8] {
        let sniBytes = Array(sni.utf8)
        let sniNameEntry: [UInt8] = [0x00, UInt8(sniBytes.count >> 8), UInt8(sniBytes.count & 0xFF)] + sniBytes
        let sniBody: [UInt8] = [UInt8(sniNameEntry.count >> 8), UInt8(sniNameEntry.count & 0xFF)] + sniNameEntry
        let sniExt: [UInt8] = [0x00, 0x00, UInt8(sniBody.count >> 8), UInt8(sniBody.count & 0xFF)] + sniBody

        let alpnBytes = Array(alpn.utf8)
        let alpnEntry: [UInt8] = [UInt8(alpnBytes.count)] + alpnBytes
        let alpnBody: [UInt8] = [UInt8(alpnEntry.count >> 8), UInt8(alpnEntry.count & 0xFF)] + alpnEntry
        let alpnExt: [UInt8] = [0x00, 0x10, UInt8(alpnBody.count >> 8), UInt8(alpnBody.count & 0xFF)] + alpnBody

        // supported_versions: TLS 1.3 (0x0304)
        let svExt: [UInt8] = [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]

        let exts = sniExt + alpnExt + svExt
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 0xAA, count: 32)
        body += [0x00] // session_id len
        body += [0x00, 0x02, 0x13, 0x01] // cipher suite TLS_AES_128_GCM_SHA256
        body += [0x01, 0x00] // compression null
        body += [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)] + exts

        let hsLen = body.count
        let handshake: [UInt8] = [0x01, UInt8((hsLen >> 16) & 0xFF), UInt8((hsLen >> 8) & 0xFF), UInt8(hsLen & 0xFF)] + body
        let recLen = handshake.count
        return [0x16, 0x03, 0x01, UInt8(recLen >> 8), UInt8(recLen & 0xFF)] + handshake
    }

    // MARK: - Tests

    func testLibpcapBridgeDiscoveryAndOfflineBPFFilter() throws {
        XCTAssertTrue(LibpcapBridge.isAvailable)
        XCTAssertNotNil(LibpcapBridge.versionString)

        let devs = try LibpcapBridge.listDevices()
        XCTAssertFalse(devs.isEmpty)
        XCTAssertTrue(devs.contains(where: { $0.isLoopback || $0.name == "lo" || $0.name == "lo0" }))

        let bpf = try LibpcapBridge.compileOfflineFilter(expression: "tcp and port 443", linkType: DataLinkType.ethernet.rawValue)
        let pkt443 = Data(buildEthernetFrame(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [1, 1, 1, 1], payload: buildTCP(srcPort: 50000, dstPort: 443, flags: 0x02))))
        let pkt80 = Data(buildEthernetFrame(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [1, 1, 1, 1], payload: buildTCP(srcPort: 50000, dstPort: 80, flags: 0x02))))

        XCTAssertTrue(bpf.matches(bytes: pkt443, timestamp: Date(), wireLength: pkt443.count))
        XCTAssertFalse(bpf.matches(bytes: pkt80, timestamp: Date(), wireLength: pkt80.count))

        XCTAssertThrowsError(try LibpcapBridge.compileOfflineFilter(expression: "not a valid bpf (((", linkType: DataLinkType.ethernet.rawValue)) { err in
            if case PacketCaptureError.invalidBPFFilter = err {
                return
            }
            XCTFail("Expected invalidBPFFilter, got \(err)")
        }
    }

    func testDissectARPAndVLANIPv4TCPHTTPWithRedaction() {
        let arpPayload: [UInt8] = [
            0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 192, 168, 0, 2,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 192, 168, 0, 1,
        ]
        let arpFrame = buildEthernetFrame(etherType: 0x0806, payload: arpPayload)
        let arpDis = PacketDissector.dissect(RawCapturedPacket(number: 1, timestamp: Date(), linkType: 1, bytes: Data(arpFrame)))
        XCTAssertEqual(arpDis.topProtocol, "ARP")
        XCTAssertEqual(arpDis.info, "Who has 192.168.0.1? Tell 192.168.0.2")

        let httpReq = "GET /api/v1/status HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer super-secret-token\r\nCookie: sid=xyz123\r\n\r\n"
        // TCP options: MSS=1460, WS=128 (shift=7), SACK_PERM
        let tcpOpts: [UInt8] = [0x02, 0x04, 0x05, 0xB4, 0x03, 0x03, 0x07, 0x04, 0x02]
        let tcp = buildTCP(srcPort: 51234, dstPort: 80, flags: 0x18, options: tcpOpts, payload: Array(httpReq.utf8))
        let ip = buildIPv4(proto: 6, src: [10, 0, 0, 5], dst: [93, 184, 216, 34], payload: tcp)
        let vlanHeader: [UInt8] = [0x00, 0x2A, 0x08, 0x00] // VLAN ID 42 -> IPv4
        let vlanFrame = buildEthernetFrame(etherType: 0x8100, payload: vlanHeader + ip)

        let dis = PacketDissector.dissect(RawCapturedPacket(number: 2, timestamp: Date(), linkType: 1, bytes: Data(vlanFrame)))
        XCTAssertEqual(dis.topProtocol, "HTTP")
        XCTAssertTrue(dis.layers.contains(where: { $0.protocolId == "vlan" && $0.fields.contains(where: { $0.key == "vlan.id" && $0.value == "42" }) }))
        let tcpLayer = dis.layers.first(where: { $0.protocolId == "tcp" })
        XCTAssertTrue(tcpLayer?.fields.first(where: { $0.key == "tcp.options" })?.value.contains("MSS=1460") ?? false)

        let httpLayer = dis.layers.first(where: { $0.protocolId == "http" })
        XCTAssertEqual(httpLayer?.fields.first(where: { $0.key == "http.header.authorization" })?.value, "<redacted>")
        XCTAssertEqual(httpLayer?.fields.first(where: { $0.key == "http.header.cookie" })?.value, "<redacted>")
        XCTAssertEqual(httpLayer?.fields.first(where: { $0.key == "http.header.host" })?.value, "example.com")
        XCTAssertFalse(httpLayer?.fields.contains(where: { $0.value.contains("super-secret-token") }) ?? true)
    }

    func testDissectIPv6UDPDNSCompressionAndTLSClientHelloSNI() {
        // DNS response for "example.com" with compressed pointer 0xC00C in answer -> 93.184.216.34
        let dnsPayload: [UInt8] = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, 0x00, 0x01,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
            93, 184, 216, 34,
        ]
        let v6Src: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        let v6Dst: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dnsFrame = buildEthernetFrame(etherType: 0x86DD, payload: buildIPv6(nextHeader: 17, src: v6Src, dst: v6Dst, payload: buildUDP(srcPort: 53, dstPort: 54321, payload: dnsPayload)))
        let dnsDis = PacketDissector.dissect(RawCapturedPacket(number: 1, timestamp: Date(), linkType: 1, bytes: Data(dnsFrame)))
        XCTAssertEqual(dnsDis.topProtocol, "DNS")
        XCTAssertEqual(dnsDis.source, "2001:db8::1")
        XCTAssertEqual(dnsDis.destination, "2001:db8::2")
        XCTAssertTrue(dnsDis.info.contains("93.184.216.34"))

        // DNS compression pointer self-loop safety check (must not hang or crash)
        let badDNS: [UInt8] = [
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
        ]
        let badFrame = buildEthernetFrame(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [10, 0, 0, 1], dst: [8, 8, 8, 8], payload: buildUDP(srcPort: 50000, dstPort: 53, payload: badDNS)))
        _ = PacketDissector.dissect(RawCapturedPacket(number: 2, timestamp: Date(), linkType: 1, bytes: Data(badFrame)))

        // TLS 1.3 ClientHello with SNI & ALPN
        let tlsBytes = buildTLSClientHello(sni: "github.com", alpn: "h2")
        let tlsFrame = buildEthernetFrame(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [192, 168, 1, 5], dst: [140, 82, 112, 4], payload: buildTCP(srcPort: 55555, dstPort: 443, flags: 0x18, payload: tlsBytes)))
        let tlsDis = PacketDissector.dissect(RawCapturedPacket(number: 3, timestamp: Date(), linkType: 1, bytes: Data(tlsFrame)))
        XCTAssertEqual(tlsDis.topProtocol, "TLS")
        XCTAssertTrue(tlsDis.info.contains("TLS 1.3"))
        XCTAssertTrue(tlsDis.info.contains("SNI=github.com"))
        XCTAssertTrue(tlsDis.info.contains("ALPN=h2"))
    }

    func testPCAPWriteReadFilterAndPCAPNGRead() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("limen_pkt_\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let pcapURL = tmpDir.appendingPathComponent("test.pcap")
        let filteredURL = tmpDir.appendingPathComponent("filtered.pcap")
        let writer = try PCAPWriter(url: pcapURL, linkType: 1)

        let p1 = Data(buildEthernetFrame(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [1, 1, 1, 1], payload: buildTCP(srcPort: 40000, dstPort: 443, flags: 0x02))))
        let p2 = Data(buildEthernetFrame(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [10, 0, 0, 2], dst: [8, 8, 8, 8], payload: buildUDP(srcPort: 40001, dstPort: 53, payload: [0x01, 0x02, 0x03, 0x04]))))
        try writer.writePacket(timestamp: Date(timeIntervalSince1970: 1_700_000_000.1), bytes: p1, wireLength: p1.count)
        try writer.writePacket(timestamp: Date(timeIntervalSince1970: 1_700_000_000.6), bytes: p2, wireLength: p2.count)
        writer.close()

        let service = PacketCaptureService()
        let all = try service.readCaptureFile(url: pcapURL)
        XCTAssertEqual(all.count, 2)
        XCTAssertEqual(all[0].topProtocol, "TCP")
        XCTAssertEqual(all[1].relativeSeconds, 0.5, accuracy: 0.001)

        let filtered = try service.readCaptureFile(url: pcapURL, bpfFilter: "tcp port 443", writeFilteredTo: filteredURL)
        XCTAssertEqual(filtered.count, 1)
        XCTAssertEqual(filtered[0].destinationPort, 443)

        let reRead = try service.readCaptureFile(url: filteredURL)
        XCTAssertEqual(reRead.count, 1)

        // Build minimal little-endian PCAPNG (SHB + IDB + EPB)
        func le16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
        func le32(_ v: UInt32) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)] }

        var shb: [UInt8] = le32(0x0a0d_0d0a) + le32(28) + le32(0x1a2b_3c4d) + le16(1) + le16(0)
        shb += [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] + le32(28)

        let idb: [UInt8] = le32(1) + le32(20) + le16(1) + le16(0) + le32(65535) + le32(20)

        let paddedP1 = Array(p1) + [UInt8](repeating: 0, count: (4 - (p1.count % 4)) % 4)
        let epbLen = UInt32(32 + paddedP1.count)
        let tsMicros: UInt64 = 1_700_000_000_000_000
        let epb: [UInt8] = le32(6) + le32(epbLen) + le32(0)
            + le32(UInt32(tsMicros >> 32)) + le32(UInt32(tsMicros & 0xFFFF_FFFF))
            + le32(UInt32(p1.count)) + le32(UInt32(p1.count))
            + paddedP1 + le32(epbLen)

        let ngURL = tmpDir.appendingPathComponent("test.pcapng")
        try Data(shb + idb + epb).write(to: ngURL)
        let ngRead = try PCAPFileReader.read(url: ngURL)
        XCTAssertEqual(ngRead.linkType, 1)
        XCTAssertEqual(ngRead.packets.count, 1)
        XCTAssertEqual(PacketDissector.dissect(ngRead.packets[0]).destinationPort, 443)
    }

    func testHexDumpFormatterLayout() {
        let data = Data("Hello, Wireshark!".utf8)
        let dump = HexDumpFormatter.format(data)
        let lines = dump.split(separator: "\n")
        XCTAssertEqual(lines.count, 2)
        XCTAssertTrue(lines[0].hasPrefix("0000  48 65 6c 6c 6f 2c 20 57  69 72 65 73 68 61 72 6b   Hello, Wireshark"))
        XCTAssertTrue(lines[1].hasPrefix("0010  21"))
    }

    func testParseClassicPCAPGlobalHeaderVariants() {
        func makeHeader(magic: [UInt8], linkType: UInt32, littleEndian: Bool) -> Data {
            var bytes = magic + [UInt8](repeating: 0, count: 16)
            var lt = littleEndian ? linkType.littleEndian : linkType.bigEndian
            withUnsafeBytes(of: &lt) { bytes.append(contentsOf: $0) }
            return Data(bytes)
        }

        let leMicro = PCAPFileReader.parseClassicPCAPGlobalHeader(makeHeader(magic: [0xd4, 0xc3, 0xb2, 0xa1], linkType: 1, littleEndian: true))
        XCTAssertEqual(leMicro?.littleEndian, true)
        XCTAssertEqual(leMicro?.isNanosecond, false)
        XCTAssertEqual(leMicro?.linkType, 1)

        let beMicro = PCAPFileReader.parseClassicPCAPGlobalHeader(makeHeader(magic: [0xa1, 0xb2, 0xc3, 0xd4], linkType: 101, littleEndian: false))
        XCTAssertEqual(beMicro?.littleEndian, false)
        XCTAssertEqual(beMicro?.isNanosecond, false)
        XCTAssertEqual(beMicro?.linkType, 101)

        let leNano = PCAPFileReader.parseClassicPCAPGlobalHeader(makeHeader(magic: [0x4d, 0x3c, 0xb2, 0xa1], linkType: 149, littleEndian: true))
        XCTAssertEqual(leNano?.littleEndian, true)
        XCTAssertEqual(leNano?.isNanosecond, true)
        XCTAssertEqual(leNano?.linkType, 149)

        let beNano = PCAPFileReader.parseClassicPCAPGlobalHeader(makeHeader(magic: [0xa1, 0xb2, 0x3c, 0x4d], linkType: 0, littleEndian: false))
        XCTAssertEqual(beNano?.littleEndian, false)
        XCTAssertEqual(beNano?.isNanosecond, true)
        XCTAssertEqual(beNano?.linkType, 0)

        // Truncated and invalid headers must return nil.
        XCTAssertNil(PCAPFileReader.parseClassicPCAPGlobalHeader(Data([0xd4, 0xc3, 0xb2, 0xa1])))
        XCTAssertNil(PCAPFileReader.parseClassicPCAPGlobalHeader(makeHeader(magic: [0xde, 0xad, 0xbe, 0xef], linkType: 1, littleEndian: true)))
    }
}
