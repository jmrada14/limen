import XCTest
import Foundation
@testable import LimenCore
@testable import LimenCLICore

final class WiresharkSuiteTests: XCTestCase {
    // MARK: - Synthetic Frame Builders

    private func buildEth(
        dst: [UInt8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        src: [UInt8] = [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
        etherType: UInt16,
        payload: [UInt8]
    ) -> [UInt8] {
        dst + src + [UInt8(etherType >> 8), UInt8(etherType & 0xFF)] + payload
    }

    private func buildIPv4(proto: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> [UInt8] {
        let total = UInt16(20 + payload.count)
        return [
            0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF),
            0x12, 0x34, 0x40, 0x00, 64, proto, 0x00, 0x00,
        ] + src + dst + payload
    }

    private func buildTCP(
        srcPort: UInt16,
        dstPort: UInt16,
        seq: UInt32 = 1000,
        ack: UInt32 = 2000,
        flags: UInt8 = 0x18,
        window: UInt16 = 65535,
        payload: [UInt8] = []
    ) -> [UInt8] {
        [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
            UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
            UInt8((ack >> 24) & 0xFF), UInt8((ack >> 16) & 0xFF), UInt8((ack >> 8) & 0xFF), UInt8(ack & 0xFF),
            0x50, flags,
            UInt8(window >> 8), UInt8(window & 0xFF),
            0x00, 0x00, 0x00, 0x00,
        ] + payload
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

    private func buildDNS(id: UInt16, flags: UInt16, name: String, qtype: UInt16 = 1, answerIP: [UInt8]? = nil) -> [UInt8] {
        var encodedName: [UInt8] = []
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            encodedName.append(UInt8(bytes.count))
            encodedName.append(contentsOf: bytes)
        }
        encodedName.append(0x00)
        let ancount: UInt16 = answerIP != nil ? 1 : 0
        var out: [UInt8] = [
            UInt8(id >> 8), UInt8(id & 0xFF),
            UInt8(flags >> 8), UInt8(flags & 0xFF),
            0x00, 0x01,
            UInt8(ancount >> 8), UInt8(ancount & 0xFF),
            0x00, 0x00, 0x00, 0x00,
        ]
        out += encodedName
        out += [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01]
        if let ip = answerIP {
            out += [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04] + ip
        }
        return out
    }

    private func buildTLSClientHello(sni: String, alpn: String = "h2") -> [UInt8] {
        let sniBytes = Array(sni.utf8)
        let sniName: [UInt8] = [0x00, UInt8(sniBytes.count >> 8), UInt8(sniBytes.count & 0xFF)] + sniBytes
        let sniBody: [UInt8] = [UInt8(sniName.count >> 8), UInt8(sniName.count & 0xFF)] + sniName
        let sniExt: [UInt8] = [0x00, 0x00, UInt8(sniBody.count >> 8), UInt8(sniBody.count & 0xFF)] + sniBody

        let alpnBytes = Array(alpn.utf8)
        let alpnEntry: [UInt8] = [UInt8(alpnBytes.count)] + alpnBytes
        let alpnBody: [UInt8] = [UInt8(alpnEntry.count >> 8), UInt8(alpnEntry.count & 0xFF)] + alpnEntry
        let alpnExt: [UInt8] = [0x00, 0x10, UInt8(alpnBody.count >> 8), UInt8(alpnBody.count & 0xFF)] + alpnBody

        let svExt: [UInt8] = [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]
        let exts = sniExt + alpnExt + svExt
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 0x11, count: 32)
        body += [0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]
        body += [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)] + exts
        let hsLen = body.count
        let hs: [UInt8] = [0x01, UInt8((hsLen >> 16) & 0xFF), UInt8((hsLen >> 8) & 0xFF), UInt8(hsLen & 0xFF)] + body
        let recLen = hs.count
        return [0x16, 0x03, 0x01, UInt8(recLen >> 8), UInt8(recLen & 0xFF)] + hs
    }

    private func buildARP(senderMAC: [UInt8], senderIP: [UInt8], targetIP: [UInt8], op: UInt16 = 2) -> [UInt8] {
        [0x00, 0x01, 0x08, 0x00, 6, 4, UInt8(op >> 8), UInt8(op & 0xFF)]
            + senderMAC + senderIP
            + [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] + targetIP
    }

    private func makeRaw(number: Int, rel: Double, linkType: Int32 = 1, bytes: [UInt8]) -> RawCapturedPacket {
        RawCapturedPacket(
            number: number,
            timestamp: Date(timeIntervalSince1970: 1_700_000_000 + rel),
            relativeSeconds: rel,
            linkType: linkType,
            bytes: Data(bytes)
        )
    }

    // MARK: - 1. Hardware Profile, Parallel Batch, SIMD16 & macOS DLT_PKTAP

    func testHardwareProfileParallelDissectionSIMDAndMacOSPKTAP() {
        let hw = PacketParallelEngine.hardwareProfile
        XCTAssertGreaterThanOrEqual(hw.performanceCores, 1)
        XCTAssertGreaterThanOrEqual(hw.cacheLineBytes, 32)
        XCTAssertTrue([4 * 1024 * 1024, 16 * 1024 * 1024].contains(hw.recommendedPcapBufferBytes))

        // Parallel batch dissection (600 frames triggers concurrentPerform when P-cores > 1)
        var batch: [RawCapturedPacket] = []
        batch.reserveCapacity(600)
        for i in 1...600 {
            let port = UInt16(10000 + (i % 5000))
            let frame = buildEth(
                etherType: 0x0800,
                payload: buildIPv4(proto: 6, src: [10, 0, 0, 1], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: port, dstPort: 443, seq: UInt32(i)))
            )
            batch.append(makeRaw(number: i, rel: Double(i) * 0.001, bytes: frame))
        }
        let dissected = PacketParallelEngine.dissectBatch(batch)
        XCTAssertEqual(dissected.count, 600)
        for i in 0..<600 {
            XCTAssertEqual(dissected[i].number, i + 1)
            XCTAssertEqual(dissected[i].sourcePort, UInt16(10000 + ((i + 1) % 5000)))
        }

        // SIMD16 boundary crossing (match straddling offset 14..21)
        let prefix = Array(repeating: UInt8(0x2E), count: 14)
        let haystack = Data(prefix + Array("ApiToken-XYZ".utf8) + Array(repeating: UInt8(0x2E), count: 20))
        XCTAssertTrue(PacketParallelEngine.simdContains(haystack: haystack, needle: Array("APITOKEN-xyz".utf8), caseInsensitiveASCII: true))
        XCTAssertFalse(PacketParallelEngine.simdContains(haystack: haystack, needle: Array("APITOKEN-xyz".utf8), caseInsensitiveASCII: false))
        XCTAssertTrue(PacketParallelEngine.simdContains(haystack: haystack, needle: Array("ApiToken-XYZ".utf8), caseInsensitiveASCII: false))
        XCTAssertFalse(PacketParallelEngine.simdContains(haystack: haystack, needle: Array("Missing".utf8), caseInsensitiveASCII: true))

        // macOS XNU DLT_PKTAP (149) v1 header dissection (xnu/bsd/net/pktap.h layout)
        var pktap: [UInt8] = Array(repeating: 0, count: 108)
        // pth_length @0 = 108 (LE)
        let hdrLen: UInt32 = 108
        pktap[0] = UInt8(hdrLen & 0xFF); pktap[1] = UInt8((hdrLen >> 8) & 0xFF)
        // pth_dlt @8 = 1 (EN10MB)
        pktap[8] = 1
        // pth_ifname @12 = "en0"
        let ifname = Array("en0".utf8)
        pktap.replaceSubrange(12..<(12 + ifname.count), with: ifname)
        // pth_flags @36 = PTH_FLAG_DIR_OUT (0x2) | PTH_FLAG_REXMIT (0x8000)
        pktap[36] = 0x02; pktap[37] = 0x80
        // pth_pid @52 = 4242 (LE)
        pktap[52] = 0x92; pktap[53] = 0x10; pktap[54] = 0x00; pktap[55] = 0x00
        // pth_comm @56 = "curl"
        let comm = Array("curl".utf8)
        pktap.replaceSubrange(56..<(56 + comm.count), with: comm)

        let innerFrame = buildEth(
            etherType: 0x0800,
            payload: buildIPv4(proto: 17, src: [192, 168, 1, 10], dst: [1, 1, 1, 1], payload: buildUDP(srcPort: 54321, dstPort: 53, payload: buildDNS(id: 0x1234, flags: 0x0100, name: "apple.com")))
        )
        let pktapDis = PacketDissector.dissect(makeRaw(number: 7, rel: 0.0, linkType: DataLinkType.pktap.rawValue, bytes: pktap + innerFrame))
        XCTAssertEqual(pktapDis.pid, 4242)
        XCTAssertEqual(pktapDis.processName, "curl")
        XCTAssertEqual(pktapDis.topProtocol, "DNS")
        XCTAssertTrue(pktapDis.layers.contains(where: { $0.protocolId == "pktap" }))
    }

    // MARK: - 2. Display Filter DSL & Field Extraction

    func testDisplayFilterDSLAndFieldExtraction() throws {
        let tlsPkt = PacketDissector.dissect(makeRaw(
            number: 1, rel: 0.0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 5], dst: [1, 1, 1, 1], payload: buildTCP(srcPort: 51000, dstPort: 443, flags: 0x18, payload: buildTLSClientHello(sni: "api.example.com"))))
        ))
        let synPkt = PacketDissector.dissect(makeRaw(
            number: 2, rel: 0.1,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 5], dst: [8, 8, 8, 8], payload: buildTCP(srcPort: 52000, dstPort: 8042, flags: 0x02)))
        ))
        let dnsGood = PacketDissector.dissect(makeRaw(
            number: 3, rel: 0.2,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [10, 0, 0, 5], dst: [1, 1, 1, 1], payload: buildUDP(srcPort: 53000, dstPort: 53, payload: buildDNS(id: 0x01, flags: 0x0100, name: "www.swift.org"))))
        ))
        let dnsAds = PacketDissector.dissect(makeRaw(
            number: 4, rel: 0.3,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [10, 0, 0, 5], dst: [1, 1, 1, 1], payload: buildUDP(srcPort: 53001, dstPort: 53, payload: buildDNS(id: 0x02, flags: 0x0100, name: "tracker.ads.example"))))
        ))

        let f1 = try DisplayFilter.compile("ip.addr == 10.0.0.5 && tcp.port in {80, 443, 8000..8080}")
        XCTAssertTrue(f1.matches(tlsPkt))
        XCTAssertTrue(f1.matches(synPkt))
        XCTAssertFalse(f1.matches(dnsGood))

        let f2 = try DisplayFilter.compile("dns && !(dns.qry.name contains \"ads\")")
        XCTAssertTrue(f2.matches(dnsGood))
        XCTAssertFalse(f2.matches(dnsAds))
        XCTAssertFalse(f2.matches(tlsPkt))

        let f3 = try DisplayFilter.compile("sni ~= \"^api\\\\.\"")
        XCTAssertTrue(f3.matches(tlsPkt))
        XCTAssertFalse(f3.matches(synPkt))

        let f4 = try DisplayFilter.compile("tcp.flags.syn == 1")
        XCTAssertTrue(f4.matches(synPkt))
        XCTAssertFalse(f4.matches(tlsPkt))

        let f5 = try DisplayFilter.compile("frame contains \"SWIFT\"")
        XCTAssertTrue(f5.matches(dnsGood))
        XCTAssertFalse(f5.matches(dnsAds))

        XCTAssertThrowsError(try DisplayFilter.compile("ip.addr == && (")) { err in
            XCTAssertTrue(err is DisplayFilterError)
        }

        let formatted = PacketFieldExtractor.formatRows(
            packets: [tlsPkt, dnsGood],
            fields: ["frame.number", "proto", "sni", "dns.qry.name"],
            separator: ",",
            includeHeader: true
        )
        let lines = formatted.components(separatedBy: "\n")
        XCTAssertEqual(lines.count, 3)
        XCTAssertEqual(lines[0], "frame.number,proto,sni,dns.qry.name")
        XCTAssertEqual(lines[1], "1,TLS,api.example.com,")
        XCTAssertEqual(lines[2], "3,DNS,,www.swift.org")
    }

    // MARK: - 3. Extended L7 Dissectors & PCAPRingWriter Rotation

    func testExtendedL7DissectorsAndRingBufferRotation() throws {
        // QUIC v1 Initial
        let quicPayload: [UInt8] = [
            0xC0, 0x00, 0x00, 0x00, 0x01,
            0x04, 0xAA, 0xBB, 0xCC, 0xDD,
            0x02, 0x11, 0x22,
            0x00, 0x00,
        ]
        let quicDis = PacketDissector.dissect(makeRaw(
            number: 1, rel: 0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [10, 0, 0, 2], dst: [1, 1, 1, 1], payload: buildUDP(srcPort: 50000, dstPort: 443, payload: quicPayload)))
        ))
        XCTAssertEqual(quicDis.topProtocol, "QUIC")
        XCTAssertTrue(quicDis.info.contains("aabbccdd"))

        // DHCP Discover with options 53 (Discover), 12 (hostname), 50 (requested IP)
        var dhcp = Array(repeating: UInt8(0), count: 240)
        dhcp[0] = 1; dhcp[1] = 1; dhcp[2] = 6
        dhcp[4] = 0xDE; dhcp[5] = 0xAD; dhcp[6] = 0xBE; dhcp[7] = 0xEF
        dhcp[236] = 0x63; dhcp[237] = 0x82; dhcp[238] = 0x53; dhcp[239] = 0x63
        dhcp += [53, 1, 1]
        let host = Array("macbook-pro".utf8)
        dhcp += [12, UInt8(host.count)] + host
        dhcp += [50, 4, 192, 168, 1, 50, 255]
        let dhcpDis = PacketDissector.dissect(makeRaw(
            number: 2, rel: 0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [0, 0, 0, 0], dst: [255, 255, 255, 255], payload: buildUDP(srcPort: 68, dstPort: 67, payload: dhcp)))
        ))
        XCTAssertEqual(dhcpDis.topProtocol, "DHCP")
        XCTAssertTrue(dhcpDis.info.contains("Discover"))
        XCTAssertTrue(dhcpDis.info.contains("macbook-pro"))

        // NTPv4 Server Stratum 1
        var ntp = Array(repeating: UInt8(0), count: 48)
        ntp[0] = 0x24 // LI=0, VN=4, Mode=4 (Server)
        ntp[1] = 1    // Stratum 1
        let refid = Array("GPS\0".utf8)
        ntp.replaceSubrange(12..<16, with: refid)
        let ntpDis = PacketDissector.dissect(makeRaw(
            number: 3, rel: 0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [129, 6, 15, 28], dst: [10, 0, 0, 2], payload: buildUDP(srcPort: 123, dstPort: 12345, payload: ntp)))
        ))
        XCTAssertEqual(ntpDis.topProtocol, "NTP")
        XCTAssertTrue(ntpDis.info.contains("NTPv4 Server"))
        XCTAssertTrue(ntpDis.info.contains("GPS"))

        // SSH-2.0 banner
        let sshBanner = Array("SSH-2.0-OpenSSH_9.6\r\n".utf8)
        let sshDis = PacketDissector.dissect(makeRaw(
            number: 4, rel: 0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 9], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 22, dstPort: 50001, payload: sshBanner)))
        ))
        XCTAssertEqual(sshDis.topProtocol, "SSH")
        XCTAssertTrue(sshDis.info.contains("OpenSSH_9.6"))

        // WebSocket RFC 6455 masked Text frame
        let mask: [UInt8] = [0x37, 0xFA, 0x21, 0x3D]
        let wsPlain = Array("hello-limen".utf8)
        let wsMasked = wsPlain.enumerated().map { $0.element ^ mask[$0.offset & 3] }
        let wsFrame: [UInt8] = [0x81, UInt8(0x80 | wsPlain.count)] + mask + wsMasked
        let wsDis = PacketDissector.dissect(makeRaw(
            number: 5, rel: 0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 9], payload: buildTCP(srcPort: 50002, dstPort: 8080, payload: wsFrame)))
        ))
        XCTAssertEqual(wsDis.topProtocol, "WebSocket")
        XCTAssertTrue(wsDis.info.contains("hello-limen"))

        // PCAPRingWriter rotation & pruning (maxFiles: 2)
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("limen-ring-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let baseURL = tmpDir.appendingPathComponent("capture.pcap")
        let ring = try PCAPRingWriter(baseURL: baseURL, linkType: 1, maxFileSizeBytes: 300, maxFiles: 2)
        let bigFrame = Data(repeating: 0x42, count: 140)
        for i in 0..<8 {
            try ring.writePacket(timestamp: Date(timeIntervalSince1970: 1_700_000_000 + Double(i)), bytes: bigFrame, wireLength: bigFrame.count)
        }
        ring.close()

        let created = ring.createdFiles
        XCTAssertEqual(created.count, 2)
        for url in created {
            XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
        }
        let diskFiles = try FileManager.default.contentsOfDirectory(atPath: tmpDir.path).filter { $0.hasSuffix(".pcap") }
        XCTAssertEqual(diskFiles.count, 2)
    }

    // MARK: - 4. Stream Reassembler (Out-of-Order, Retransmission Dedup, Chunked HTTP, Redaction)

    func testStreamReassemblerOrdersOutOfOrderDedupesRetransmissionsAndRedacts() {
        let reqPart1 = "GET /data HTTP/1.1\r\nHost: api.local\r\nAuthorization: Bearer top-secret\r\n"
        let reqPart2 = "Cookie: session=abcd\r\n\r\n"
        let respChunked = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=999\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n"

        // Send reqPart2 before reqPart1 (out of order), and retransmit reqPart1.
        let p1 = PacketDissector.dissect(makeRaw(
            number: 1, rel: 0.00,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 3], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 100 + UInt32(reqPart1.utf8.count), payload: Array(reqPart2.utf8))))
        ))
        let p2 = PacketDissector.dissect(makeRaw(
            number: 2, rel: 0.01,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 3], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 100, payload: Array(reqPart1.utf8))))
        ))
        let p3 = PacketDissector.dissect(makeRaw(
            number: 3, rel: 0.02,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 3], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 100, payload: Array(reqPart1.utf8))))
        ))
        let p4 = PacketDissector.dissect(makeRaw(
            number: 4, rel: 0.05,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 3], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 500, payload: Array(respChunked.utf8))))
        ))
        let reqSecond = "GET /second HTTP/1.1\r\nHost: api.local\r\n\r\n"
        let respSecond = "HTTP/1.1 204 No Content\r\n\r\n"
        let p5 = PacketDissector.dissect(makeRaw(
            number: 5, rel: 0.10,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 3], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 100 + UInt32(reqPart1.utf8.count + reqPart2.utf8.count), payload: Array(reqSecond.utf8))))
        ))
        let p6 = PacketDissector.dissect(makeRaw(
            number: 6, rel: 0.12,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 3], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 500 + UInt32(respChunked.utf8.count), payload: Array(respSecond.utf8))))
        ))

        let all = [p1, p2, p3, p4, p5, p6]
        let streams = StreamReassembler.listStreams(packets: all)
        XCTAssertEqual(streams.count, 1)
        guard let reassembled = StreamReassembler.followStream(packets: all, streamId: streams[0].streamId) else {
            XCTFail("Expected stream 0")
            return
        }
        XCTAssertEqual(reassembled.retransmittedSegmentsSkipped, 1)
        XCTAssertEqual(reassembled.outOfOrderSegmentsReordered, 1)
        XCTAssertEqual(reassembled.missingGapBytes, 0)
        XCTAssertEqual(reassembled.turns.map(\.direction), [.clientToServer, .serverToClient, .clientToServer, .serverToClient])

        let rendered = StreamReassembler.renderStream(reassembled, format: .http, redactSecrets: true)
        XCTAssertTrue(rendered.contains("GET /data HTTP/1.1"))
        XCTAssertTrue(rendered.contains("Hello World"))
        XCTAssertTrue(rendered.contains("GET /second HTTP/1.1"))
        XCTAssertTrue(rendered.contains("204 No Content"))
        XCTAssertFalse(rendered.contains("top-secret"))
        XCTAssertFalse(rendered.contains("session=abcd"))
        XCTAssertFalse(rendered.contains("sid=999"))
        XCTAssertTrue(rendered.contains("<redacted>"))
    }

    // MARK: - 5. Statistics Engine (Hierarchy, Conversations, Endpoints, I/O, DNS RTT)

    func testPacketStatisticsHierarchyConversationsEndpointsIOAndDNSRTT() {
        let q = PacketDissector.dissect(makeRaw(
            number: 1, rel: 0.0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [10, 0, 0, 2], dst: [1, 1, 1, 1], payload: buildUDP(srcPort: 55000, dstPort: 53, payload: buildDNS(id: 0xCAFE, flags: 0x0100, name: "example.com"))))
        ))
        let r = PacketDissector.dissect(makeRaw(
            number: 2, rel: 0.025,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [1, 1, 1, 1], dst: [10, 0, 0, 2], payload: buildUDP(srcPort: 53, dstPort: 55000, payload: buildDNS(id: 0xCAFE, flags: 0x8180, name: "example.com", answerIP: [93, 184, 216, 34]))))
        ))
        let t = PacketDissector.dissect(makeRaw(
            number: 3, rel: 1.5,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [93, 184, 216, 34], payload: buildTCP(srcPort: 51111, dstPort: 443, payload: buildTLSClientHello(sni: "example.com"))))
        ))

        let report = PacketStatisticsEngine.analyze(packets: [q, r, t], ioBucketSeconds: 1.0)
        XCTAssertEqual(report.totalPackets, 3)
        XCTAssertTrue(report.protocolHierarchy.contains(where: { $0.protocolId == "dns" && $0.packets == 2 }))
        XCTAssertTrue(report.protocolHierarchy.contains(where: { $0.protocolId == "tls" && $0.packets == 1 }))
        XCTAssertEqual(report.conversations.count, 2)
        XCTAssertGreaterThanOrEqual(report.endpoints.count, 3)
        XCTAssertGreaterThanOrEqual(report.ioGraph.count, 2)
        XCTAssertEqual(report.dns.queries, 1)
        XCTAssertEqual(report.dns.responses, 1)
        if let rtt = report.dns.avgResponseTimeMs {
            XCTAssertEqual(rtt, 25.0, accuracy: 0.5)
        } else {
            XCTFail("Expected DNS RTT to be calculated")
        }
        XCTAssertEqual(report.tls.clientHellos, 1)
        XCTAssertEqual(report.tls.topSNI.first, "example.com (1)")
    }

    // MARK: - 6. Expert Analyzer (TCP Anomalies, DNS NXDOMAIN, HTTP 503, ARP Conflict)

    func testPacketExpertAnalyzerDetectsTCPAnomaliesDNSHTTPAndARPConflict() {
        var pkts: [DissectedPacket] = []
        // Slow TCP handshake (>200ms)
        pkts.append(PacketDissector.dissect(makeRaw(number: 1, rel: 0.00, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 1], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 1, ack: 0, flags: 0x02))))))
        pkts.append(PacketDissector.dissect(makeRaw(number: 2, rel: 0.25, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 1], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 100, ack: 2, flags: 0x12))))))
        pkts.append(PacketDissector.dissect(makeRaw(number: 3, rel: 0.26, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 1], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 2, ack: 101, flags: 0x10))))))
        // Data segment + 3 duplicate ACKs + fast retransmission
        let data = Array("hello".utf8)
        pkts.append(PacketDissector.dissect(makeRaw(number: 4, rel: 0.27, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 1], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 2, ack: 101, flags: 0x18, payload: data))))))
        for n in 5...8 {
            pkts.append(PacketDissector.dissect(makeRaw(number: n, rel: 0.28 + Double(n) * 0.001, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 1], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 101, ack: 2, flags: 0x10))))))
        }
        pkts.append(PacketDissector.dissect(makeRaw(number: 9, rel: 0.30, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 1], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 2, ack: 101, flags: 0x18, payload: data))))))
        // Zero-window + HTTP 503 + RST
        pkts.append(PacketDissector.dissect(makeRaw(number: 10, rel: 0.31, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 1], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 101, ack: 7, flags: 0x10, window: 0))))))
        let http503 = Array("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".utf8)
        pkts.append(PacketDissector.dissect(makeRaw(number: 11, rel: 0.32, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 1], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 101, ack: 7, flags: 0x18, payload: http503))))))
        pkts.append(PacketDissector.dissect(makeRaw(number: 12, rel: 0.33, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 1], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 101 + UInt32(http503.count), ack: 7, flags: 0x04))))))
        // DNS NXDOMAIN (rcode = 3 -> flags 0x8183)
        pkts.append(PacketDissector.dissect(makeRaw(number: 13, rel: 0.40, bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 17, src: [1, 1, 1, 1], dst: [10, 0, 0, 1], payload: buildUDP(srcPort: 53, dstPort: 55000, payload: buildDNS(id: 0x44, flags: 0x8183, name: "nope.invalid")))))))
        // ARP duplicate-IP conflict
        pkts.append(PacketDissector.dissect(makeRaw(number: 14, rel: 0.50, bytes: buildEth(etherType: 0x0806, payload: buildARP(senderMAC: [0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01], senderIP: [192, 168, 1, 1], targetIP: [192, 168, 1, 1])))))
        pkts.append(PacketDissector.dissect(makeRaw(number: 15, rel: 0.51, bytes: buildEth(etherType: 0x0806, payload: buildARP(senderMAC: [0xDE, 0xAD, 0xBE, 0x00, 0x00, 0x02], senderIP: [192, 168, 1, 1], targetIP: [192, 168, 1, 1])))))

        let report = PacketExpertAnalyzer.analyze(packets: pkts)
        XCTAssertGreaterThanOrEqual(report.retransmissionCount, 1)
        XCTAssertGreaterThanOrEqual(report.duplicateAckCount, 1)
        XCTAssertGreaterThanOrEqual(report.zeroWindowCount, 1)
        XCTAssertGreaterThanOrEqual(report.rstCount, 1)
        XCTAssertTrue(report.items.contains(where: { $0.title.lowercased().contains("slow") }))
        XCTAssertTrue(report.items.contains(where: { $0.protocolName == "DNS" && $0.title.contains("NXDOMAIN") }))
        XCTAssertTrue(report.items.contains(where: { $0.protocolName == "HTTP" && $0.title.contains("503") }))
        XCTAssertTrue(report.items.contains(where: { $0.group == .arp && $0.severity == .error }))
    }

    // MARK: - 7. 3-Pane TUI State Machine & Column Bounds

    func testPacketInspector3PaneTUIStateAndColumnBounds() {
        let httpReq = Array("GET /hello HTTP/1.1\r\nHost: limen.dev\r\nAuthorization: Bearer hidden\r\n\r\n".utf8)
        let p1 = PacketDissector.dissect(makeRaw(
            number: 1, rel: 0.0,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 2], dst: [10, 0, 0, 3], payload: buildTCP(srcPort: 50000, dstPort: 80, seq: 1, payload: httpReq)))
        ))
        let p2 = PacketDissector.dissect(makeRaw(
            number: 2, rel: 0.1,
            bytes: buildEth(etherType: 0x0800, payload: buildIPv4(proto: 6, src: [10, 0, 0, 3], dst: [10, 0, 0, 2], payload: buildTCP(srcPort: 80, dstPort: 50000, seq: 1, ack: UInt32(1 + httpReq.count), flags: 0x04)))
        ))

        var state = PacketInspectorState(packets: [p1, p2])
        XCTAssertEqual(state.activePane, .packetList)
        XCTAssertNotNil(state.highlightedSpan)

        // Pane cycling
        _ = state.handleKey(.tab, packetRows: 6, treeRowsCount: 6, hexRows: 4)
        XCTAssertEqual(state.activePane, .protocolTree)
        let expandedCount = state.treeRows.count
        _ = state.handleKey(.left, packetRows: 6, treeRowsCount: 6, hexRows: 4)
        XCTAssertLessThan(state.treeRows.count, expandedCount)
        _ = state.handleKey(.right, packetRows: 6, treeRowsCount: 6, hexRows: 4)
        XCTAssertEqual(state.treeRows.count, expandedCount)

        // Follow Stream overlay
        _ = state.handleKey(.char("s"), packetRows: 6, treeRowsCount: 6, hexRows: 4)
        if case .followStream(let text) = state.overlay {
            XCTAssertTrue(text.contains("GET /hello HTTP/1.1"))
            XCTAssertFalse(text.contains("hidden"))
        } else {
            XCTFail("Expected followStream overlay")
        }
        _ = state.handleKey(.escape, packetRows: 6, treeRowsCount: 6, hexRows: 4)
        XCTAssertEqual(state.overlay, .none)

        // Expert overlay + Enter jump to RST packet (#2)
        _ = state.handleKey(.char("e"), packetRows: 6, treeRowsCount: 6, hexRows: 4)
        if case .expertList(let items, _, _) = state.overlay {
            XCTAssertFalse(items.isEmpty)
        } else {
            XCTFail("Expected expertList overlay")
        }
        _ = state.handleKey(.enter, packetRows: 6, treeRowsCount: 6, hexRows: 4)
        XCTAssertEqual(state.overlay, .none)
        XCTAssertEqual(state.selectedPacket?.number, 2)

        // Live display filter via '/'
        _ = state.handleKey(.char("/"), packetRows: 6, treeRowsCount: 6, hexRows: 4)
        for ch in "http" {
            _ = state.handleKey(.char(ch), packetRows: 6, treeRowsCount: 6, hexRows: 4)
        }
        _ = state.handleKey(.enter, packetRows: 6, treeRowsCount: 6, hexRows: 4)
        XCTAssertEqual(state.visiblePackets.count, 1)
        XCTAssertEqual(state.selectedPacket?.number, 1)

        // Verify renderFrame never exceeds terminal column width
        let size = TerminalSize(columns: 90, rows: 28)
        let tui = PacketInspectorTUI(sourceLabel: "sample.pcap", style: ANSIStyle(enabled: false))
        let rendered = tui.renderFrame(state: state, size: size, clearAll: true)
        let clean = rendered
            .replacingOccurrences(of: "\u{1B}[H", with: "")
            .replacingOccurrences(of: "\u{1B}[2J", with: "")
            .replacingOccurrences(of: "\u{1B}[K", with: "")
            .replacingOccurrences(of: "\u{1B}[J", with: "")
        for line in clean.components(separatedBy: "\r\n") {
            XCTAssertLessThanOrEqual(ANSIStyle.visibleLength(line), size.columns, "Line overflowed width: \(line)")
        }
    }
}
