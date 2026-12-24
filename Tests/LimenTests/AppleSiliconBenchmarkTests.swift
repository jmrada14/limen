//
//  AppleSiliconBenchmarkTests.swift
//  LimenTests
//
//  Reproducible Apple Silicon (arm64) micro & macro benchmarks for LimenCore hot paths.
//  Run in release mode: `swift test -c release --filter AppleSiliconBenchmarkTests`
//

import Foundation
import XCTest
@testable import LimenCore

final class AppleSiliconBenchmarkTests: XCTestCase {
    private static func measureMs(iterations: Int = 5, warmup: Int = 1, _ block: () throws -> Void) rethrows -> (minMs: Double, medianMs: Double, avgMs: Double) {
        for _ in 0..<warmup {
            try block()
        }
        var samples: [Double] = []
        samples.reserveCapacity(iterations)
        for _ in 0..<iterations {
            let t0 = DispatchTime.now().uptimeNanoseconds
            try block()
            let t1 = DispatchTime.now().uptimeNanoseconds
            samples.append(Double(t1 - t0) / 1_000_000.0)
        }
        samples.sort()
        let median = samples[samples.count / 2]
        let avg = samples.reduce(0, +) / Double(samples.count)
        return (samples.first ?? 0, median, avg)
    }

    private static func buildSyntheticPackets(count: Int) -> [RawCapturedPacket] {
        // Mix of HTTP/TCP, TLS ClientHello/TCP, DNS/UDP, and ARP packets
        let httpPayload = Array("GET /api/v2/telemetry?host=edge-us-central HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: limen-bench/1.0\r\nAuthorization: Bearer top-secret-token-value\r\nAccept: application/json\r\n\r\n".utf8)
        let httpFrame = Data(makeEthernetIPv4TCP(srcPort: 54321, dstPort: 80, seq: 1000, ack: 1, flags: 0x18, payload: httpPayload))

        let dnsQuery: [UInt8] = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, 0x61, 0x70, 0x69, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ]
        let dnsFrame = Data(makeEthernetIPv4UDP(srcPort: 55100, dstPort: 53, payload: dnsQuery))

        let tcpAckFrame = Data(makeEthernetIPv4TCP(srcPort: 443, dstPort: 54321, seq: 5000, ack: 1200, flags: 0x10, payload: []))

        let templates = [httpFrame, dnsFrame, tcpAckFrame, httpFrame]
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
        var out: [RawCapturedPacket] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            let frame = templates[i & 3]
            out.append(RawCapturedPacket(
                number: i + 1,
                timestamp: baseDate.addingTimeInterval(Double(i) * 0.0001),
                relativeSeconds: Double(i) * 0.0001,
                linkType: DataLinkType.ethernet.rawValue,
                wireLength: frame.count,
                bytes: frame
            ))
        }
        return out
    }

    private static func makeEthernetIPv4TCP(srcPort: UInt16, dstPort: UInt16, seq: UInt32, ack: UInt32, flags: UInt8, payload: [UInt8]) -> [UInt8] {
        var tcp: [UInt8] = [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
            UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
            UInt8((ack >> 24) & 0xFF), UInt8((ack >> 16) & 0xFF), UInt8((ack >> 8) & 0xFF), UInt8(ack & 0xFF),
            0x50, flags, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        ]
        tcp.append(contentsOf: payload)
        let totalLen = UInt16(20 + tcp.count)
        var ip: [UInt8] = [
            0x45, 0x00, UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
            0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00,
            10, 0, 0, 2, 93, 184, 216, 34,
        ]
        ip.append(contentsOf: tcp)
        var eth: [UInt8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00]
        eth.append(contentsOf: ip)
        return eth
    }

    private static func makeEthernetIPv4UDP(srcPort: UInt16, dstPort: UInt16, payload: [UInt8]) -> [UInt8] {
        let udpLen = UInt16(8 + payload.count)
        var udp: [UInt8] = [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
            UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            UInt8(udpLen >> 8), UInt8(udpLen & 0xFF), 0x00, 0x00,
        ]
        udp.append(contentsOf: payload)
        let totalLen = UInt16(20 + udp.count)
        var ip: [UInt8] = [
            0x45, 0x00, UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
            0x00, 0x02, 0x40, 0x00, 64, 17, 0x00, 0x00,
            10, 0, 0, 2, 1, 1, 1, 1,
        ]
        ip.append(contentsOf: udp)
        var eth: [UInt8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00]
        eth.append(contentsOf: ip)
        return eth
    }

    func testBenchmarkAppleSiliconSuite() async throws {
        // Skip heavy benchmark iterations unless explicitly requested via LIMEN_BENCH=1
        guard ProcessInfo.processInfo.environment["LIMEN_BENCH"] == "1" else {
            return
        }

        let hw = PacketParallelEngine.hardwareProfile
        print("\n================ LIMEN APPLE SILICON BENCHMARK ================")
        print("Hardware: \(hw.cpuBrand) [\(hw.architecture)] | \(hw.performanceCores)P+\(hw.efficiencyCores)E cores | cache \(hw.cacheLineBytes)B | AppleSilicon=\(hw.isAppleSilicon)")

        // 1. ProcessProvider (Darwin libproc)
        let procProvider = ProcessProvider()
        _ = try await procProvider.listProcesses() // warm static cache
        var procCount = 0
        var procTimes: [Double] = []
        for _ in 0..<10 {
            let t0 = DispatchTime.now().uptimeNanoseconds
            let procs = try await procProvider.listProcesses()
            let t1 = DispatchTime.now().uptimeNanoseconds
            procCount = procs.count
            procTimes.append(Double(t1 - t0) / 1_000_000.0)
        }
        procTimes.sort()
        print(String(format: "[1] ProcessProvider.listProcesses (%d procs, warm): median=%.2f ms, min=%.2f ms", procCount, procTimes[procTimes.count / 2], procTimes[0]))

        // 2. SocketSnapshotService (Darwin libproc)
        let sockService = SocketSnapshotService(ttl: 0)
        var sockCount = 0
        let sockRes = try Self.measureMs(iterations: 10, warmup: 2) {
            let snap = try sockService.snapshot(forceRefresh: true)
            sockCount = snap.connections.count
        }
        print(String(format: "[2] SocketSnapshotService.snapshot (%d conns, Darwin libproc): median=%.2f ms, min=%.2f ms", sockCount, sockRes.medianMs, sockRes.minMs))

        // 3. NetworkProvider.listInterfaces
        let netProvider = NetworkProvider(socketService: sockService)
        var ifaceCount = 0
        var ifaceTimes: [Double] = []
        for _ in 0..<10 {
            let t0 = DispatchTime.now().uptimeNanoseconds
            let ifaces = try await netProvider.listInterfaces()
            let t1 = DispatchTime.now().uptimeNanoseconds
            ifaceCount = ifaces.count
            ifaceTimes.append(Double(t1 - t0) / 1_000_000.0)
        }
        ifaceTimes.sort()
        print(String(format: "[3] NetworkProvider.listInterfaces (%d ifaces): median=%.2f ms, min=%.2f ms", ifaceCount, ifaceTimes[ifaceTimes.count / 2], ifaceTimes[0]))

        // 4. Packet Dissection (20,000 packets: serial vs parallel P-core)
        let packetCount = 20_000
        let rawPackets = Self.buildSyntheticPackets(count: packetCount)
        let serialRes = Self.measureMs(iterations: 5, warmup: 1) {
            var out: [DissectedPacket] = []
            out.reserveCapacity(packetCount)
            for p in rawPackets {
                out.append(PacketDissector.dissect(p))
            }
            XCTAssertEqual(out.count, packetCount)
        }
        var dissected: [DissectedPacket] = []
        let parallelRes = Self.measureMs(iterations: 5, warmup: 1) {
            dissected = PacketParallelEngine.dissectBatch(rawPackets)
            XCTAssertEqual(dissected.count, packetCount)
        }
        let serialPps = Double(packetCount) / (serialRes.medianMs / 1000.0)
        let parallelPps = Double(packetCount) / (parallelRes.medianMs / 1000.0)
        print(String(format: "[4a] PacketDissector serial (%d pkts): median=%.2f ms (%.0f pkt/s)", packetCount, serialRes.medianMs, serialPps))
        print(String(format: "[4b] PacketParallelEngine.dissectBatch (%d pkts, %dP): median=%.2f ms (%.0f pkt/s, %.2fx speedup)", packetCount, hw.performanceCores, parallelRes.medianMs, parallelPps, serialRes.medianMs / parallelRes.medianMs))

        // 5. SIMD16 payload search (16 MiB buffer, needle near end, case-sensitive & case-insensitive)
        var haystack = Data(repeating: 0x41, count: 16 * 1024 * 1024)
        let needleBytes = Array("needle-signature-xyz".utf8)
        haystack.replaceSubrange((haystack.count - 128)..<(haystack.count - 128 + needleBytes.count), with: needleBytes)
        let simdExact = Self.measureMs(iterations: 10, warmup: 2) {
            XCTAssertTrue(PacketParallelEngine.simdContains(haystack: haystack, needle: needleBytes, caseInsensitiveASCII: false))
        }
        let simdCI = Self.measureMs(iterations: 10, warmup: 2) {
            XCTAssertTrue(PacketParallelEngine.simdContains(haystack: haystack, needle: Array("NEEDLE-SIGNATURE-XYZ".utf8), caseInsensitiveASCII: true))
        }
        print(String(format: "[5a] simdContains exact (16 MiB): median=%.2f ms (%.2f GB/s)", simdExact.medianMs, 16.0 / simdExact.medianMs))
        print(String(format: "[5b] simdContains case-insensitive (16 MiB): median=%.2f ms (%.2f GB/s)", simdCI.medianMs, 16.0 / simdCI.medianMs))

        // 6. PCAP Write + mmap Read (20,000 packets)
        let tmpURL = FileManager.default.temporaryDirectory.appendingPathComponent("limen_bench_\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: tmpURL) }
        let pcapWriteRes = try Self.measureMs(iterations: 3, warmup: 1) {
            let writer = try PCAPWriter(url: tmpURL, linkType: DataLinkType.ethernet.rawValue)
            for p in rawPackets {
                try writer.writePacket(p)
            }
            writer.close()
        }
        let pcapReadRes = try Self.measureMs(iterations: 5, warmup: 1) {
            let (_, readPkts) = try PCAPFileReader.read(url: tmpURL)
            XCTAssertEqual(readPkts.count, packetCount)
        }
        print(String(format: "[6a] PCAPWriter (%d pkts): median=%.2f ms", packetCount, pcapWriteRes.medianMs))
        print(String(format: "[6b] PCAPFileReader mmap (%d pkts): median=%.2f ms (%.0f pkt/s)", packetCount, pcapReadRes.medianMs, Double(packetCount) / (pcapReadRes.medianMs / 1000.0)))

        // 7. DisplayFilter evaluation (20,000 packets)
        let filter = try DisplayFilter.compile("(tcp.port == 80 && http.request.method == \"GET\") || dns.qry.name contains \"example.com\"")
        let filterRes = Self.measureMs(iterations: 5, warmup: 1) {
            var matched = 0
            for pkt in dissected {
                if filter.matches(pkt) { matched += 1 }
            }
            XCTAssertGreaterThan(matched, 0)
        }
        print(String(format: "[7] DisplayFilter.matches (%d pkts): median=%.2f ms (%.0f pkt/s)", packetCount, filterRes.medianMs, Double(packetCount) / (filterRes.medianMs / 1000.0)))

        // 8. PacketStatisticsEngine + PacketExpertAnalyzer (20,000 packets)
        let statsRes = Self.measureMs(iterations: 5, warmup: 1) {
            let report = PacketStatisticsEngine.analyze(packets: dissected)
            XCTAssertEqual(report.totalPackets, packetCount)
        }
        let expertRes = Self.measureMs(iterations: 5, warmup: 1) {
            let report = PacketExpertAnalyzer.analyze(packets: dissected)
            XCTAssertEqual(report.totalPackets, packetCount)
        }
        print(String(format: "[8a] PacketStatisticsEngine.analyze (%d pkts): median=%.2f ms", packetCount, statsRes.medianMs))
        print(String(format: "[8b] PacketExpertAnalyzer.analyze (%d pkts): median=%.2f ms", packetCount, expertRes.medianMs))

        // 9. HexDumpFormatter (64 KiB)
        let hexData = Data((0..<65536).map { UInt8($0 & 0xFF) })
        let hexRes = Self.measureMs(iterations: 10, warmup: 2) {
            let s = HexDumpFormatter.format(hexData)
            XCTAssertFalse(s.isEmpty)
        }
        print(String(format: "[9] HexDumpFormatter.format (64 KiB): median=%.2f ms", hexRes.medianMs))
        print("===============================================================\n")
    }
}
