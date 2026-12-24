//
//  StreamReassembler.swift
//  limen
//
//  Stateful TCP/UDP stream reassembly ("Follow TCP / UDP / HTTP Stream")
//  with RFC 1982 wraparound ordering, retransmission deduplication, HTTP chunked
//  body decoding, and automatic sensitive header redaction.
//

import Foundation

public enum StreamTransport: String, Sendable, Codable {
    case tcp = "TCP"
    case udp = "UDP"
}

public enum StreamDirection: String, Sendable, Codable {
    case clientToServer = "client->server"
    case serverToClient = "server->client"
}

public enum StreamOutputFormat: String, Sendable, Codable, CaseIterable {
    case ascii
    case hex
    case http
}

public struct StreamSummary: Identifiable, Sendable, Codable, Equatable {
    public let id: Int
    public let streamId: Int
    public let transport: StreamTransport
    public let clientEndpoint: String
    public let serverEndpoint: String
    public let packetCount: Int
    public let clientBytes: Int
    public let serverBytes: Int
    public let totalPayloadBytes: Int
    public let durationSeconds: Double
    public let applicationProtocol: String
    public let serverName: String?
    public let processName: String?
    public let pid: Int32?

    public init(
        streamId: Int,
        transport: StreamTransport,
        clientEndpoint: String,
        serverEndpoint: String,
        packetCount: Int,
        clientBytes: Int,
        serverBytes: Int,
        totalPayloadBytes: Int,
        durationSeconds: Double,
        applicationProtocol: String,
        serverName: String? = nil,
        processName: String? = nil,
        pid: Int32? = nil
    ) {
        self.id = streamId
        self.streamId = streamId
        self.transport = transport
        self.clientEndpoint = clientEndpoint
        self.serverEndpoint = serverEndpoint
        self.packetCount = packetCount
        self.clientBytes = clientBytes
        self.serverBytes = serverBytes
        self.totalPayloadBytes = totalPayloadBytes
        self.durationSeconds = durationSeconds
        self.applicationProtocol = applicationProtocol
        self.serverName = serverName
        self.processName = processName
        self.pid = pid
    }
}

public struct StreamTurn: Sendable, Codable, Equatable {
    public let direction: StreamDirection
    public let relativeSeconds: Double
    public let packetNumbers: [Int]
    public let payload: Data
    public let textPreview: String

    public init(
        direction: StreamDirection,
        relativeSeconds: Double,
        packetNumbers: [Int],
        payload: Data,
        textPreview: String
    ) {
        self.direction = direction
        self.relativeSeconds = relativeSeconds
        self.packetNumbers = packetNumbers
        self.payload = payload
        self.textPreview = textPreview
    }
}

public struct ReassembledStream: Sendable, Codable {
    public let summary: StreamSummary
    public let turns: [StreamTurn]
    public let retransmittedSegmentsSkipped: Int
    public let outOfOrderSegmentsReordered: Int
    public let missingGapBytes: Int

    public init(
        summary: StreamSummary,
        turns: [StreamTurn],
        retransmittedSegmentsSkipped: Int,
        outOfOrderSegmentsReordered: Int,
        missingGapBytes: Int
    ) {
        self.summary = summary
        self.turns = turns
        self.retransmittedSegmentsSkipped = retransmittedSegmentsSkipped
        self.outOfOrderSegmentsReordered = outOfOrderSegmentsReordered
        self.missingGapBytes = missingGapBytes
    }
}

public enum StreamReassembler {
    private struct FlowKey: Hashable {
        let transport: StreamTransport
        let epA: String
        let epB: String
    }

    private struct StreamBucket {
        let id: Int
        let transport: StreamTransport
        let clientEndpoint: String
        let serverEndpoint: String
        var packets: [DissectedPacket] = []
        var appProtocol: String
        var serverName: String?
        var processName: String?
        var pid: Int32?
    }

    private static let secretHeaderPrefixes = [
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "set-cookie:",
        "x-api-key:",
        "x-auth-token:",
    ]

    public static func streamID(for targetPacket: DissectedPacket, in allPackets: [DissectedPacket]) -> (id: Int, transport: StreamTransport)? {
        guard let targetKey = flowInfo(for: targetPacket)?.key else { return nil }
        let buckets = groupFlows(packets: allPackets, transportFilter: nil)
        if let hit = buckets.first(where: { $0.key == targetKey }) {
            return (hit.bucket.id, hit.bucket.transport)
        }
        return nil
    }

    public static func listStreams(
        packets: [DissectedPacket],
        transport: StreamTransport? = nil
    ) -> [StreamSummary] {
        groupFlows(packets: packets, transportFilter: transport).map { _, bucket in
            summarizeBucket(bucket)
        }
    }

    public static func followStream(
        packets: [DissectedPacket],
        streamId: Int,
        transport: StreamTransport? = nil
    ) -> ReassembledStream? {
        let grouped = groupFlows(packets: packets, transportFilter: transport)
        guard let bucket = grouped.first(where: { $0.bucket.id == streamId })?.bucket else {
            return nil
        }
        return reassembleBucket(bucket)
    }

    public static func renderStream(
        _ stream: ReassembledStream,
        format: StreamOutputFormat = .ascii,
        redactSecrets: Bool = true
    ) -> String {
        var lines: [String] = []
        let s = stream.summary
        lines.append("=== \(s.transport.rawValue) Stream #\(s.streamId): \(s.clientEndpoint) ↔ \(s.serverEndpoint) ===")
        var meta = "\(s.applicationProtocol)  •  \(s.packetCount) packets  •  \(s.clientBytes)B client → server, \(s.serverBytes)B server → client"
        if let sni = s.serverName { meta += "  •  \(sni)" }
        if stream.retransmittedSegmentsSkipped > 0 { meta += "  •  \(stream.retransmittedSegmentsSkipped) retrans skipped" }
        if stream.outOfOrderSegmentsReordered > 0 { meta += "  •  \(stream.outOfOrderSegmentsReordered) out-of-order fixed" }
        if stream.missingGapBytes > 0 { meta += "  •  \(stream.missingGapBytes) gap bytes" }
        lines.append(meta)
        lines.append("")

        for turn in stream.turns {
            let arrow = turn.direction == .clientToServer
                ? "[CLIENT → SERVER  \(s.clientEndpoint) → \(s.serverEndpoint)]"
                : "[SERVER → CLIENT  \(s.serverEndpoint) → \(s.clientEndpoint)]"
            lines.append("\(arrow)  t=\(String(format: "%.6f", turn.relativeSeconds))s  pkts=\(turn.packetNumbers.map(String.init).joined(separator: ","))  (\(turn.payload.count)B)")

            switch format {
            case .hex:
                lines.append(HexDumpFormatter.format(turn.payload))
            case .ascii:
                lines.append(formatSafeText(turn.payload, redactSecrets: redactSecrets, decodeChunkedHTTP: false))
            case .http:
                lines.append(formatSafeText(turn.payload, redactSecrets: redactSecrets, decodeChunkedHTTP: true))
            }
            lines.append("")
        }
        return lines.joined(separator: "\n")
    }

    // MARK: - Grouping

    private static func groupFlows(
        packets: [DissectedPacket],
        transportFilter: StreamTransport?
    ) -> [(key: FlowKey, bucket: StreamBucket)] {
        var order: [FlowKey] = []
        var map: [FlowKey: StreamBucket] = [:]
        var nextID = 0

        for pkt in packets {
            guard let info = flowInfo(for: pkt) else { continue }
            if let transportFilter, info.key.transport != transportFilter { continue }

            let sName = extractServerName(from: pkt)
            if var existing = map[info.key] {
                existing.packets.append(pkt)
                if existing.appProtocol == existing.transport.rawValue && pkt.topProtocol != existing.transport.rawValue {
                    existing.appProtocol = pkt.topProtocol
                }
                if existing.serverName == nil { existing.serverName = sName }
                if existing.processName == nil { existing.processName = pkt.processName }
                if existing.pid == nil { existing.pid = pkt.pid }
                map[info.key] = existing
            } else {
                let bucket = StreamBucket(
                    id: nextID,
                    transport: info.key.transport,
                    clientEndpoint: info.srcEndpoint,
                    serverEndpoint: info.dstEndpoint,
                    packets: [pkt],
                    appProtocol: pkt.topProtocol,
                    serverName: sName,
                    processName: pkt.processName,
                    pid: pkt.pid
                )
                nextID += 1
                order.append(info.key)
                map[info.key] = bucket
            }
        }

        return order.compactMap { key in
            guard let b = map[key] else { return nil }
            return (key, b)
        }
    }

    private static func flowInfo(for pkt: DissectedPacket) -> (key: FlowKey, srcEndpoint: String, dstEndpoint: String)? {
        guard let srcPort = pkt.sourcePort, let dstPort = pkt.destinationPort else { return nil }
        let transport: StreamTransport
        if pkt.layers.contains(where: { $0.protocolId == "tcp" }) {
            transport = .tcp
        } else if pkt.layers.contains(where: { $0.protocolId == "udp" }) {
            transport = .udp
        } else {
            return nil
        }
        let srcEP = "\(pkt.source):\(srcPort)"
        let dstEP = "\(pkt.destination):\(dstPort)"
        let ordered = srcEP <= dstEP ? (srcEP, dstEP) : (dstEP, srcEP)
        return (FlowKey(transport: transport, epA: ordered.0, epB: ordered.1), srcEP, dstEP)
    }

    private static func extractServerName(from pkt: DissectedPacket) -> String? {
        if let sni = PacketFieldExtractor.values(for: "tls.handshake.extensions_server_name", in: pkt).first {
            return sni
        }
        if let host = PacketFieldExtractor.values(for: "http.header.host", in: pkt).first {
            return host
        }
        if let q = PacketFieldExtractor.values(for: "dns.qry.name", in: pkt).first {
            return q
        }
        return nil
    }

    private static func summarizeBucket(_ bucket: StreamBucket) -> StreamSummary {
        var clientBytes = 0
        var serverBytes = 0
        let firstT = bucket.packets.first?.relativeSeconds ?? 0
        let lastT = bucket.packets.last?.relativeSeconds ?? firstT

        for pkt in bucket.packets {
            let payloadLen = extractTransportPayload(from: pkt).count
            let srcEP = "\(pkt.source):\(pkt.sourcePort ?? 0)"
            if srcEP == bucket.clientEndpoint {
                clientBytes += payloadLen
            } else {
                serverBytes += payloadLen
            }
        }

        return StreamSummary(
            streamId: bucket.id,
            transport: bucket.transport,
            clientEndpoint: bucket.clientEndpoint,
            serverEndpoint: bucket.serverEndpoint,
            packetCount: bucket.packets.count,
            clientBytes: clientBytes,
            serverBytes: serverBytes,
            totalPayloadBytes: clientBytes + serverBytes,
            durationSeconds: max(0, lastT - firstT),
            applicationProtocol: bucket.appProtocol,
            serverName: bucket.serverName,
            processName: bucket.processName,
            pid: bucket.pid
        )
    }

    // MARK: - Reassembly

    private struct RawSegment {
        let packetNumber: Int
        let relTime: Double
        let direction: StreamDirection
        let seq: UInt32
        let payload: Data
    }

    private static func reassembleBucket(_ bucket: StreamBucket) -> ReassembledStream {
        let summary = summarizeBucket(bucket)
        var retransSkipped = 0
        var outOfOrderCount = 0
        var gapBytes = 0

        var segments: [RawSegment] = []
        for pkt in bucket.packets {
            let payload = extractTransportPayload(from: pkt)
            guard !payload.isEmpty else { continue }
            let srcEP = "\(pkt.source):\(pkt.sourcePort ?? 0)"
            let dir: StreamDirection = (srcEP == bucket.clientEndpoint) ? .clientToServer : .serverToClient
            let seq = PacketFieldExtractor.values(for: "tcp.seq", in: pkt).first.flatMap(UInt32.init) ?? 0
            segments.append(RawSegment(
                packetNumber: pkt.number,
                relTime: pkt.relativeSeconds,
                direction: dir,
                seq: seq,
                payload: payload
            ))
        }

        guard !segments.isEmpty else {
            return ReassembledStream(
                summary: summary,
                turns: [],
                retransmittedSegmentsSkipped: 0,
                outOfOrderSegmentsReordered: 0,
                missingGapBytes: 0
            )
        }

        let orderedSegments: [RawSegment]
        if bucket.transport == .tcp {
            // Reassemble per direction using RFC 1982 wraparound math while preserving turn order.
            orderedSegments = reassembleTCPSegments(
                segments,
                retransSkipped: &retransSkipped,
                outOfOrderCount: &outOfOrderCount,
                gapBytes: &gapBytes
            )
        } else {
            orderedSegments = segments
        }

        // Merge consecutive segments in the same direction into turns.
        var turns: [StreamTurn] = []
        for seg in orderedSegments {
            if let last = turns.last, last.direction == seg.direction {
                var merged = last.payload
                merged.append(seg.payload)
                var pkts = last.packetNumbers
                pkts.append(seg.packetNumber)
                turns[turns.count - 1] = StreamTurn(
                    direction: last.direction,
                    relativeSeconds: last.relativeSeconds,
                    packetNumbers: pkts,
                    payload: merged,
                    textPreview: formatSafeText(merged, redactSecrets: true, decodeChunkedHTTP: false)
                )
            } else {
                turns.append(StreamTurn(
                    direction: seg.direction,
                    relativeSeconds: seg.relTime,
                    packetNumbers: [seg.packetNumber],
                    payload: seg.payload,
                    textPreview: formatSafeText(seg.payload, redactSecrets: true, decodeChunkedHTTP: false)
                ))
            }
        }

        return ReassembledStream(
            summary: summary,
            turns: turns,
            retransmittedSegmentsSkipped: retransSkipped,
            outOfOrderSegmentsReordered: outOfOrderCount,
            missingGapBytes: gapBytes
        )
    }

    private static func reassembleTCPSegments(
        _ segments: [RawSegment],
        retransSkipped: inout Int,
        outOfOrderCount: inout Int,
        gapBytes: inout Int
    ) -> [RawSegment] {
        var result: [RawSegment] = []

        for dir in [StreamDirection.clientToServer, .serverToClient] {
            let dirSegs = segments.filter { $0.direction == dir }
            guard !dirSegs.isEmpty else { continue }

            // Track out-of-order arrivals before sorting: a segment carrying bytes strictly
            // earlier than the highest sequence end seen so far (and not already covered)
            // arrived out of order.
            var maxEndSeen: UInt32?
            var seenRanges: [(start: UInt32, end: UInt32)] = []
            for seg in dirSegs {
                let segEnd = seg.seq &+ UInt32(seg.payload.count)
                if let currentMax = maxEndSeen, seqDiff(seg.seq, currentMax) < 0 {
                    let alreadyCovered = seenRanges.contains {
                        seqDiff(seg.seq, $0.start) >= 0 && seqDiff(segEnd, $0.end) <= 0
                    }
                    if !alreadyCovered {
                        outOfOrderCount += 1
                    }
                }
                if let currentMax = maxEndSeen {
                    if seqDiff(segEnd, currentMax) > 0 { maxEndSeen = segEnd }
                } else {
                    maxEndSeen = segEnd
                }
                seenRanges.append((seg.seq, segEnd))
            }

            // Sort direction segments by RFC 1982 sequence number, breaking ties by arrival order.
            let sorted = dirSegs.sorted { a, b in
                let d = seqDiff(a.seq, b.seq)
                if d != 0 { return d < 0 }
                return a.packetNumber < b.packetNumber
            }

            var expected: UInt32?
            for seg in sorted {
                guard let exp = expected else {
                    result.append(seg)
                    expected = seg.seq &+ UInt32(seg.payload.count)
                    continue
                }
                let diff = seqDiff(seg.seq, exp)
                if diff > 0 {
                    gapBytes += Int(diff)
                    result.append(seg)
                    expected = seg.seq &+ UInt32(seg.payload.count)
                } else if diff == 0 {
                    result.append(seg)
                    expected = exp &+ UInt32(seg.payload.count)
                } else {
                    let overlap = Int(-diff)
                    if overlap >= seg.payload.count {
                        retransSkipped += 1
                    } else {
                        let trimmed = seg.payload.subdata(in: overlap..<seg.payload.count)
                        result.append(RawSegment(
                            packetNumber: seg.packetNumber,
                            relTime: seg.relTime,
                            direction: dir,
                            seq: exp,
                            payload: trimmed
                        ))
                        expected = exp &+ UInt32(trimmed.count)
                    }
                }
            }
        }

        // Interleave both directions by monotonic in-order delivery timestamp so
        // persistent multi-turn dialogs (e.g. HTTP keep-alive) stay properly ordered.
        func withDeliveryTimes(_ list: [RawSegment]) -> [(seg: RawSegment, deliveryTime: Double)] {
            var out: [(RawSegment, Double)] = []
            out.reserveCapacity(list.count)
            var runningMax = -Double.greatestFiniteMagnitude
            for s in list {
                runningMax = max(runningMax, s.relTime)
                out.append((s, runningMax))
            }
            return out
        }

        let cTimed = withDeliveryTimes(result.filter { $0.direction == .clientToServer })
        let sTimed = withDeliveryTimes(result.filter { $0.direction == .serverToClient })
        var merged: [RawSegment] = []
        merged.reserveCapacity(cTimed.count + sTimed.count)
        var ci = 0
        var si = 0
        while ci < cTimed.count && si < sTimed.count {
            let c = cTimed[ci]
            let s = sTimed[si]
            if c.deliveryTime < s.deliveryTime || (c.deliveryTime == s.deliveryTime && c.seg.packetNumber <= s.seg.packetNumber) {
                merged.append(c.seg)
                ci += 1
            } else {
                merged.append(s.seg)
                si += 1
            }
        }
        while ci < cTimed.count { merged.append(cTimed[ci].seg); ci += 1 }
        while si < sTimed.count { merged.append(sTimed[si].seg); si += 1 }
        return merged
    }

    @inline(__always)
    private static func seqDiff(_ a: UInt32, _ b: UInt32) -> Int32 {
        Int32(bitPattern: a &- b)
    }

    public static func extractTransportPayload(from pkt: DissectedPacket) -> Data {
        guard let l4 = pkt.layers.first(where: { $0.protocolId == "tcp" || $0.protocolId == "udp" }) else {
            return Data()
        }
        let start = l4.span.endOffset
        guard start < pkt.rawBytes.count else { return Data() }

        var end = pkt.rawBytes.count
        if let ipLayer = pkt.layers.first(where: { $0.protocolId == "ip" }),
           let lenVal = ipLayer.fields.first(where: { $0.key == "ip.len" }).flatMap({ Int($0.value) }),
           lenVal > 0 {
            end = min(end, ipLayer.span.offset + lenVal)
        } else if let ipv6Layer = pkt.layers.first(where: { $0.protocolId == "ipv6" }),
                  let plenVal = ipv6Layer.fields.first(where: { $0.key == "ipv6.plen" }).flatMap({ Int($0.value) }),
                  plenVal >= 0 {
            end = min(end, ipv6Layer.span.offset + 40 + plenVal)
        }

        if l4.protocolId == "udp",
           let udpLen = l4.fields.first(where: { $0.key == "udp.length" }).flatMap({ Int($0.value) }),
           udpLen >= 8 {
            end = min(end, l4.span.offset + udpLen)
        }

        guard start < end else { return Data() }
        return pkt.rawBytes.subdata(in: start..<end)
    }

    // MARK: - Safe Text / Secret Redaction / HTTP Chunked Decoding

    private static func formatSafeText(_ data: Data, redactSecrets: Bool, decodeChunkedHTTP: Bool) -> String {
        guard !data.isEmpty else { return "" }
        var text = String(decoding: data.map { b -> UInt8 in
            (b == 0x09 || b == 0x0A || b == 0x0D || (b >= 0x20 && b <= 0x7E)) ? b : UInt8(ascii: ".")
        }, as: UTF8.self)

        if decodeChunkedHTTP, let split = text.range(of: "\r\n\r\n") {
            let headers = String(text[..<split.lowerBound])
            let body = String(text[split.upperBound...])
            if headers.lowercased().contains("transfer-encoding: chunked") {
                let decoded = decodeChunked(body)
                text = headers + "\r\n\r\n" + decoded
            }
        }

        if redactSecrets {
            text = redactSensitiveHeaderLines(text)
        }
        return text
    }

    private static func redactSensitiveHeaderLines(_ text: String) -> String {
        let lines = text.components(separatedBy: "\r\n")
        let safeLines = lines.map { line -> String in
            let lower = line.lowercased()
            for prefix in secretHeaderPrefixes where lower.hasPrefix(prefix) {
                if let colon = line.firstIndex(of: ":") {
                    return String(line[...colon]) + " <redacted>"
                }
            }
            return line
        }
        return safeLines.joined(separator: "\r\n")
    }

    private static func decodeChunked(_ body: String) -> String {
        let bytes = Array(body.utf8)
        var out: [UInt8] = []
        var cursor = 0

        while cursor < bytes.count {
            var crlfPos: Int?
            var i = cursor
            while i + 1 < bytes.count {
                if bytes[i] == 0x0D && bytes[i + 1] == 0x0A {
                    crlfPos = i
                    break
                }
                i += 1
            }
            guard let lineEnd = crlfPos else {
                out.append(contentsOf: bytes[cursor...])
                break
            }
            let sizeStr = String(decoding: bytes[cursor..<lineEnd], as: UTF8.self)
                .split(separator: ";").first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkSize = Int(sizeStr, radix: 16) else {
                out.append(contentsOf: bytes[cursor...])
                break
            }
            if chunkSize == 0 { break }
            let dataStart = lineEnd + 2
            guard dataStart + chunkSize <= bytes.count else {
                if dataStart < bytes.count {
                    out.append(contentsOf: bytes[dataStart...])
                }
                break
            }
            out.append(contentsOf: bytes[dataStart..<(dataStart + chunkSize)])
            cursor = dataStart + chunkSize
            if cursor + 1 < bytes.count && bytes[cursor] == 0x0D && bytes[cursor + 1] == 0x0A {
                cursor += 2
            }
        }
        return String(decoding: out, as: UTF8.self)
    }
}
