//
//  PacketExpertAnalyzer.swift
//  limen
//
//  Stateful TCP sequence analyzer & Wireshark-style Expert Information engine:
//  retransmissions, fast retransmissions, dup ACKs, zero-window stalls, RSTs,
//  handshake iRTT, DNS/HTTP/TLS/ICMP warnings, and ARP duplicate-IP conflicts.
//

import Foundation

public enum ExpertSeverity: String, Sendable, Codable, Comparable, CaseIterable {
    case chat = "Chat"
    case note = "Note"
    case warn = "Warn"
    case error = "Error"

    public static func < (lhs: ExpertSeverity, rhs: ExpertSeverity) -> Bool {
        let order: [ExpertSeverity] = [.chat, .note, .warn, .error]
        guard let l = order.firstIndex(of: lhs), let r = order.firstIndex(of: rhs) else { return false }
        return l < r
    }
}

public enum ExpertGroup: String, Sendable, Codable {
    case sequence = "Sequence"
    case `protocol` = "Protocol"
    case response = "Response"
    case security = "Security"
    case arp = "ARP"
}

public struct ExpertInfoItem: Identifiable, Sendable, Codable, Equatable {
    public let id: Int
    public let packetNumber: Int
    public let relativeSeconds: Double
    public let severity: ExpertSeverity
    public let group: ExpertGroup
    public let protocolName: String
    public let title: String
    public let detail: String
    public let endpoints: String

    public init(
        id: Int,
        packetNumber: Int,
        relativeSeconds: Double,
        severity: ExpertSeverity,
        group: ExpertGroup,
        protocolName: String,
        title: String,
        detail: String,
        endpoints: String
    ) {
        self.id = id
        self.packetNumber = packetNumber
        self.relativeSeconds = relativeSeconds
        self.severity = severity
        self.group = group
        self.protocolName = protocolName
        self.title = title
        self.detail = detail
        self.endpoints = endpoints
    }
}

public struct ExpertSummaryGroup: Sendable, Codable, Equatable {
    public let severity: ExpertSeverity
    public let group: ExpertGroup
    public let protocolName: String
    public let title: String
    public let count: Int
    public let samplePackets: [Int]
}

public struct ExpertAnalysisReport: Sendable, Codable {
    public let totalPackets: Int
    public let errorCount: Int
    public let warnCount: Int
    public let noteCount: Int
    public let chatCount: Int
    public let retransmissionCount: Int
    public let duplicateAckCount: Int
    public let zeroWindowCount: Int
    public let rstCount: Int
    public let avgHandshakeRTTMs: Double?
    public let groups: [ExpertSummaryGroup]
    public let items: [ExpertInfoItem]
}

public enum PacketExpertAnalyzer {
    private struct DirState {
        var maxNextSeq: UInt32?
        var lastAck: UInt32?
        var dupAckCount = 0
        var lastWindow: UInt16 = 1
    }

    private struct HandshakeState {
        var synTime: Double?
        var synAckTime: Double?
        var clientKey: String?
        var complete = false
    }

    private struct PendingDNS {
        let packetNumber: Int
        let time: Double
        let queryName: String
        let endpoints: String
    }

    public static func analyze(packets: [DissectedPacket]) -> ExpertAnalysisReport {
        var items: [ExpertInfoItem] = []
        var nextItemID = 1

        func emit(
            _ pkt: DissectedPacket,
            severity: ExpertSeverity,
            group: ExpertGroup,
            proto: String,
            title: String,
            detail: String
        ) {
            let eps = pkt.sourcePort != nil && pkt.destinationPort != nil
                ? "\(pkt.source):\(pkt.sourcePort!) → \(pkt.destination):\(pkt.destinationPort!)"
                : "\(pkt.source) → \(pkt.destination)"
            items.append(ExpertInfoItem(
                id: nextItemID,
                packetNumber: pkt.number,
                relativeSeconds: pkt.relativeSeconds,
                severity: severity,
                group: group,
                protocolName: proto,
                title: title,
                detail: detail,
                endpoints: eps
            ))
            nextItemID += 1
        }

        var tcpDirs: [String: DirState] = [:]
        var handshakes: [String: HandshakeState] = [:]
        var handshakeRTTs: [Double] = []
        var pendingDNS: [String: PendingDNS] = [:]
        var arpClaims: [String: String] = [:]
        var synPortsBySource: [String: Set<UInt16>] = [:]
        var emittedScanSources = Set<String>()

        var retransCount = 0
        var dupAckCount = 0
        var zeroWinCount = 0
        var rstCount = 0

        for pkt in packets {
            if pkt.capturedLength < pkt.wireLength {
                emit(pkt, severity: .chat, group: .protocol, proto: pkt.topProtocol,
                     title: "Packet truncated by snaplen",
                     detail: "Captured \(pkt.capturedLength) of \(pkt.wireLength) bytes on wire.")
            }

            // TCP Stateful Analysis (typed fast path via tcpMeta, with field-scan fallback)
            if let sp = pkt.sourcePort, let dp = pkt.destinationPort {
                let tcpValues: (seq: UInt32, ack: UInt32, segLen: UInt32, win: UInt16, isSYN: Bool, isACK: Bool, isFIN: Bool, isRST: Bool)?
                if let tcpMeta = pkt.tcpMeta {
                    tcpValues = (
                        tcpMeta.seq,
                        tcpMeta.ack,
                        tcpMeta.payloadLength,
                        tcpMeta.window,
                        tcpMeta.isSYN,
                        tcpMeta.isACK,
                        tcpMeta.isFIN,
                        tcpMeta.isRST
                    )
                } else if let tcp = pkt.layers.first(where: { $0.protocolId == "tcp" }) {
                    tcpValues = (
                        tcp.fields.first(where: { $0.key == "tcp.seq" }).flatMap { UInt32($0.value) } ?? 0,
                        tcp.fields.first(where: { $0.key == "tcp.ack" }).flatMap { UInt32($0.value) } ?? 0,
                        tcp.fields.first(where: { $0.key == "tcp.len" }).flatMap { UInt32($0.value) } ?? 0,
                        tcp.fields.first(where: { $0.key == "tcp.window_size" }).flatMap { UInt16($0.value) } ?? 1,
                        tcp.fields.first(where: { $0.key == "tcp.flags.syn" })?.value == "1",
                        tcp.fields.first(where: { $0.key == "tcp.flags.ack" })?.value == "1",
                        tcp.fields.first(where: { $0.key == "tcp.flags.fin" })?.value == "1",
                        tcp.fields.first(where: { $0.key == "tcp.flags.rst" })?.value == "1"
                    )
                } else {
                    tcpValues = nil
                }

                if let tcpValues {
                let srcEP = "\(pkt.source):\(sp)"
                let dstEP = "\(pkt.destination):\(dp)"
                let dirKey = "\(srcEP)->\(dstEP)"
                let peerKey = "\(dstEP)->\(srcEP)"
                let flowKey = srcEP <= dstEP ? "\(srcEP)|\(dstEP)" : "\(dstEP)|\(srcEP)"

                let seq = tcpValues.seq
                let ack = tcpValues.ack
                let segLen = tcpValues.segLen
                let win = tcpValues.win

                let isSYN = tcpValues.isSYN
                let isACK = tcpValues.isACK
                let isFIN = tcpValues.isFIN
                let isRST = tcpValues.isRST

                let advanceLen = segLen &+ (isSYN ? 1 : 0) &+ (isFIN ? 1 : 0)

                // Handshake & iRTT tracking
                var hs = handshakes[flowKey] ?? HandshakeState()
                if isSYN && !isACK && !hs.complete {
                    hs.synTime = pkt.relativeSeconds
                    hs.clientKey = dirKey
                } else if isSYN && isACK && hs.synTime != nil && dirKey != hs.clientKey {
                    hs.synAckTime = pkt.relativeSeconds
                } else if isACK && !isSYN && !hs.complete, hs.synAckTime != nil, let synT = hs.synTime, dirKey == hs.clientKey {
                    hs.complete = true
                    let irttMs = max(0, (pkt.relativeSeconds - synT) * 1000.0)
                    handshakeRTTs.append(irttMs)
                    if irttMs > 200.0 {
                        emit(pkt, severity: .warn, group: .sequence, proto: "TCP",
                             title: "Slow TCP Handshake",
                             detail: "Initial handshake RTT was \(String(format: "%.1f ms", irttMs)) (> 200 ms).")
                    } else {
                        emit(pkt, severity: .chat, group: .sequence, proto: "TCP",
                             title: "TCP Connection Established",
                             detail: "iRTT = \(String(format: "%.1f ms", irttMs)).")
                    }
                }
                handshakes[flowKey] = hs

                // Zero Window & RST
                if isSYN && !isACK {
                    var portSet = synPortsBySource[pkt.source] ?? []
                    portSet.insert(dp)
                    synPortsBySource[pkt.source] = portSet
                    if portSet.count >= 6 && emittedScanSources.insert(pkt.source).inserted {
                        emit(pkt, severity: .error, group: .security, proto: "TCP",
                             title: "Potential TCP SYN Port Scan",
                             detail: "Source \(pkt.source) probed \(portSet.count)+ distinct destination ports.")
                    }
                }
                if isRST {
                    rstCount += 1
                    emit(pkt, severity: .warn, group: .sequence, proto: "TCP",
                         title: "TCP Connection Reset (RST)",
                         detail: "Peer forcibly reset the TCP stream (Seq=\(seq)).")
                } else if win == 0 {
                    zeroWinCount += 1
                    emit(pkt, severity: .warn, group: .sequence, proto: "TCP",
                         title: "TCP ZeroWindow",
                         detail: "Receiver advertised a 0-byte window, stalling sender throughput.")
                }

                // Duplicate ACKs (pure ACK without payload/SYN/FIN/RST)
                var ds = tcpDirs[dirKey] ?? DirState()
                let peer = tcpDirs[peerKey] ?? DirState()
                if isACK && advanceLen == 0 && !isRST {
                    if let prevAck = ds.lastAck, prevAck == ack, win == ds.lastWindow {
                        ds.dupAckCount += 1
                        dupAckCount += 1
                        if ds.dupAckCount == 2 {
                            emit(pkt, severity: .note, group: .sequence, proto: "TCP",
                                 title: "TCP Duplicate ACK",
                                 detail: "Dup ACK #\(ds.dupAckCount) for Ack=\(ack).")
                        } else if ds.dupAckCount >= 3 {
                            emit(pkt, severity: .warn, group: .sequence, proto: "TCP",
                                 title: "TCP Triple Duplicate ACK",
                                 detail: "Dup ACK #\(ds.dupAckCount) for Ack=\(ack) — likely packet loss.")
                        }
                    } else {
                        ds.dupAckCount = 1
                    }
                    ds.lastAck = ack
                } else if isACK {
                    ds.dupAckCount = 0
                    ds.lastAck = ack
                }
                ds.lastWindow = win

                // Retransmission / Keep-Alive / Out-of-Order
                if let maxNext = ds.maxNextSeq {
                    let diff = Int32(bitPattern: seq &- maxNext)
                    if segLen == 1 && !isSYN && !isFIN && diff == -1 {
                        emit(pkt, severity: .note, group: .sequence, proto: "TCP",
                             title: "TCP Keep-Alive",
                             detail: "1-byte keep-alive probe at Seq=\(seq).")
                    } else if advanceLen > 0 && diff < 0 {
                        retransCount += 1
                        if peer.dupAckCount >= 3 {
                            emit(pkt, severity: .error, group: .sequence, proto: "TCP",
                                 title: "TCP Fast Retransmission",
                                 detail: "Retransmitted Seq=\(seq) (\(advanceLen)B) following \(peer.dupAckCount) dup ACKs.")
                        } else {
                            emit(pkt, severity: .warn, group: .sequence, proto: "TCP",
                                 title: "TCP Retransmission",
                                 detail: "Re-sent Seq=\(seq) (\(advanceLen)B), expected \(maxNext).")
                        }
                    } else if advanceLen > 0 && diff > 0 {
                        emit(pkt, severity: .note, group: .sequence, proto: "TCP",
                             title: "TCP Out-Of-Order / Gap",
                             detail: "Received Seq=\(seq) ahead of expected \(maxNext) (gap \(diff)B).")
                    }
                    let segEnd = seq &+ advanceLen
                    if Int32(bitPattern: segEnd &- maxNext) > 0 {
                        ds.maxNextSeq = segEnd
                    }
                } else if advanceLen > 0 {
                    ds.maxNextSeq = seq &+ advanceLen
                }
                tcpDirs[dirKey] = ds
                }
            }

            // DNS Analysis
            if let dns = pkt.layers.first(where: { $0.protocolId == "dns" }) {
                let isResp = dns.fields.first(where: { $0.key == "dns.flags.response" })?.value == "1"
                let txid = dns.fields.first(where: { $0.key == "dns.id" })?.value ?? ""
                let qName = dns.fields.first(where: { $0.key == "dns.qry.name" })?.value ?? ""
                let key = pkt.source <= pkt.destination
                    ? "\(txid)|\(pkt.source)|\(pkt.destination)"
                    : "\(txid)|\(pkt.destination)|\(pkt.source)"
                if isResp {
                    pendingDNS.removeValue(forKey: key)
                    let rcode = dns.fields.first(where: { $0.key == "dns.flags.rcode" })?.value ?? "NOERROR"
                    if rcode == "NXDOMAIN" {
                        emit(pkt, severity: .note, group: .response, proto: "DNS",
                             title: "DNS NXDOMAIN",
                             detail: "Domain '\(qName)' does not exist.")
                    } else if rcode == "SERVFAIL" || rcode == "REFUSED" || rcode == "FORMERR" {
                        emit(pkt, severity: .warn, group: .response, proto: "DNS",
                             title: "DNS \(rcode)",
                             detail: "DNS server returned error \(rcode) for '\(qName)'.")
                    }
                } else if !txid.isEmpty {
                    pendingDNS[key] = PendingDNS(
                        packetNumber: pkt.number,
                        time: pkt.relativeSeconds,
                        queryName: qName,
                        endpoints: "\(pkt.source) → \(pkt.destination)"
                    )
                    let qType = dns.fields.first(where: { $0.key == "dns.qry.type" })?.value
                    if let threat = NetworkThreatAnalyzer.analyzeDomain(qName, recordType: qType, detectedAt: pkt.timestamp) {
                        emit(pkt, severity: .warn, group: .security, proto: "DNS",
                             title: threat.title,
                             detail: threat.detail)
                    }
                }
            }

            // HTTP Status Analysis
            if let http = pkt.layers.first(where: { $0.protocolId == "http" }),
               let codeStr = http.fields.first(where: { $0.key == "http.response.code" })?.value,
               let code = Int(codeStr) {
                if code >= 500 {
                    emit(pkt, severity: .warn, group: .response, proto: "HTTP",
                         title: "HTTP \(code) Server Error",
                         detail: pkt.info)
                } else if code >= 400 {
                    emit(pkt, severity: .note, group: .response, proto: "HTTP",
                         title: "HTTP \(code) Client Error",
                         detail: pkt.info)
                }
            }

            // TLS Deprecated Version Warning
            if let tls = pkt.layers.first(where: { $0.protocolId == "tls" }) {
                let ver = tls.fields.first(where: { $0.key == "tls.handshake.extensions.supported_version" })?.value
                    ?? tls.fields.first(where: { $0.key == "tls.record.version" })?.value
                    ?? ""
                if ver == "SSL 3.0" || ver == "TLS 1.0" || ver == "TLS 1.1" {
                    emit(pkt, severity: .warn, group: .security, proto: "TLS",
                         title: "Deprecated TLS Version (\(ver))",
                         detail: "Upgrade endpoint to TLS 1.2 or TLS 1.3.")
                }
            }

            // ICMP / ICMPv6 Errors
            if let icmp = pkt.layers.first(where: { $0.protocolId == "icmp" || $0.protocolId == "icmpv6" }),
               let typeStr = icmp.fields.first(where: { $0.key.hasSuffix(".type") })?.value {
                if typeStr.contains("Destination Unreachable") || typeStr.contains("Time Exceeded") {
                    emit(pkt, severity: .warn, group: .protocol, proto: icmp.protocolId.uppercased(),
                         title: typeStr,
                         detail: pkt.info)
                }
            }

            // ARP Duplicate IP Conflict
            if let arp = pkt.layers.first(where: { $0.protocolId == "arp" }),
               let spa = arp.fields.first(where: { $0.key == "arp.src.proto_ipv4" })?.value,
               let sha = arp.fields.first(where: { $0.key == "arp.src.hw_mac" })?.value,
               spa != "0.0.0.0", sha != "00:00:00:00:00:00" {
                let normMAC = sha.lowercased()
                if let existingMAC = arpClaims[spa], existingMAC != normMAC {
                    emit(pkt, severity: .error, group: .arp, proto: "ARP",
                         title: "ARP Duplicate IP Detected",
                         detail: "IP \(spa) claimed by both \(existingMAC) and \(normMAC).")
                } else {
                    arpClaims[spa] = normMAC
                }
            }
        }

        // Unanswered DNS queries older than 1.5s relative to end of capture
        let endRel = packets.last?.relativeSeconds ?? 0
        for pending in pendingDNS.values where endRel - pending.time > 1.5 {
            items.append(ExpertInfoItem(
                id: nextItemID,
                packetNumber: pending.packetNumber,
                relativeSeconds: pending.time,
                severity: .warn,
                group: .response,
                protocolName: "DNS",
                title: "Unanswered DNS Query",
                detail: "No response seen for '\(pending.queryName)' within \(String(format: "%.1fs", endRel - pending.time)).",
                endpoints: pending.endpoints
            ))
            nextItemID += 1
        }

        let sortedItems = items.sorted { a, b in
            if a.severity != b.severity { return a.severity > b.severity }
            return a.packetNumber < b.packetNumber
        }

        // Group summary
        struct GKey: Hashable { let sev: ExpertSeverity; let grp: ExpertGroup; let proto: String; let title: String }
        var groupMap: [GKey: [Int]] = [:]
        for item in sortedItems {
            let k = GKey(sev: item.severity, grp: item.group, proto: item.protocolName, title: item.title)
            groupMap[k, default: []].append(item.packetNumber)
        }
        let groups = groupMap.map { k, pkts in
            ExpertSummaryGroup(
                severity: k.sev,
                group: k.grp,
                protocolName: k.proto,
                title: k.title,
                count: pkts.count,
                samplePackets: Array(pkts.prefix(5))
            )
        }.sorted {
            if $0.severity != $1.severity { return $0.severity > $1.severity }
            if $0.count != $1.count { return $0.count > $1.count }
            return $0.title < $1.title
        }

        let avgHandshake = handshakeRTTs.isEmpty ? nil : (handshakeRTTs.reduce(0, +) / Double(handshakeRTTs.count))
        return ExpertAnalysisReport(
            totalPackets: packets.count,
            errorCount: sortedItems.filter { $0.severity == .error }.count,
            warnCount: sortedItems.filter { $0.severity == .warn }.count,
            noteCount: sortedItems.filter { $0.severity == .note }.count,
            chatCount: sortedItems.filter { $0.severity == .chat }.count,
            retransmissionCount: retransCount,
            duplicateAckCount: dupAckCount,
            zeroWindowCount: zeroWinCount,
            rstCount: rstCount,
            avgHandshakeRTTMs: avgHandshake,
            groups: groups,
            items: sortedItems
        )
    }
}
