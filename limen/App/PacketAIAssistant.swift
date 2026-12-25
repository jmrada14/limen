//
//  PacketAIAssistant.swift
//  limen
//
//  On-device Apple Foundation Models (`FoundationModels`) AI Copilot embedded directly inside
//  Packet Analyzer (⌘6), equipped with 6 live packet-analysis tools (`filter_packets`,
//  `inspect_packet_detail`, `follow_packet_stream`, `analyze_packet_threats`,
//  `extract_field_values`, `get_capture_statistics`), live selected-frame/stream grounding,
//  1-click interactive UI actions (apply `-Y` filter, jump to frame, open stream, PF block),
//  and a deterministic local engine fallback when Apple Intelligence is disabled.
//

import Combine
import Foundation
import os
import SwiftUI
#if canImport(FoundationModels)
import FoundationModels
#endif

private let pktAILogger = Logger(subsystem: "com.ks.limen", category: "PacketAI")

// MARK: - Interactive Packet Analyzer AI Actions & Message Models

struct PacketAIAction: Identifiable, Equatable {
    enum Kind: Equatable {
        case applyDisplayFilter(String)
        case selectPacket(Int)
        case openStream(Int)
        case blockIP(String)
        case quarantineSandbox(String)
    }

    let id: String
    let label: String
    let detail: String
    let icon: String
    let kind: Kind

    var requiresConfirmation: Bool {
        switch kind {
        case .blockIP, .quarantineSandbox:
            return true
        case .applyDisplayFilter, .selectPacket, .openStream:
            return false
        }
    }
}

struct PacketAIMessage: Identifiable, Equatable {
    enum Role: Equatable {
        case user
        case assistant
    }

    let id: UUID
    let role: Role
    var content: String
    var usedTools: [String]
    var actions: [PacketAIAction]
    let timestamp: Date

    init(
        id: UUID = UUID(),
        role: Role,
        content: String,
        usedTools: [String] = [],
        actions: [PacketAIAction] = [],
        timestamp: Date = Date()
    ) {
        self.id = id
        self.role = role
        self.content = content
        self.usedTools = usedTools
        self.actions = actions
        self.timestamp = timestamp
    }
}

// MARK: - Shared 6-Tool Packet Analysis Bridge (Used by Apple FM Tools + Local Fallback)

@MainActor
final class PacketAIToolBridge {
    weak var packetStore: PacketAnalyzerStore?
    weak var desktopStore: LimenDesktopStore?
    var activePacketNumber: Int?
    var activeStreamID: Int?
    var onToolCall: ((String) -> Void)?
    var onProposeAction: ((PacketAIAction) -> Void)?

    // 1. `filter_packets`
    func filterPackets(displayFilter: String, limit: Int = 10) async -> String {
        onToolCall?("filter_packets")
        guard let pStore = packetStore else { return "Packet store unavailable." }
        let all = pStore.allPackets
        guard !all.isEmpty else { return "No packet capture is currently loaded." }

        let expr = displayFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !expr.isEmpty else {
            return "Pass a non-empty Wireshark-style display filter expression (e.g. 'dns', 'tls', 'http', 'tcp.flags.rst == 1')."
        }

        let compiledResult = await Task.detached(priority: .userInitiated) { () -> Result<[DissectedPacket], Error> in
            do {
                let compiled = try DisplayFilter.compile(expr)
                return .success(all.filter { compiled.matches($0) })
            } catch {
                return .failure(error)
            }
        }.value

        switch compiledResult {
        case .failure(let err):
            return "Invalid display filter '\(expr)': \(err.localizedDescription)"
        case .success(let matched):
            onProposeAction?(PacketAIAction(
                id: "filter-\(expr)",
                label: "Filter: \(expr.prefix(26))",
                detail: "Apply display filter '\(expr)' to the Packet Analyzer table.",
                icon: "line.3.horizontal.decrease.circle",
                kind: .applyDisplayFilter(expr)
            ))
            if matched.isEmpty {
                return "0 packets matched '\(expr)' out of \(all.count) packets."
            }
            if let first = matched.first {
                onProposeAction?(PacketAIAction(
                    id: "pkt-\(first.number)",
                    label: "Frame #\(first.number)",
                    detail: "Jump to Frame #\(first.number) in the 3-pane inspector.",
                    icon: "arrow.right.circle",
                    kind: .selectPacket(first.number)
                ))
            }
            let capped = max(1, min(15, limit))
            var lines: [String] = ["Matched \(matched.count)/\(all.count) packets for '\(expr)':"]
            for p in matched.prefix(capped) {
                let src = p.sourcePort.map { "\(p.source):\($0)" } ?? p.source
                let dst = p.destinationPort.map { "\(p.destination):\($0)" } ?? p.destination
                let proc = p.processName.map { " [\($0)]" } ?? ""
                lines.append("#\(p.number) +\(String(format: "%.3f", p.relativeSeconds))s \(src) -> \(dst) \(p.topProtocol) (\(p.wireLength)B) \(p.info)\(proc)")
            }
            if matched.count > capped {
                lines.append("... (\(matched.count - capped) more matching frames)")
            }
            return Self.clamp(lines.joined(separator: "\n"))
        }
    }

    // 2. `inspect_packet_detail`
    func inspectPacketDetail(packetNumber: Int) async -> String {
        onToolCall?("inspect_packet_detail")
        guard let pStore = packetStore else { return "Packet store unavailable." }
        let all = pStore.allPackets
        guard !all.isEmpty else { return "No packet capture is currently loaded." }

        let targetNum = packetNumber > 0 ? packetNumber : (activePacketNumber ?? all.first?.number ?? 1)
        guard let pkt = all.first(where: { $0.number == targetNum }) else {
            return "Frame #\(targetNum) not found (capture contains \(all.count) frames)."
        }

        onProposeAction?(PacketAIAction(
            id: "pkt-\(pkt.number)",
            label: "Frame #\(pkt.number)",
            detail: "Select Frame #\(pkt.number) in the 3-pane Packet Inspector.",
            icon: "arrow.right.circle",
            kind: .selectPacket(pkt.number)
        ))

        if let streamHit = StreamReassembler.streamID(for: pkt, in: all) {
            onProposeAction?(PacketAIAction(
                id: "stream-\(streamHit.id)",
                label: "Stream #\(streamHit.id)",
                detail: "Open reassembled \(streamHit.transport.rawValue) Stream #\(streamHit.id).",
                icon: "arrow.left.arrow.right",
                kind: .openStream(streamHit.id)
            ))
        }

        var lines: [String] = []
        let src = pkt.sourcePort.map { "\(pkt.source):\($0)" } ?? pkt.source
        let dst = pkt.destinationPort.map { "\(pkt.destination):\($0)" } ?? pkt.destination
        let procTag = pkt.processName.map { " | Process: \($0)" + (pkt.pid.map { " (PID \($0))" } ?? "") } ?? ""
        lines.append("Frame #\(pkt.number) (+\(String(format: "%.6f", pkt.relativeSeconds))s, \(pkt.wireLength) B): \(src) -> \(dst) [\(pkt.topProtocol)]\(procTag)")
        lines.append("Summary: \(pkt.info)")

        for layer in pkt.layers {
            lines.append("Layer \(layer.title) [bytes \(layer.span.offset)..\(layer.span.endOffset)]:")
            for f in layer.fields.prefix(12) {
                lines.append("  \(f.key) (\(f.label)): \(f.value)")
            }
        }

        if let expertItems = pStore.expertReport?.items.filter({ $0.packetNumber == pkt.number }), !expertItems.isEmpty {
            lines.append("Expert Findings on Frame #\(pkt.number):")
            for item in expertItems {
                lines.append("  [\(item.severity.rawValue)] \(item.title) — \(item.detail)")
            }
        }

        // Printable ASCII payload preview (safe, bounded)
        let ascii = pkt.rawBytes.dropFirst(min(pkt.rawBytes.count, 34)).prefix(180).map { b -> Character in
            (b >= 32 && b <= 126) ? Character(UnicodeScalar(b)) : "."
        }
        if !ascii.isEmpty {
            lines.append("Payload ASCII preview: \(String(ascii))")
        }
        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1100)
    }

    // 3. `follow_packet_stream`
    func followPacketStream(streamId: Int, packetNumber: Int) async -> String {
        onToolCall?("follow_packet_stream")
        guard let pStore = packetStore else { return "Packet store unavailable." }
        let all = pStore.allPackets
        guard !all.isEmpty else { return "No packet capture is currently loaded." }

        var resolvedStreamID: Int? = streamId >= 0 ? streamId : nil
        if resolvedStreamID == nil {
            let targetPktNum = packetNumber > 0 ? packetNumber : activePacketNumber
            if let num = targetPktNum, let pkt = all.first(where: { $0.number == num }) {
                resolvedStreamID = StreamReassembler.streamID(for: pkt, in: all)?.id
            }
        }
        if resolvedStreamID == nil {
            resolvedStreamID = activeStreamID ?? pStore.streams.first?.streamId
        }
        guard let sid = resolvedStreamID else {
            return "No reassemblable TCP/UDP streams found in this capture."
        }

        let rendered = await Task.detached(priority: .userInitiated) { () -> (StreamSummary, String, Int)? in
            guard let stream = StreamReassembler.followStream(packets: all, streamId: sid) else { return nil }
            let text = StreamReassembler.renderStream(stream, format: .ascii, redactSecrets: true)
            return (stream.summary, text, stream.retransmittedSegmentsSkipped)
        }.value

        guard let (summary, transcript, skippedRetrans) = rendered else {
            return "Stream #\(sid) could not be reassembled (valid stream IDs: 0..\(max(0, pStore.streams.count - 1)))."
        }

        onProposeAction?(PacketAIAction(
            id: "stream-\(sid)",
            label: "Stream #\(sid)",
            detail: "Open Stream #\(sid) (\(summary.clientEndpoint) ↔ \(summary.serverEndpoint)) in Streams view.",
            icon: "arrow.left.arrow.right",
            kind: .openStream(sid)
        ))

        var lines: [String] = []
        lines.append("Stream #\(sid) [\(summary.transport.rawValue) / \(summary.applicationProtocol)]: \(summary.clientEndpoint) <-> \(summary.serverEndpoint)")
        lines.append("Packets: \(summary.packetCount) | Payload: \(summary.totalPayloadBytes) B (client \(summary.clientBytes) B, server \(summary.serverBytes) B) | RetransSkipped: \(skippedRetrans)")
        if let sni = summary.serverName {
            lines.append("Server Name (SNI/Host): \(sni)")
        }
        if let proc = summary.processName {
            lines.append("Owning Process: \(proc)" + (summary.pid.map { " (PID \($0))" } ?? ""))
        }
        let cleanTranscript = transcript.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanTranscript.isEmpty {
            lines.append("Payload: (handshake/control packets only — 0 application payload bytes)")
        } else {
            lines.append("Transcript (secrets redacted):\n\(cleanTranscript.prefix(650))")
        }
        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1100)
    }

    // 4. `analyze_packet_threats`
    func analyzePacketThreats(focus: String) async -> String {
        onToolCall?("analyze_packet_threats")
        guard let pStore = packetStore else { return "Packet store unavailable." }
        let all = pStore.allPackets
        guard !all.isEmpty else { return "No packet capture is currently loaded." }

        let hostnames = desktopStore?.resolvedHostnames ?? [:]
        let sandboxes = desktopStore?.sandboxes ?? []
        let cachedExpert = pStore.expertReport

        let (nids, iocHits, expert) = await Task.detached(priority: .userInitiated) { () -> ([NetworkThreatFinding], [ThreatIntelHit], ExpertAnalysisReport) in
            let threats = NetworkThreatAnalyzer.analyzePackets(all)
            let hits = ThreatIntelService.shared.evaluateTelemetry(connections: [], resolvedHostnames: hostnames, packets: all)
            let exp = cachedExpert ?? PacketExpertAnalyzer.analyze(packets: all)
            return (threats, hits, exp)
        }.value

        var lines: [String] = []
        lines.append("Capture Security & Anomaly Audit (\(all.count) packets):")
        lines.append("Expert Info: errors=\(expert.errorCount), warnings=\(expert.warnCount), retrans=\(expert.retransmissionCount), dupACK=\(expert.duplicateAckCount), zeroWin=\(expert.zeroWindowCount), RST=\(expert.rstCount)")
        lines.append("Passive NIDS Findings: \(nids.count) | Threat Intel IOC Hits: \(iocHits.count)")

        for hit in iocHits.prefix(5) {
            lines.append("- [IOC \(hit.indicator.severity.rawValue)] \(hit.indicator.label) (\(hit.indicator.value)): \(hit.context)")
            if let ip = hit.relatedAddress, FirewallContainmentService.validateIPOrCIDR(ip) != nil {
                proposeContainment(forIP: ip, sandboxes: sandboxes, reason: hit.indicator.label)
            }
        }

        for t in nids.prefix(6) {
            lines.append("- [NIDS \(t.severity.rawValue) • \(t.kind.rawValue)] \(t.title): \(t.detail)")
            if let ip = t.relatedAddress, FirewallContainmentService.validateIPOrCIDR(ip) != nil {
                proposeContainment(forIP: ip, sandboxes: sandboxes, reason: t.title)
            }
        }

        for item in expert.items.filter({ $0.severity >= ExpertSeverity.warn }).prefix(6) {
            lines.append("- [Expert \(item.severity.rawValue)] Frame #\(item.packetNumber) (\(item.protocolName)): \(item.title) — \(item.detail)")
            onProposeAction?(PacketAIAction(
                id: "pkt-\(item.packetNumber)",
                label: "Frame #\(item.packetNumber)",
                detail: "Jump to Frame #\(item.packetNumber): \(item.title)",
                icon: "exclamationmark.triangle",
                kind: .selectPacket(item.packetNumber)
            ))
        }

        if expert.rstCount > 0 {
            onProposeAction?(PacketAIAction(
                id: "filter-rst",
                label: "Filter: tcp.flags.rst == 1",
                detail: "Filter capture to \(expert.rstCount) TCP RST packet(s).",
                icon: "line.3.horizontal.decrease.circle",
                kind: .applyDisplayFilter("tcp.flags.rst == 1")
            ))
        }

        if nids.isEmpty && iocHits.isEmpty && expert.errorCount == 0 && expert.warnCount == 0 {
            lines.append("No NIDS threats, Threat Intel IOC hits, or Expert warnings/errors detected in this capture.")
        }
        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1100)
    }

    // 5. `extract_field_values`
    func extractFieldValues(fieldKey: String) async -> String {
        onToolCall?("extract_field_values")
        guard let pStore = packetStore else { return "Packet store unavailable." }
        let all = pStore.allPackets
        guard !all.isEmpty else { return "No packet capture is currently loaded." }

        let normalizedKey = Self.normalizeFieldAlias(fieldKey)
        guard !normalizedKey.isEmpty else {
            return "Specify a field key such as 'dns.qry.name', 'tls.handshake.extensions_server_name' ('sni'), 'tls.handshake.ja3', 'http.host', 'ip.dst', or 'proc.name'."
        }

        var counts: [String: Int] = [:]
        var firstPacketForValue: [String: Int] = [:]
        for pkt in all {
            for val in PacketFieldExtractor.values(for: normalizedKey, in: pkt) {
                let trimmed = val.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                counts[trimmed, default: 0] += 1
                if firstPacketForValue[trimmed] == nil {
                    firstPacketForValue[trimmed] = pkt.number
                }
            }
        }

        if counts.isEmpty {
            return "No packets in the current capture contain non-empty values for field '\(normalizedKey)'."
        }

        let sorted = counts.sorted {
            if $0.value != $1.value { return $0.value > $1.value }
            return $0.key < $1.key
        }

        var lines: [String] = ["Distinct values for '\(normalizedKey)' (\(sorted.count) unique across \(all.count) packets):"]
        for (val, count) in sorted.prefix(12) {
            let firstNum = firstPacketForValue[val].map { " (first: #\($0))" } ?? ""
            let iocNote: String
            if let hit = ThreatIntelService.shared.matchDomain(val) ?? ThreatIntelService.shared.matchIP(val) ?? ThreatIntelService.shared.matchJA3(val) {
                iocNote = " [IOC HIT: \(hit.label)]"
            } else {
                iocNote = ""
            }
            lines.append("- \(val): \(count) pkt(s)\(firstNum)\(iocNote)")
        }

        if let topVal = sorted.first?.key {
            let safeExpr = "\(normalizedKey) == \"\(topVal.replacingOccurrences(of: "\"", with: ""))\""
            if (try? DisplayFilter.compile(safeExpr)) != nil {
                onProposeAction?(PacketAIAction(
                    id: "filter-field-\(normalizedKey)",
                    label: "Filter: \(topVal.prefix(22))",
                    detail: "Filter table by \(safeExpr)",
                    icon: "line.3.horizontal.decrease.circle",
                    kind: .applyDisplayFilter(safeExpr)
                ))
            }
        }
        return Self.clamp(lines.joined(separator: "\n"))
    }

    // 6. `get_capture_statistics`
    func getCaptureStatistics() async -> String {
        onToolCall?("get_capture_statistics")
        guard let pStore = packetStore else { return "Packet store unavailable." }
        let all = pStore.allPackets
        guard !all.isEmpty else { return "No packet capture is currently loaded." }

        let stats = pStore.packetStats ?? PacketStatisticsEngine.analyze(packets: all)
        var lines: [String] = []
        lines.append("Capture '\(pStore.packetFileName ?? "live")': \(stats.totalPackets) pkts, \(LimenCore.formatBytes(UInt64(max(0, stats.totalBytes)))), duration \(String(format: "%.3f s", stats.durationSeconds))")
        lines.append("Throughput (vDSP): avg \(LimenCore.formatBytesPerSecond(stats.avgBytesPerSecond)), peak \(LimenCore.formatBytesPerSecond(stats.peakBytesPerSecond))")

        let protos = stats.protocolHierarchy.prefix(8).map {
            "\($0.protocolId.uppercased())=\($0.packets) (\(String(format: "%.1f%%", $0.packetPercent)))"
        }.joined(separator: ", ")
        if !protos.isEmpty {
            lines.append("Protocols: \(protos)")
        }

        lines.append("L7 Counts: DNS queries=\(stats.dns.queries) (top: \(stats.dns.topDomains.prefix(4).joined(separator: ", "))), TLS ClientHellos=\(stats.tls.clientHellos) (top SNI: \(stats.tls.topSNI.prefix(4).joined(separator: ", "))), HTTP reqs=\(stats.http.requests) (top hosts: \(stats.http.topHosts.prefix(4).joined(separator: ", ")))")

        if !stats.conversations.isEmpty {
            lines.append("Top Conversations:")
            for c in stats.conversations.prefix(6) {
                let proc = c.processName.map { " [\($0)]" } ?? ""
                lines.append("- [\(c.transport)] \(c.endpointA) <-> \(c.endpointB): \(c.totalPackets) pkts, \(LimenCore.formatBytes(UInt64(max(0, c.totalBytes))))\(proc)")
            }
        }
        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1100)
    }

    private func proposeContainment(forIP ip: String, sandboxes: [AgentSandboxInstance], reason: String) {
        if let sbx = sandboxes.first(where: { $0.ipAddress == ip }) {
            onProposeAction?(PacketAIAction(
                id: "quarantine-sbx-\(sbx.id)",
                label: "Quarantine \(sbx.id) (PF)",
                detail: "Quarantine Apple Container VM '\(sbx.id)' (\(ip)) in PF anchor \(FirewallContainmentService.pfAnchorName) (\(reason)).",
                icon: "flame.fill",
                kind: .quarantineSandbox(sbx.id)
            ))
        } else if ip != "127.0.0.1" && ip != "::1" && !ip.hasPrefix("192.168.64.1") {
            onProposeAction?(PacketAIAction(
                id: "block-ip-\(ip)",
                label: "Block \(ip) (PF)",
                detail: "Block \(ip) for 1 hour in PF anchor \(FirewallContainmentService.pfAnchorName) (\(reason)).",
                icon: "flame.fill",
                kind: .blockIP(ip)
            ))
        }
    }

    static func normalizeFieldAlias(_ raw: String) -> String {
        let k = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch k {
        case "sni", "server_name", "tls.sni":
            return "tls.handshake.extensions_server_name"
        case "ja3", "tls.ja3":
            return "tls.handshake.ja3"
        case "dns", "domain", "domains", "dns.query":
            return "dns.qry.name"
        case "host", "http_host":
            return "http.host"
        case "uri", "url", "path":
            return "http.request.uri"
        case "status", "http.status":
            return "http.response.code"
        case "process", "proc":
            return "proc.name"
        default:
            return k
        }
    }

    static func clamp(_ text: String, maxChars: Int = 920) -> String {
        guard text.count > maxChars else { return text }
        return String(text.prefix(maxChars - 16)) + "\n...(truncated)"
    }
}

// MARK: - Native Apple FoundationModels `@Generable` Packet Tools

#if canImport(FoundationModels)
private struct FilterPacketsTool: Tool {
    let name = "filter_packets"
    let description = "Run a Wireshark-style display filter (-Y) against the loaded packet capture (examples: 'dns', 'tls', 'http', 'arp', 'tcp.flags.rst == 1', 'ip.addr == 192.168.64.5', 'frame contains \"Bearer\"') and return matching frames."
    let bridge: PacketAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Wireshark-style display filter expression such as 'dns', 'tls', 'http', 'tcp.flags.rst == 1', or 'ip.dst == 1.1.1.1'")
        var displayFilter: String
        @Guide(description: "Maximum number of matching packets to list (1-15)")
        var limit: Int
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.filterPackets(displayFilter: arguments.displayFilter, limit: arguments.limit)
    }
}

private struct InspectPacketDetailTool: Tool {
    let name = "inspect_packet_detail"
    let description = "Deep-inspect a single packet frame by packetNumber (or pass 0 for the user's currently selected packet): full L2-L7 protocol layers, dissected fields (TLS SNI/JA3, DNS, HTTP, TCP flags/seq/ack), process attribution, Expert Info, and ASCII payload."
    let bridge: PacketAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "1-based packet frame number to inspect, or 0 for the currently selected packet")
        var packetNumber: Int
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectPacketDetail(packetNumber: arguments.packetNumber)
    }
}

private struct FollowPacketStreamTool: Tool {
    let name = "follow_packet_stream"
    let description = "Reassemble a TCP/UDP/HTTP stream transcript (with sensitive auth headers redacted). Pass streamId >= 0, or pass streamId = -1 and a packetNumber to follow that packet's stream."
    let bridge: PacketAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "0-based stream ID to follow, or -1 to look up by packetNumber")
        var streamId: Int
        @Guide(description: "1-based packet number when streamId is -1, or 0 for currently selected packet/stream")
        var packetNumber: Int
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.followPacketStream(streamId: arguments.streamId, packetNumber: arguments.packetNumber)
    }
}

private struct AnalyzePacketThreatsTool: Tool {
    let name = "analyze_packet_threats"
    let description = "Audit the loaded packet capture for security threats and anomalies: passive NIDS (DNS DGA/tunneling entropy, suspicious JA3, port scans, ARP spoofing, cleartext credentials), offline Threat Intel IOC matches, and Expert Info errors/warnings (TCP RSTs, zero-window stalls, retransmissions)."
    let bridge: PacketAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Focus area such as 'all', 'nids', 'expert', 'dns', or 'tls'")
        var focus: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.analyzePacketThreats(focus: arguments.focus)
    }
}

private struct ExtractFieldValuesTool: Tool {
    let name = "extract_field_values"
    let description = "Aggregate unique values and packet counts across the capture for a protocol field such as 'dns.qry.name', 'tls.handshake.extensions_server_name' ('sni'), 'tls.handshake.ja3', 'http.host', 'http.request.uri', 'ip.dst', 'ip.src', or 'proc.name'."
    let bridge: PacketAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Field key to extract and count across all packets, e.g. 'dns.qry.name', 'sni', 'tls.handshake.ja3', 'http.host', 'ip.dst', or 'proc.name'")
        var fieldKey: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.extractFieldValues(fieldKey: arguments.fieldKey)
    }
}

private struct GetCaptureStatisticsTool: Tool {
    let name = "get_capture_statistics"
    let description = "Get overall capture statistics: protocol hierarchy breakdown, top TCP/UDP conversations by bytes, vDSP average/peak throughput, and DNS/TLS/HTTP activity summaries."
    let bridge: PacketAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Pass 'summary' to retrieve full protocol, conversation, and L7 statistics")
        var scope: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.getCaptureStatistics()
    }
}
#endif

// MARK: - Packet Analyzer AI Copilot ViewModel

@MainActor
final class PacketAIAssistant: ObservableObject {
    @Published var isDrawerOpen: Bool = false
    @Published var messages: [PacketAIMessage] = []
    @Published var isGenerating: Bool = false
    @Published var availability: AppleFMAvailability = .unavailable("Checking Apple Foundation Models…")
    @Published var errorMessage: String?

    private var generationTask: Task<Void, Never>?
    private let toolBridge = PacketAIToolBridge()
    #if canImport(FoundationModels)
    private var session: LanguageModelSession?
    #endif

    private static let systemInstructions = """
    You are Limen Packet AI, an expert Wireshark-class network packet analyst running 100% locally on macOS Apple Silicon.
    You have 6 live read-only packet tools operating on the user's loaded capture:
    - inspect_packet_detail (packetNumber or 0 for currently selected frame -> full L2-L7 layers, fields, process, ASCII preview)
    - filter_packets (Wireshark -Y filter like 'dns', 'tls', 'http', 'arp', 'tcp.flags.rst == 1', 'ip.addr == ...')
    - follow_packet_stream (reassemble TCP/UDP/HTTP stream by streamId or packetNumber)
    - analyze_packet_threats (run NIDS DGA/JA3/ARP/scan detectors, Threat Intel IOCs, and TCP Expert Info errors/RSTs/retransmits)
    - extract_field_values (aggregate unique values + counts for 'dns.qry.name', 'sni', 'tls.handshake.ja3', 'http.host', 'ip.dst', 'proc.name')
    - get_capture_statistics (protocol hierarchy, top conversations, vDSP throughput, DNS/TLS/HTTP totals)

    Rules:
    - Always call the appropriate tool(s) to inspect exact packet fields, streams, filters, or threats before answering.
    - Reference exact frame numbers (#N), endpoints (IP:port), hostnames/SNIs, JA3 hashes, or stream IDs from tool output.
    - When the user asks to filter or find specific traffic, call `filter_packets` so an interactive Apply Filter chip is offered.
    - Keep answers concise, technical, and scannable (under 170 words with short bullet points).
    """

    init() {
        refreshAvailability()
    }

    func refreshAvailability() {
        #if canImport(FoundationModels)
        switch SystemLanguageModel.default.availability {
        case .available:
            availability = .available
        case .unavailable(let reason):
            switch reason {
            case .deviceNotEligible:
                availability = .unavailable("Using deterministic local packet engine (Mac not eligible for Apple FM).")
            case .appleIntelligenceNotEnabled:
                availability = .unavailable("Enable Apple Intelligence in System Settings for LLM synthesis (local packet engine active).")
            case .modelNotReady:
                availability = .unavailable("Apple Foundation Model is preparing (local packet engine active).")
            @unknown default:
                availability = .unavailable("Apple Foundation Models unavailable (local packet engine active).")
            }
        }
        #else
        availability = .unavailable("Local packet engine active.")
        #endif
    }

    func prewarmIfAvailable() {
        refreshAvailability()
        guard availability.isAvailable else { return }
        #if canImport(FoundationModels)
        ensureSession().prewarm()
        #endif
    }

    func resetConversation() {
        stopGenerating()
        messages.removeAll()
        errorMessage = nil
        #if canImport(FoundationModels)
        session = nil
        #endif
    }

    func stopGenerating() {
        generationTask?.cancel()
        generationTask = nil
        isGenerating = false
    }

    #if canImport(FoundationModels)
    private func makeTools() -> [any Tool] {
        [
            InspectPacketDetailTool(bridge: toolBridge),
            FilterPacketsTool(bridge: toolBridge),
            FollowPacketStreamTool(bridge: toolBridge),
            AnalyzePacketThreatsTool(bridge: toolBridge),
            ExtractFieldValuesTool(bridge: toolBridge),
            GetCaptureStatisticsTool(bridge: toolBridge),
        ]
    }

    private func ensureSession() -> LanguageModelSession {
        if let existing = session {
            return existing
        }
        let created = LanguageModelSession(tools: makeTools(), instructions: Self.systemInstructions)
        session = created
        return created
    }
    #endif

    func ask(
        question: String,
        packetStore: PacketAnalyzerStore,
        desktopStore: LimenDesktopStore?,
        selectedPacket: DissectedPacket?,
        selectedStreamID: Int?
    ) {
        let trimmed = question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isGenerating else { return }

        if !isDrawerOpen {
            isDrawerOpen = true
        }

        errorMessage = nil
        refreshAvailability()

        messages.append(PacketAIMessage(role: .user, content: trimmed))
        let assistantId = UUID()
        messages.append(PacketAIMessage(id: assistantId, role: .assistant, content: ""))
        isGenerating = true

        toolBridge.packetStore = packetStore
        toolBridge.desktopStore = desktopStore
        toolBridge.activePacketNumber = selectedPacket?.number
        toolBridge.activeStreamID = selectedStreamID
        toolBridge.onToolCall = { [weak self] toolName in
            self?.appendUsedTool(id: assistantId, toolLabel: toolName)
        }
        toolBridge.onProposeAction = { [weak self] action in
            self?.appendAction(id: assistantId, action: action)
        }

        if packetStore.allPackets.isEmpty {
            updateMessage(
                id: assistantId,
                content: "No packet capture is loaded yet. Click **Open PCAP**, **Sample**, or **Capture** in the toolbar first, then ask me anything about the frames, streams, DNS/TLS handshakes, or anomalies."
            )
            isGenerating = false
            return
        }

        guard availability.isAvailable else {
            generationTask = Task { [weak self] in
                guard let self else { return }
                let fallbackText = await self.runDeterministicLocalAnalysis(
                    question: trimmed,
                    selectedPacket: selectedPacket,
                    selectedStreamID: selectedStreamID
                )
                if !Task.isCancelled {
                    self.updateMessage(id: assistantId, content: fallbackText)
                }
                self.isGenerating = false
                self.generationTask = nil
            }
            return
        }

        #if canImport(FoundationModels)
        let contextHeader = buildPacketGroundingContext(
            packetStore: packetStore,
            selectedPacket: selectedPacket,
            selectedStreamID: selectedStreamID
        )
        let prompt = """
        [CAPTURE CONTEXT]
        \(contextHeader)

        [USER QUESTION]
        \(trimmed)
        """

        let activeSession = ensureSession()
        generationTask = Task { [weak self] in
            guard let self else { return }
            do {
                let finalText = try await self.runStreaming(session: activeSession, prompt: prompt, assistantId: assistantId)
                if finalText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !Task.isCancelled {
                    let resp = try await activeSession.respond(to: prompt)
                    self.updateMessage(id: assistantId, content: resp.content)
                }
            } catch let genError as LanguageModelSession.GenerationError {
                if !Task.isCancelled {
                    switch genError {
                    case .exceededContextWindowSize:
                        let fresh = LanguageModelSession(tools: self.makeTools(), instructions: Self.systemInstructions)
                        self.session = fresh
                        do {
                            let retry = try await self.runStreaming(session: fresh, prompt: prompt, assistantId: assistantId)
                            if retry.isEmpty {
                                let resp = try await fresh.respond(to: prompt)
                                self.updateMessage(id: assistantId, content: resp.content)
                            }
                        } catch {
                            let fallback = await self.runDeterministicLocalAnalysis(question: trimmed, selectedPacket: selectedPacket, selectedStreamID: selectedStreamID)
                            self.updateMessage(id: assistantId, content: fallback)
                        }
                    case .guardrailViolation:
                        let fallback = await self.runDeterministicLocalAnalysis(question: trimmed, selectedPacket: selectedPacket, selectedStreamID: selectedStreamID)
                        self.updateMessage(id: assistantId, content: fallback)
                    default:
                        pktAILogger.error("PacketAI GenerationError: \(genError.localizedDescription)")
                        let fallback = await self.runDeterministicLocalAnalysis(question: trimmed, selectedPacket: selectedPacket, selectedStreamID: selectedStreamID)
                        self.updateMessage(id: assistantId, content: fallback)
                    }
                }
            } catch {
                if !Task.isCancelled {
                    let fallback = await self.runDeterministicLocalAnalysis(question: trimmed, selectedPacket: selectedPacket, selectedStreamID: selectedStreamID)
                    self.updateMessage(id: assistantId, content: fallback)
                }
            }
            self.isGenerating = false
            self.generationTask = nil
        }
        #else
        isGenerating = false
        #endif
    }

    #if canImport(FoundationModels)
    private func runStreaming(
        session: LanguageModelSession,
        prompt: String,
        assistantId: UUID
    ) async throws -> String {
        let stream = session.streamResponse(to: prompt)
        var latest = ""
        for try await partial in stream {
            if Task.isCancelled { break }
            let text = partial.content
            if !text.isEmpty {
                latest = text
                updateMessage(id: assistantId, content: text)
            }
        }
        return latest
    }
    #endif

    // MARK: - Deterministic Local Engine Fallback (Works Even Without Apple Intelligence)

    private func runDeterministicLocalAnalysis(
        question: String,
        selectedPacket: DissectedPacket?,
        selectedStreamID: Int?
    ) async -> String {
        let lower = question.lowercased()

        // Explicit `#N` or "frame N" / "packet N" / "this frame" / "selected packet"
        if let explicitFrame = Self.extractFrameNumber(from: lower) {
            return await toolBridge.inspectPacketDetail(packetNumber: explicitFrame)
        }
        if lower.contains("selected") || lower.contains("this packet") || lower.contains("this frame") || lower.contains("explain frame") {
            return await toolBridge.inspectPacketDetail(packetNumber: selectedPacket?.number ?? 1)
        }
        if lower.contains("stream") || lower.contains("follow") || lower.contains("conversation transcript") {
            let sid = Self.extractStreamNumber(from: lower) ?? selectedStreamID ?? -1
            return await toolBridge.followPacketStream(streamId: sid, packetNumber: selectedPacket?.number ?? 0)
        }
        if lower.contains("ja3") {
            return await toolBridge.extractFieldValues(fieldKey: "tls.handshake.ja3")
        }
        if lower.contains("sni") || lower.contains("domain") || lower.contains("hostname") || lower.contains("dns") {
            let dns = await toolBridge.extractFieldValues(fieldKey: "dns.qry.name")
            let sni = await toolBridge.extractFieldValues(fieldKey: "tls.handshake.extensions_server_name")
            return "\(dns)\n\n\(sni)"
        }
        if lower.contains("rst") || lower.contains("retrans") || lower.contains("error") || lower.contains("threat") || lower.contains("suspicious") || lower.contains("anomaly") || lower.contains("ioc") {
            return await toolBridge.analyzePacketThreats(focus: "all")
        }
        if lower.contains("http") {
            return await toolBridge.filterPackets(displayFilter: "http", limit: 10)
        }
        if lower.contains("tls") {
            return await toolBridge.filterPackets(displayFilter: "tls", limit: 10)
        }
        let stats = await toolBridge.getCaptureStatistics()
        let threats = await toolBridge.analyzePacketThreats(focus: "all")
        return "\(stats)\n\n\(threats)"
    }

    private static func extractFrameNumber(from text: String) -> Int? {
        let pattern = "(?:#|frame\\s+|packet\\s+)([0-9]{1,6})"
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: text) else {
            return nil
        }
        return Int(text[range])
    }

    private static func extractStreamNumber(from text: String) -> Int? {
        let pattern = "stream\\s*#?([0-9]{1,5})"
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: text) else {
            return nil
        }
        return Int(text[range])
    }

    // MARK: - Grounding Context Builder

    private func buildPacketGroundingContext(
        packetStore: PacketAnalyzerStore,
        selectedPacket: DissectedPacket?,
        selectedStreamID: Int?
    ) -> String {
        var lines: [String] = []
        let filterNote = packetStore.displayFilterText.isEmpty
            ? "none (showing all \(packetStore.allPackets.count) pkts)"
            : "'\(packetStore.displayFilterText)' (\(packetStore.filteredPackets.count)/\(packetStore.allPackets.count) pkts)"
        lines.append("File: \(packetStore.packetFileName ?? "live-capture") | Total: \(packetStore.allPackets.count) pkts | Active Filter: \(filterNote) | Streams: \(packetStore.streams.count)")

        if let exp = packetStore.expertReport {
            lines.append("Expert Counts: errors=\(exp.errorCount), warnings=\(exp.warnCount), retrans=\(exp.retransmissionCount), RST=\(exp.rstCount), zeroWin=\(exp.zeroWindowCount)")
        }
        if !packetStore.packetThreats.isEmpty {
            lines.append("NIDS Alerts: \(packetStore.packetThreats.count) (\(packetStore.packetThreats.prefix(2).map(\.title).joined(separator: "; ")))")
        }
        if let pkt = selectedPacket {
            let src = pkt.sourcePort.map { "\(pkt.source):\($0)" } ?? pkt.source
            let dst = pkt.destinationPort.map { "\(pkt.destination):\($0)" } ?? pkt.destination
            let proc = pkt.processName.map { " proc=\($0)" } ?? ""
            lines.append("Selected Packet: Frame #\(pkt.number) \(src) -> \(dst) [\(pkt.topProtocol), \(pkt.wireLength)B]\(proc) \(pkt.info)")
        }
        if let sid = selectedStreamID {
            lines.append("Selected Stream ID: #\(sid)")
        }
        return lines.joined(separator: "\n")
    }

    private func appendUsedTool(id: UUID, toolLabel: String) {
        if let idx = messages.firstIndex(where: { $0.id == id }),
           !messages[idx].usedTools.contains(toolLabel) {
            messages[idx].usedTools.append(toolLabel)
        }
    }

    private func appendAction(id: UUID, action: PacketAIAction) {
        if let idx = messages.firstIndex(where: { $0.id == id }),
           messages[idx].actions.count < 4,
           !messages[idx].actions.contains(where: { $0.id == action.id }) {
            messages[idx].actions.append(action)
        }
    }

    private func updateMessage(id: UUID, content: String) {
        if let idx = messages.firstIndex(where: { $0.id == id }) {
            messages[idx].content = content
        }
    }
}
