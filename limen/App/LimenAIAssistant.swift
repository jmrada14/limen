//
//  LimenAIAssistant.swift
//  limen
//
//  Native on-device Apple Foundation Models (`FoundationModels`) defensive network security
//  assistant with live read-only Tool calling, prewarming, compact telemetry grounding,
//  and streaming responses.
//

import Combine
import Foundation
import os
import SwiftUI
#if canImport(FoundationModels)
import FoundationModels
#endif

private let aiLogger = Logger(subsystem: "com.ks.limen", category: "AI")

struct ProposedDefenseAction: Identifiable, Equatable {
    enum ActionKind: Equatable {
        case blockIP(String)
        case shieldPort(UInt16, String)
        case suspendProcess(Int32, String)
        case scanProcess(Int32, String)
        case quarantineSandbox(String)
        case stopSandbox(String)
        case allowSandboxDestination(sandboxName: String, target: String, port: UInt16?, proto: String)
        case blockSandboxDestination(sandboxName: String, target: String, port: UInt16?, proto: String)
    }

    let id: String
    let label: String
    let detail: String
    let icon: String
    let kind: ActionKind
}

struct AssistantMessage: Identifiable, Equatable {
    enum Role: Equatable {
        case user
        case assistant
    }

    let id: UUID
    let role: Role
    var content: String
    var usedTools: [String]
    var proposedActions: [ProposedDefenseAction]
    let timestamp: Date

    init(
        id: UUID = UUID(),
        role: Role,
        content: String,
        usedTools: [String] = [],
        proposedActions: [ProposedDefenseAction] = [],
        timestamp: Date = Date()
    ) {
        self.id = id
        self.role = role
        self.content = content
        self.usedTools = usedTools
        self.proposedActions = proposedActions
        self.timestamp = timestamp
    }
}

enum AppleFMAvailability: Equatable {
    case available
    case unavailable(String)

    var isAvailable: Bool {
        if case .available = self { return true }
        return false
    }

    var badgeText: String {
        switch self {
        case .available: return "Apple FM • On-Device"
        case .unavailable: return "Apple FM Unavailable"
        }
    }

    var detailText: String {
        switch self {
        case .available:
            return "100% local on-device inference via Apple Foundation Models with 9 live defensive tools & human-approved host + sandbox containment playbooks."
        case .unavailable(let reason):
            return reason
        }
    }
}

// MARK: - Live Tool Bridge & Native FoundationModels Tools

#if canImport(FoundationModels)
@MainActor
final class LimenAIToolBridge {
    weak var desktopStore: LimenDesktopStore?
    weak var packetStore: PacketAnalyzerStore?
    var onToolCall: ((String) -> Void)?
    var onProposeAction: ((ProposedDefenseAction) -> Void)?

    func inspectProcess(pid: Int, nameQuery: String) async -> String {
        onToolCall?("inspect_process")
        guard let store = desktopStore else { return "Telemetry store unavailable." }

        let target: Process?
        if pid > 0 {
            target = store.processes.first(where: { $0.id == Int32(pid) })
        } else {
            let q = nameQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !q.isEmpty else { return "Provide a PID > 0 or non-empty nameQuery." }
            target = store.processes
                .filter { $0.name.lowercased().contains(q) }
                .sorted { $0.cpuUsage > $1.cpuUsage }
                .first
        }

        guard let proc = target else {
            return pid > 0 ? "No running process with PID \(pid)." : "No running process matching '\(nameQuery)'."
        }

        let procPid = proc.id
        let startTime = proc.startTime
        let execPath = proc.path
        let ancestry = HostSecurityAuditor.processAncestry(for: procPid, in: store.processes)
        let (trust, sha) = await Task.detached(priority: .utility) {
            let t = CodeSignatureInspector.inspect(pid: procPid, startTime: startTime)
            let h = execPath.flatMap { HostSecurityAuditor.sha256Hex(forFileAtPath: $0) }
            return (t, h)
        }.value

        let ports = store.detailedPorts
            .filter { $0.pid == procPid && $0.state == .listening }
            .prefix(5)
            .map { ":\($0.number)/\($0.proto.rawValue)(\($0.isLANExposed ? "LAN" : "LOCAL"))" }
        let extConns = store.connectionRows
            .filter { $0.pid == procPid && $0.state == .established && $0.remoteAddress != "127.0.0.1" && $0.remoteAddress != "::1" }
            .prefix(5)
            .map { "\($0.remoteAddress):\($0.remotePort)" }

        var lines: [String] = []
        lines.append("\(proc.name) (PID \(proc.id), PPID \(proc.parentId), user=\(proc.user), CPU=\(LimenCore.formatPercent(proc.cpuUsage)), Mem=\(LimenCore.formatBytes(proc.memoryBytes)))")
        if !ancestry.isEmpty {
            lines.append("Ancestry: " + ancestry.map { "\($0.name)(\($0.pid))" }.joined(separator: " -> "))
        }
        if let execPath {
            lines.append("Path: \(execPath)")
        }
        lines.append("Trust: \(trust.summary) | HardenedRT=\(trust.isHardenedRuntime)")
        if let sha {
            lines.append("SHA-256: \(sha.prefix(24))...")
        }
        if !ports.isEmpty {
            lines.append("Listening: " + ports.joined(separator: ", "))
        }
        if !extConns.isEmpty {
            lines.append("External: " + extConns.joined(separator: ", "))
        }
        let safety = ProcessSafety.classify(name: proc.name, pid: proc.id, userId: proc.userId)
        if safety != .critical && safety != .system {
            onProposeAction?(ProposedDefenseAction(
                id: "suspend-\(proc.id)",
                label: "Suspend \(proc.name) (PID \(proc.id))",
                detail: "Freeze PID \(proc.id) in memory with SIGSTOP for inspection.",
                icon: "pause.circle",
                kind: .suspendProcess(proc.id, proc.name)
            ))
        }
        if proc.path != nil {
            onProposeAction?(ProposedDefenseAction(
                id: "scan-\(proc.id)",
                label: "Scan \(proc.name) IOCs",
                detail: "Run ARM64 NEON signature & entitlement scan on PID \(proc.id).",
                icon: "doc.viewfinder",
                kind: .scanProcess(proc.id, proc.name)
            ))
        }
        return Self.clamp(lines.joined(separator: "\n"))
    }

    func inspectPort(port: Int) async -> String {
        onToolCall?("inspect_port")
        guard let store = desktopStore else { return "Telemetry store unavailable." }

        let matches: [DetailedPort]
        if port > 0 && port <= 65535 {
            matches = store.detailedPorts.filter { Int($0.number) == port }
        } else {
            matches = store.detailedPorts
                .filter { $0.state == .listening && $0.isLANExposed }
                .sorted { $0.number < $1.number }
        }

        if matches.isEmpty {
            return port > 0 ? "No socket found for port \(port)." : "No LAN-exposed listening ports found."
        }

        var lines: [String] = []
        for dp in matches.prefix(10) {
            let scope = dp.state == .listening ? (dp.isLANExposed ? "LAN" : "LOCAL") : dp.state.rawValue
            let trustSummary: String
            if let pid = dp.pid, pid > 0 {
                trustSummary = CodeSignatureInspector.inspect(pid: pid, startTime: dp.process?.startTime).status.rawValue
            } else {
                trustSummary = "Unknown"
            }
            lines.append(":\(dp.number)/\(dp.proto.rawValue) [\(scope),\(dp.safetyLevel.label)] \(dp.processName ?? "unknown") PID=\(dp.pid.map(String.init) ?? "-") trust=\(trustSummary) conns=\(dp.connectionCount)")
        }
        if matches.count > 10 {
            lines.append("... (\(matches.count - 10) more)")
        }
        if let firstLAN = matches.first(where: { $0.state == .listening && $0.isLANExposed }) {
            onProposeAction?(ProposedDefenseAction(
                id: "shield-\(firstLAN.number)-\(firstLAN.proto.rawValue)",
                label: "Shield :\(firstLAN.number)/\(firstLAN.proto.rawValue) on LAN",
                detail: "Allow loopback (lo0) only and drop LAN access via PF anchor.",
                icon: "flame.fill",
                kind: .shieldPort(firstLAN.number, firstLAN.proto.rawValue)
            ))
        }
        return Self.clamp(lines.joined(separator: "\n"))
    }

    func queryConnections(filter: String) async -> String {
        onToolCall?("query_connections")
        guard let store = desktopStore else { return "Telemetry store unavailable." }

        let q = filter.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var candidates = store.connectionRows.filter { row in
            if q.isEmpty {
                return row.state == .established &&
                    row.remoteAddress != "127.0.0.1" &&
                    row.remoteAddress != "::1" &&
                    row.remoteAddress != "*"
            }
            let host = store.resolvedHostnames[row.remoteAddress]?.lowercased() ?? ""
            return (row.processName?.lowercased().contains(q) ?? false)
                || row.remoteAddress.lowercased().contains(q)
                || host.contains(q)
                || "\(row.remotePort)".contains(q)
                || "\(row.localPort)".contains(q)
        }

        if candidates.isEmpty {
            return q.isEmpty ? "No active external established connections." : "No connections matching '\(filter)'."
        }

        // Deduplicate repetitive identical process -> remoteEndpoint tuples
        var seen = Set<String>()
        candidates = candidates.filter { row in
            seen.insert("\(row.processName ?? "-")|\(row.remoteAddress):\(row.remotePort)").inserted
        }

        let slice = Array(candidates.prefix(12))
        var lines: [String] = []
        for row in slice {
            let hostStr = store.resolvedHostnames[row.remoteAddress].map { " (\($0))" } ?? ""
            let trust = row.pid.flatMap { $0 > 0 ? CodeSignatureInspector.inspect(pid: $0).status.rawValue : nil } ?? "-"
            lines.append("\(row.processName ?? "unknown")[\(row.pid.map(String.init) ?? "-"),\(trust)] \(row.state.rawValue) -> \(row.remoteAddress):\(row.remotePort)\(hostStr)")
        }
        if candidates.count > slice.count {
            lines.append("... (\(candidates.count - slice.count) more)")
        }
        if let firstExt = slice.first, FirewallContainmentService.validateIPOrCIDR(firstExt.remoteAddress) != nil {
            onProposeAction?(ProposedDefenseAction(
                id: "block-\(firstExt.remoteAddress)",
                label: "Block \(firstExt.remoteAddress) (PF)",
                detail: "Block traffic to/from \(firstExt.remoteAddress) for 1 hour in PF anchor.",
                icon: "flame.fill",
                kind: .blockIP(firstExt.remoteAddress)
            ))
        }
        return Self.clamp(lines.joined(separator: "\n"))
    }

    func queryPackets(displayFilter: String) async -> String {
        onToolCall?("query_packets")
        guard let pStore = packetStore else { return "Packet store unavailable." }
        let all = pStore.allPackets
        guard !all.isEmpty else { return "No packet capture is currently loaded." }

        let expr = displayFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if expr.isEmpty {
            var lines: [String] = ["Capture '\(pStore.packetFileName ?? "capture")': \(all.count) packets"]
            if let exp = pStore.expertReport {
                lines.append("Expert: errors=\(exp.errorCount), warnings=\(exp.warnCount), retrans=\(exp.retransmissionCount), rst=\(exp.rstCount), zeroWin=\(exp.zeroWindowCount)")
                for item in exp.items.prefix(5) {
                    lines.append("- #\(item.packetNumber) [\(item.severity.rawValue)] \(item.title)")
                }
            }
            if let stats = pStore.packetStats {
                let topProtos = stats.protocolHierarchy.prefix(5).map { "\($0.protocolId)=\($0.packets)" }.joined(separator: ", ")
                if !topProtos.isEmpty {
                    lines.append("Protocols: \(topProtos)")
                }
            }
            return Self.clamp(lines.joined(separator: "\n"))
        }

        let matchedResult = await Task.detached(priority: .userInitiated) { () -> Result<[DissectedPacket], Error> in
            do {
                let compiled = try DisplayFilter.compile(expr)
                return .success(all.filter { compiled.matches($0) })
            } catch {
                return .failure(error)
            }
        }.value

        switch matchedResult {
        case .failure(let err):
            return "Invalid display filter '\(expr)': \(err.localizedDescription)"
        case .success(let matched):
            if matched.isEmpty {
                return "0 packets matched '\(expr)' out of \(all.count)."
            }
            var lines: [String] = ["Matched \(matched.count)/\(all.count) packets for '\(expr)':"]
            for pkt in matched.prefix(10) {
                let procTag = pkt.processName.map { " [\($0)]" } ?? ""
                lines.append("#\(pkt.number) \(pkt.source) -> \(pkt.destination) \(pkt.topProtocol) \(pkt.info)\(procTag)")
            }
            return Self.clamp(lines.joined(separator: "\n"))
        }
    }

    func inspectHostSecurity(section: String) async -> String {
        onToolCall?("inspect_host_security")
        guard let store = desktopStore else { return "Telemetry store unavailable." }

        if store.hardeningReport == nil {
            await store.refreshHostSecurity()
        }

        let focus = section.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var lines: [String] = []

        if focus.isEmpty || focus == "all" || focus == "hardening" {
            if let report = store.hardeningReport {
                lines.append("Hardening Score: \(report.score)/100 (\(report.passingCount) pass, \(report.warningCount) warn, \(report.failingCount) fail)")
                for check in report.checks {
                    lines.append("- [\(check.status.rawValue)] \(check.title): \(check.summary)")
                }
            }
        }

        if focus.isEmpty || focus == "all" || focus == "persistence" {
            let flagged = store.persistenceItems.filter { $0.riskLevel != .trusted }
            lines.append("Persistence: \(store.persistenceItems.count) total, \(flagged.count) flagged")
            for item in flagged.prefix(6) {
                let reasons = item.riskReasons.joined(separator: "; ")
                lines.append("- [\(item.riskLevel.rawValue)] \(item.label) (\(item.trustInfo.status.rawValue)) \(reasons)")
            }
        }

        if focus.isEmpty || focus == "all" || focus == "baseline" {
            if let b = store.knownGoodBaseline {
                lines.append("Baseline saved \(b.createdAt.formatted(date: .abbreviated, time: .shortened)): \(b.approvedLANPorts.count) LAN ports, \(b.approvedPersistence.count) persistence entries")
            } else {
                lines.append("Baseline: none saved")
            }
            if !store.baselineDrifts.isEmpty {
                lines.append("Drifts (\(store.baselineDrifts.count)):")
                for d in store.baselineDrifts.prefix(5) {
                    lines.append("- [\(d.severity.rawValue)] \(d.title): \(d.detail)")
                }
            } else {
                lines.append("Drifts: none")
            }
        }

        return Self.clamp(lines.joined(separator: "\n"))
    }

    func inspectActiveDefense(section: String) async -> String {
        onToolCall?("inspect_active_defense")
        guard let store = desktopStore else { return "Telemetry store unavailable." }

        let focus = section.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var lines: [String] = []
        lines.append("Lockdown=\(store.isLockdownEnabled), PF Rules=\(store.firewallRules.count), Suspended=\(store.suspendedProcesses.count), FIM=\(store.isFIMActive)(\(store.fimEvents.count) events)")

        if focus.isEmpty || focus == "all" || focus == "nids" || focus == "intel" {
            lines.append("NIDS=\(store.networkThreats.count), IOC Hits=\(store.threatIntelHits.count)")
            for hit in store.threatIntelHits.prefix(4) {
                lines.append("- [IOC:\(hit.indicator.severity.rawValue)] \(hit.indicator.label): \(hit.context)")
                if let ip = hit.relatedAddress, FirewallContainmentService.validateIPOrCIDR(ip) != nil {
                    onProposeAction?(ProposedDefenseAction(
                        id: "block-\(ip)",
                        label: "Block \(ip) (PF)",
                        detail: "Block IOC-matched IP \(ip) for 1 hour in PF anchor.",
                        icon: "flame.fill",
                        kind: .blockIP(ip)
                    ))
                }
            }
            for threat in store.networkThreats.prefix(4) {
                lines.append("- [NIDS:\(threat.severity.rawValue)] \(threat.title): \(threat.detail)")
            }
        }

        if focus.isEmpty || focus == "all" || focus == "privacy" || focus == "fim" {
            if let priv = store.privacyState {
                lines.append("Privacy: Mic=\(priv.microphoneActive), Cam=\(priv.cameraActive), ExtNICs=\(priv.externalNetworkInterfaces.count), Tunnels=\(priv.activeTunnelInterfaces.count)")
            }
            for ev in store.fimEvents.prefix(4) {
                lines.append("- [FIM:\(ev.changeType.rawValue)] \(ev.path)")
            }
        }

        if focus.isEmpty || focus == "all" || focus == "logs" {
            lines.append("Unified Logs: \(store.securityLogEvents.count) security events")
            for ev in store.securityLogEvents.prefix(4) {
                lines.append("- [\(ev.category.rawValue)] \(ev.processName): \(ev.message.prefix(80))")
            }
        }

        return Self.clamp(lines.joined(separator: "\n"))
    }

    func scanProcessIOCs(pid: Int, nameQuery: String) async -> String {
        onToolCall?("scan_process_iocs")
        guard let store = desktopStore else { return "Telemetry store unavailable." }

        let target: Process?
        if pid > 0 {
            target = store.processes.first(where: { $0.id == Int32(pid) })
        } else {
            let q = nameQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            target = store.processes.first(where: { !q.isEmpty && $0.name.lowercased().contains(q) })
        }
        guard let proc = target, let path = proc.path else {
            return "Process not found or has no readable executable path."
        }
        guard let report = await store.scanProcessBinary(pid: proc.id) else {
            return "Could not scan PID \(proc.id)."
        }

        var lines: [String] = []
        lines.append("IOC Scan: \(proc.name) (PID \(proc.id)) risk=\(report.riskScore)/100 in \(String(format: "%.2f ms", report.scanDurationMs))")
        lines.append("Trust: \(report.trustInfo.summary)")
        if let hit = report.intelHit {
            lines.append("INTEL HIT: \(hit.label) (\(hit.value))")
        }
        if !report.trustInfo.riskyEntitlements.isEmpty {
            lines.append("Risky Entitlements: \(report.trustInfo.riskyEntitlements.joined(separator: "; "))")
        }
        lines.append(report.matchedSignatures.isEmpty
                     ? "NEON Signatures: none matched"
                     : "NEON Signatures: \(report.matchedSignatures.joined(separator: ", "))")
        lines.append("Path: \(path)")
        return Self.clamp(lines.joined(separator: "\n"))
    }

    func inspectSandboxes(filter: String) async -> String {
        onToolCall?("inspect_sandboxes")
        guard let store = desktopStore else { return "Telemetry store unavailable." }

        let q = filter.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var lines: [String] = []
        let kernelTag = store.pfKernelStatus.map {
            "KernelPF(populated=\($0.isAnchorPopulated),rules=\($0.loadedRules.count),tables=\($0.tables.count))"
        } ?? "KernelPF(unverified)"
        lines.append("Apple Container Runtime: \(store.containerRuntimeState.status.rawValue) | Total=\(store.sandboxes.count) | Running=\(store.runningSandboxCount) | Networks=\(store.containerNetworks.count) | PFPolicies=\(store.sandboxPolicies.count) | \(kernelTag)")

        let matching = store.sandboxes.filter { s in
            q.isEmpty || s.id.lowercased().contains(q) || (s.agentId?.lowercased().contains(q) ?? false) || (s.preset?.lowercased().contains(q) ?? false)
        }
        for s in matching.prefix(8) {
            let pol = store.sandboxPolicies[s.id]
            let rulesPreview = pol?.rules.prefix(4).map { "\($0.action.rawValue):\($0.displayTarget)" }.joined(separator: ",") ?? ""
            let polTag = pol.map {
                " fw=\($0.egressMode.rawValue)(lanBlock=\($0.blockPrivateLAN),autoQ=\($0.autoQuarantineOnThreat),rules=[\(rulesPreview)])"
            } ?? " fw=none"
            let ttlTag = s.remainingTTLSeconds().map { rem in
                rem <= 0 ? " ttl=EXPIRED" : " ttl=\(AppleContainerService.formatTTLDuration(rem))"
            } ?? ""
            let portsTag = s.publishedPorts.isEmpty ? "" : " ports=[\(s.publishedPorts.joined(separator: ","))]"
            lines.append("- \(s.id) [\(s.status)] preset=\(s.preset ?? "-") agent=\(s.agentId ?? "-") ip=\(s.ipAddress ?? "-") net=\(s.networkName ?? "-") ro=\(s.readOnlyRootFS)\(ttlTag)\(portsTag)\(polTag)")

            if s.isRunning {
                if s.ipAddress != nil && pol?.egressMode != .quarantined {
                    onProposeAction?(ProposedDefenseAction(
                        id: "quarantine-sbx-\(s.id)",
                        label: "Quarantine \(s.id) (PF)",
                        detail: "Drop all traffic to/from sandbox '\(s.id)' (\(s.ipAddress ?? "vmnet")) in PF anchor \(FirewallContainmentService.pfAnchorName).",
                        icon: "flame.fill",
                        kind: .quarantineSandbox(s.id)
                    ))
                }
                onProposeAction?(ProposedDefenseAction(
                    id: "stop-sbx-\(s.id)",
                    label: "Stop \(s.id) VM",
                    detail: "Gracefully stop Apple Container VM '\(s.id)'.",
                    icon: "stop.circle",
                    kind: .stopSandbox(s.id)
                ))
            }
        }
        if let audit = store.lastStageOutAudit {
            lines.append("Last NEON Stage-Out Gate: passed=\(audit.passed), files=\(audit.scannedFileCount), threats=\(audit.threatFindings.count), symlinks=\(audit.blockedSymlinks.count)")
        }
        let recentTraces = store.sandboxTraces.filter { q.isEmpty || $0.sandboxName.lowercased().contains(q) }.prefix(4)
        if !recentTraces.isEmpty {
            lines.append("Recent Traces:")
            for ev in recentTraces {
                lines.append("- [\(ev.eventType.rawValue)] \(ev.sandboxName): \(ev.summary.prefix(80))")
            }
        }
        return Self.clamp(lines.joined(separator: "\n"))
    }

    func inspectSandboxTraffic(sandboxQuery: String) async -> String {
        onToolCall?("inspect_sandbox_traffic")
        guard let store = desktopStore else { return "Telemetry store unavailable." }
        let packets = packetStore?.allPackets ?? []
        guard !packets.isEmpty else {
            return "No live or loaded packet capture available yet. Start Glass-Box capture in Agent Sandboxes (⌘0) or Packet Analyzer (⌘6) first."
        }

        let q = sandboxQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let targets = store.sandboxes.filter { s in
            guard s.ipAddress != nil else { return false }
            return q.isEmpty || s.id.lowercased().contains(q) || (s.ipAddress?.lowercased() == q)
        }

        guard !targets.isEmpty else {
            return q.isEmpty
                ? "No running sandboxes with a vmnet IP to correlate against \(packets.count) captured packets."
                : "No running sandbox with a vmnet IP matched '\(sandboxQuery)'."
        }

        var lines: [String] = []
        for s in targets.prefix(4) {
            guard let ip = s.ipAddress else { continue }
            let summary = SandboxTrafficInspector.analyze(
                packets: packets,
                forVMIP: ip,
                gatewayIP: s.gateway,
                resolvedHostnames: store.resolvedHostnames
            )
            lines.append("Sandbox \(s.id) (VM \(ip)): \(summary.totalPackets) pkts, \(LimenCore.formatBytes(UInt64(max(0, summary.totalBytes))))")
            if summary.shouldAutoQuarantine, let reason = summary.autoQuarantineReason {
                lines.append("  ALERT AUTO-QUARANTINE TRIGGER: \(reason)")
                onProposeAction?(ProposedDefenseAction(
                    id: "quarantine-sbx-\(s.id)",
                    label: "Quarantine \(s.id) (PF)",
                    detail: "Quarantine VM \(ip) in PF due to threat trigger: \(reason)",
                    icon: "flame.fill",
                    kind: .quarantineSandbox(s.id)
                ))
            }
            if summary.destinations.isEmpty {
                lines.append("  No external destinations observed in current capture.")
            } else {
                for dest in summary.destinations.prefix(6) {
                    let ja3Tag = dest.ja3.map { " ja3=\($0.prefix(12))" } ?? ""
                    let flagTag = dest.isThreatFlagged ? " [THREAT: \(dest.threatReason ?? "flagged")]" : ""
                    lines.append("  - [\(dest.appProtocol)] \(dest.displayEndpoint) (\(dest.packetCount) pkts)\(ja3Tag)\(flagTag)")

                    if dest.isThreatFlagged {
                        onProposeAction?(ProposedDefenseAction(
                            id: "sbx-block-\(s.id)-\(dest.id)",
                            label: "Block \(dest.suggestedRuleTarget) in \(s.id)",
                            detail: "Add PF egress BLOCK rule for \(dest.displayEndpoint) on sandbox '\(s.id)'.",
                            icon: "hand.raised.fill",
                            kind: .blockSandboxDestination(
                                sandboxName: s.id,
                                target: dest.suggestedRuleTarget,
                                port: dest.port,
                                proto: dest.proto
                            )
                        ))
                    } else {
                        onProposeAction?(ProposedDefenseAction(
                            id: "sbx-allow-\(s.id)-\(dest.id)",
                            label: "Allow \(dest.suggestedRuleTarget) in \(s.id)",
                            detail: "Learn PF allowlist rule for \(dest.displayEndpoint) on sandbox '\(s.id)'.",
                            icon: "checkmark.shield",
                            kind: .allowSandboxDestination(
                                sandboxName: s.id,
                                target: dest.suggestedRuleTarget,
                                port: dest.port,
                                proto: dest.proto
                            )
                        ))
                    }
                }
            }
        }
        return Self.clamp(lines.joined(separator: "\n"))
    }

    private static func clamp(_ text: String, maxChars: Int = 880) -> String {
        guard text.count > maxChars else { return text }
        return String(text.prefix(maxChars - 16)) + "\n...(truncated)"
    }
}

private struct InspectProcessTool: Tool {
    let name = "inspect_process"
    let description = "Inspect a running process by PID or name: metrics, parent ancestry chain, executable path, SHA-256 hash, code signature trust, listening ports, and external sockets."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Process ID (PID) to inspect, or 0 to search by process name")
        var pid: Int
        @Guide(description: "Process name substring when pid is 0, otherwise empty string")
        var nameQuery: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectProcess(pid: arguments.pid, nameQuery: arguments.nameQuery)
    }
}

private struct InspectPortTool: Tool {
    let name = "inspect_port"
    let description = "Inspect a TCP/UDP port binding (1-65535) with scope, safety classification, owning PID, and code signature trust. Pass 0 to list all LAN-exposed listening ports."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "TCP or UDP port number (1-65535), or 0 to list all LAN-exposed listening ports")
        var port: Int
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectPort(port: arguments.port)
    }
}

private struct QueryConnectionsTool: Tool {
    let name = "query_connections"
    let description = "Query active network sockets filtered by process name, IP, hostname, or port. Pass empty string for top external established connections."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Filter matching process name, IP, hostname, or port; empty string for top external connections")
        var filter: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.queryConnections(filter: arguments.filter)
    }
}

private struct QueryPacketsTool: Tool {
    let name = "query_packets"
    let description = "Query the loaded packet capture using a Wireshark-style display filter (e.g., 'dns', 'http', 'arp', 'tcp.flags.rst == 1') or pass empty string for capture summary and Expert Info."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Display filter expression such as 'dns', 'http', 'arp', 'tcp.flags.rst == 1', or empty string for capture summary")
        var displayFilter: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.queryPackets(displayFilter: arguments.displayFilter)
    }
}

private struct InspectHostSecurityTool: Tool {
    let name = "inspect_host_security"
    let description = "Inspect macOS host hardening controls (SIP, FileVault, Gatekeeper, Firewall, Stealth Mode, SSH, VNC, XProtect), LaunchAgent/Daemon persistence findings, and baseline drift."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Focus area: 'hardening', 'persistence', 'baseline', or 'all'")
        var section: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectHostSecurity(section: arguments.section)
    }
}

private struct InspectActiveDefenseTool: Tool {
    let name = "inspect_active_defense"
    let description = "Inspect PF firewall rules, emergency lockdown state, suspended PIDs, NIDS findings (DNS DGA/tunneling, JA3, beaconing, port scans), offline Threat Intel hits, FIM mutations, mic/camera privacy state, and Unified Log security alerts."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Section: 'nids', 'intel', 'privacy', 'fim', 'logs', or 'all'")
        var section: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectActiveDefense(section: arguments.section)
    }
}

private struct ScanProcessIOCsTool: Tool {
    let name = "scan_process_iocs"
    let description = "Run the ARM64 NEON binary IOC signature scanner, SHA-256 intel lookup, and Mach-O risky entitlement audit on a running process by PID or name."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Process ID (PID) to scan, or 0 to search by name")
        var pid: Int
        @Guide(description: "Process name substring when pid is 0, otherwise empty string")
        var nameQuery: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.scanProcessIOCs(pid: arguments.pid, nameQuery: arguments.nameQuery)
    }
}

private struct InspectSandboxesTool: Tool {
    let name = "inspect_sandboxes"
    let description = "Inspect native Apple Container runtime status, active AI agent sandboxes (preset, agent ID, vmnet IP, RO rootfs, TTL lease, per-sandbox PF firewall policies, kernel PF verification, NEON stage-out audit), and recent sandbox trace events."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Optional filter by sandbox name, agent ID, or preset; empty string for all")
        var filter: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectSandboxes(filter: arguments.filter)
    }
}

private struct InspectSandboxTrafficTool: Tool {
    let name = "inspect_sandbox_traffic"
    let description = "Inspect Glass-Box captured network traffic for running sandbox VMs: DNS queries, TLS SNI hostnames, JA3 fingerprints, HTTP hosts, NIDS/Threat Intel auto-quarantine triggers, and candidate PF allowlist/block rules."
    let bridge: LimenAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Optional sandbox name or VM IP filter; empty string to analyze all running sandboxes")
        var sandboxQuery: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectSandboxTraffic(sandboxQuery: arguments.sandboxQuery)
    }
}
#endif

// MARK: - Assistant ViewModel

@MainActor
final class LimenAIAssistant: ObservableObject {
    @Published var messages: [AssistantMessage] = []
    @Published var isGenerating = false
    @Published var availability: AppleFMAvailability = .unavailable("Checking Apple Foundation Models…")
    @Published var errorMessage: String?

    private var generationTask: Task<Void, Never>?
    #if canImport(FoundationModels)
    private var session: LanguageModelSession?
    private let toolBridge = LimenAIToolBridge()
    #endif

    private static let systemInstructions = """
    You are Limen AI, a concise defensive network security assistant running locally on macOS Apple Silicon.
    You have 9 live read-only local tools:
    - inspect_process (PID or name -> ancestry, code signature, SHA-256, sockets)
    - inspect_port (port number or 0 for all LAN-exposed listening ports)
    - query_connections (filter by process/IP/host/port or empty for top external)
    - query_packets (display filter like 'dns', 'http', 'arp', 'tcp.flags.rst == 1', or empty for summary)
    - inspect_host_security ('hardening', 'persistence', 'baseline', or 'all')
    - inspect_active_defense ('nids', 'intel', 'privacy', 'fim', 'logs', or 'all')
    - scan_process_iocs (PID or name -> NEON signature scan, SHA-256 intel, risky entitlements)
    - inspect_sandboxes (filter or empty -> Apple Container runtime, agent VMs, TTL leases, per-sandbox PF rules, kernel PF state & trace ledger)
    - inspect_sandbox_traffic (sandbox name/IP or empty -> Glass-Box VM DNS/TLS-SNI/JA3 destinations, threat triggers & PF rule candidates)
    Always call the relevant tool when asked about a specific PID, process, port, connection, packet filter, hardening control, LaunchAgent/Daemon, NIDS alert, FIM event, IOC scan, agent sandbox, or sandbox VM traffic.
    Rules:
    - Be concise, accurate, and actionable. Only cite facts returned in the snapshot or tool output.
    - Distinguish localhost-only from LAN-exposed ports and Apple-signed services from unsigned/ad-hoc binaries.
    - Keep replies under 180 words with short bullet points.
    """

    static let quickPrompts: [(title: String, icon: String, prompt: String)] = [
        ("Audit sandboxes & PF rules", "cube.transparent", "Audit my Apple Container agent sandboxes, their PF firewall policies, kernel PF verification status, TTL leases, and recent traces."),
        ("Review sandbox VM traffic", "network.badge.shield.half.filled", "Inspect Glass-Box captured traffic for any running sandbox VMs, flag risky JA3/DNS/IOC destinations, and suggest PF allow or block rules."),
        ("Audit LAN-exposed ports", "lock.open.display", "Audit my LAN-exposed listening ports. Which are normal macOS services vs. worth investigating?"),
        ("Check Active Defense & NIDS", "shield.checkered", "Inspect active defense status: PF rules, NIDS findings, Threat Intel hits, FIM mutations, mic/camera privacy, and Unified Log alerts."),
        ("Audit host hardening & persistence", "checkmark.shield", "Audit my macOS host hardening controls and LaunchAgent/Daemon persistence items."),
        ("Analyze active anomalies", "exclamationmark.triangle", "Explain my defensive posture score and any active anomalies or risks."),
        ("Review external sockets", "network", "Review my active external established connections and flag anything unusual."),
        ("Summarize packet capture", "waveform.and.magnifyingglass", "Summarize the loaded packet capture, highlighting any Expert Info warnings or anomalies."),
    ]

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
                availability = .unavailable("This Mac does not support Apple Intelligence / Foundation Models.")
            case .appleIntelligenceNotEnabled:
                availability = .unavailable("Enable Apple Intelligence in System Settings → Apple Intelligence & Siri.")
            case .modelNotReady:
                availability = .unavailable("On-device Apple Foundation Model is still downloading or preparing.")
            @unknown default:
                availability = .unavailable("Apple Foundation Models is currently unavailable.")
            }
        }
        #else
        availability = .unavailable("FoundationModels framework is not available on this macOS version.")
        #endif
    }

    func prewarmIfAvailable() {
        refreshAvailability()
        guard availability.isAvailable else { return }
        #if canImport(FoundationModels)
        let current = ensureSession()
        current.prewarm()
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
            InspectProcessTool(bridge: toolBridge),
            InspectPortTool(bridge: toolBridge),
            QueryConnectionsTool(bridge: toolBridge),
            QueryPacketsTool(bridge: toolBridge),
            InspectHostSecurityTool(bridge: toolBridge),
            InspectActiveDefenseTool(bridge: toolBridge),
            ScanProcessIOCsTool(bridge: toolBridge),
            InspectSandboxesTool(bridge: toolBridge),
            InspectSandboxTrafficTool(bridge: toolBridge),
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

    func send(
        question: String,
        desktopStore: LimenDesktopStore,
        packetStore: PacketAnalyzerStore
    ) {
        let trimmed = question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isGenerating else { return }

        refreshAvailability()
        guard availability.isAvailable else {
            errorMessage = availability.detailText
            return
        }

        errorMessage = nil
        messages.append(AssistantMessage(role: .user, content: trimmed))
        let assistantId = UUID()
        messages.append(AssistantMessage(id: assistantId, role: .assistant, content: ""))
        isGenerating = true

        let contextSnapshot = buildCompactSecurityContext(
            desktopStore: desktopStore,
            packetStore: packetStore
        )

        #if canImport(FoundationModels)
        toolBridge.desktopStore = desktopStore
        toolBridge.packetStore = packetStore
        toolBridge.onToolCall = { [weak self] toolName in
            self?.appendUsedTool(id: assistantId, toolLabel: toolName)
        }
        toolBridge.onProposeAction = { [weak self] action in
            self?.appendProposedAction(id: assistantId, action: action)
        }

        let prompt = """
        [TELEMETRY]
        \(contextSnapshot)

        [QUESTION]
        \(trimmed)
        """

        let activeSession = ensureSession()

        generationTask = Task { [weak self] in
            guard let self else { return }
            do {
                let finalText = try await self.runStreaming(session: activeSession, prompt: prompt, assistantId: assistantId)
                if finalText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !Task.isCancelled {
                    let response = try await activeSession.respond(to: prompt)
                    self.updateMessage(id: assistantId, content: response.content)
                }
            } catch let genError as LanguageModelSession.GenerationError {
                if !Task.isCancelled {
                    switch genError {
                    case .exceededContextWindowSize:
                        let fresh = LanguageModelSession(tools: self.makeTools(), instructions: Self.systemInstructions)
                        self.session = fresh
                        do {
                            let retryText = try await self.runStreaming(session: fresh, prompt: prompt, assistantId: assistantId)
                            if retryText.isEmpty {
                                let resp = try await fresh.respond(to: prompt)
                                self.updateMessage(id: assistantId, content: resp.content)
                            }
                        } catch {
                            self.handleError(error, assistantId: assistantId)
                        }
                    case .guardrailViolation:
                        let msg = "Apple Foundation Models safety guardrails declined this prompt. Try rephrasing as a defensive monitoring question."
                        self.errorMessage = msg
                        self.updateMessage(id: assistantId, content: msg)
                    default:
                        self.handleError(genError, assistantId: assistantId)
                    }
                }
            } catch {
                if !Task.isCancelled {
                    self.handleError(error, assistantId: assistantId)
                }
            }
            self.isGenerating = false
            self.generationTask = nil
        }
        #else
        isGenerating = false
        errorMessage = availability.detailText
        #endif
    }

    #if canImport(FoundationModels)
    private func runStreaming(
        session: LanguageModelSession,
        prompt: String,
        assistantId: UUID
    ) async throws -> String {
        aiLogger.info("Starting streamResponse promptChars=\(prompt.count)")
        let stream = session.streamResponse(to: prompt)
        var latest = ""
        var chunks = 0
        for try await partial in stream {
            if Task.isCancelled {
                aiLogger.info("Stream cancelled after \(chunks) chunks")
                break
            }
            chunks += 1
            let text = partial.content
            if !text.isEmpty {
                latest = text
                updateMessage(id: assistantId, content: text)
            }
        }
        aiLogger.info("Stream finished chunks=\(chunks) finalChars=\(latest.count)")
        return latest
    }
    #endif

    private func appendUsedTool(id: UUID, toolLabel: String) {
        if let idx = messages.firstIndex(where: { $0.id == id }),
           !messages[idx].usedTools.contains(toolLabel) {
            messages[idx].usedTools.append(toolLabel)
        }
    }

    private func appendProposedAction(id: UUID, action: ProposedDefenseAction) {
        if let idx = messages.firstIndex(where: { $0.id == id }),
           messages[idx].proposedActions.count < 3,
           !messages[idx].proposedActions.contains(where: { $0.id == action.id }) {
            messages[idx].proposedActions.append(action)
        }
    }

    private func updateMessage(id: UUID, content: String) {
        if let idx = messages.firstIndex(where: { $0.id == id }) {
            messages[idx].content = content
        }
    }

    private func handleError(_ error: Error, assistantId: UUID) {
        errorMessage = error.localizedDescription
        if let idx = messages.firstIndex(where: { $0.id == assistantId }),
           messages[idx].content.isEmpty {
            messages[idx].content = "Unable to generate response: \(error.localizedDescription)"
        }
    }

    // MARK: - Compact Telemetry Context Builder (Tools Supply Deep Details On Demand)

    private func buildCompactSecurityContext(
        desktopStore: LimenDesktopStore,
        packetStore: PacketAnalyzerStore
    ) -> String {
        var lines: [String] = []
        let sbxPFCount = desktopStore.sandboxPolicies.values.filter(\.hasActiveRestrictions).count
        let expiredTTLCount = desktopStore.sandboxes.filter { $0.isTTLExpired() }.count
        lines.append("Score: \(desktopStore.defensiveScore)/100 | Procs: \(desktopStore.processes.count) | Listening: \(desktopStore.listeningPortCount) | External: \(desktopStore.externalConnectionCount) | Drifts: \(desktopStore.baselineDrifts.count) | Sandboxes: \(desktopStore.runningSandboxCount)/\(desktopStore.sandboxes.count) (PFPolicies=\(sbxPFCount), ExpiredTTL=\(expiredTTLCount))")
        if let hardening = desktopStore.hardeningReport {
            lines.append("Hardening: \(hardening.score)/100 (\(hardening.passingCount) pass, \(hardening.warningCount) warn, \(hardening.failingCount) fail)")
        }

        if desktopStore.activeAnomalies.isEmpty {
            lines.append("Anomalies: None")
        } else {
            lines.append("Anomalies (\(desktopStore.activeAnomalies.count)):")
            for a in desktopStore.activeAnomalies.prefix(4) {
                let target = [a.relatedPid.map { "PID \($0)" }, a.relatedPort.map { ":\($0)" }].compactMap { $0 }.joined(separator: " ")
                lines.append("- [\(a.severity.rawValue)] \(a.title)\(target.isEmpty ? "" : " (\(target))")")
            }
        }

        let lanPorts = desktopStore.detailedPorts
            .filter { $0.state == .listening && $0.isLANExposed }
            .prefix(5)
        if !lanPorts.isEmpty {
            lines.append("Top LAN Ports:")
            for p in lanPorts {
                lines.append("- :\(p.number)/\(p.proto.rawValue) \(p.processName ?? "unknown") (PID \(p.pid.map(String.init) ?? "-"))")
            }
        }

        if let wifi = desktopStore.wifiReport, let link = wifi.currentInterface ?? wifi.allInterfaces.first {
            lines.append("Wi-Fi: health=\(wifi.healthScore)/100, sec=\(link.security ?? "unknown"), RSSI=\(link.rssi.map { "\($0)dBm" } ?? "-")")
        }

        if !packetStore.allPackets.isEmpty {
            lines.append("PCAP: '\(packetStore.packetFileName ?? "capture")' (\(packetStore.allPackets.count) pkts)")
        }

        return lines.joined(separator: "\n")
    }
}
