//
//  HostSecurityAIAssistant.swift
//  limen
//
//  On-device Apple Foundation Models (`FoundationModels`) AI Copilot embedded inside
//  Host Security (⌘8), equipped with 6 live host-hardening & persistence forensic tools
//  (`inspect_persistence_entry`, `list_persistence_items`, `scan_persistence_binary`,
//  `audit_hardening_checks`, `analyze_baseline_and_fim`, `correlate_persistence_runtime`),
//  live selected-entry grounding, plist/config key inspection with secret redaction,
//  1-click UI actions, and a deterministic local fallback engine.
//

import Combine
import Foundation
import os
import SwiftUI
#if canImport(FoundationModels)
import FoundationModels
#endif

private let hostAILogger = Logger(subsystem: "com.ks.limen", category: "HostSecurityAI")

// MARK: - Sub-Tab & Interactive Host Security AI Models

enum HostSecuritySubTab: String, CaseIterable, Equatable {
    case hardening = "Hardening"
    case persistence = "Persistence"
    case baseline = "Baseline"
}

struct HostSecurityAIAction: Identifiable, Equatable {
    enum Kind: Equatable {
        case selectPersistence(String)
        case filterPersistence(risk: PersistenceRiskLevel?, scope: PersistenceScope?, search: String)
        case openSubTab(HostSecuritySubTab)
        case scanBinary(path: String, label: String, pid: Int32?)
        case revealPath(String)
        case navigateProcess(Int32)
        case navigatePort(UInt16)
        case suspendProcess(Int32, String)
        case saveBaseline
    }

    let id: String
    let label: String
    let detail: String
    let icon: String
    let kind: Kind

    var requiresConfirmation: Bool {
        switch kind {
        case .suspendProcess, .saveBaseline:
            return true
        case .selectPersistence, .filterPersistence, .openSubTab, .scanBinary, .revealPath, .navigateProcess, .navigatePort:
            return false
        }
    }
}

struct HostSecurityAIMessage: Identifiable, Equatable {
    enum Role: Equatable {
        case user
        case assistant
    }

    let id: UUID
    let role: Role
    var content: String
    var usedTools: [String]
    var actions: [HostSecurityAIAction]
    let timestamp: Date

    init(
        id: UUID = UUID(),
        role: Role,
        content: String,
        usedTools: [String] = [],
        actions: [HostSecurityAIAction] = [],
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

// MARK: - Shared 6-Tool Host Security & Persistence Forensic Bridge

@MainActor
final class HostSecurityAIToolBridge {
    weak var desktopStore: LimenDesktopStore?
    var activeSubTab: HostSecuritySubTab = .hardening
    var activePersistenceID: String?
    var onToolCall: ((String) -> Void)?
    var onProposeAction: ((HostSecurityAIAction) -> Void)?

    // 1. `inspect_persistence_entry`
    func inspectPersistenceEntry(query: String) async -> String {
        onToolCall?("inspect_persistence_entry")
        guard let store = desktopStore else { return "Host security store unavailable." }
        let items = store.persistenceItems
        guard !items.isEmpty else {
            return "No persistence items have been audited yet. Click 'Audit Now' in Host Security first."
        }

        guard let item = resolvePersistenceItem(query: query, in: items) else {
            return "No persistence entry matched '\(query)'. Available flagged entries: " +
                items.filter { $0.riskLevel != .trusted }.prefix(5).map(\.label).joined(separator: ", ")
        }

        let expandedPlistPath = (item.plistPath as NSString).expandingTildeInPath
        let plistMetadata = await Task.detached(priority: .userInitiated) {
            Self.readSanitizedPersistenceConfigSummary(atPath: expandedPlistPath, scope: item.scope)
        }.value

        let runningMatch = findRunningProcess(for: item, in: store.processes)
        let listeningPorts: [DetailedPort]
        let externalConns: [DesktopConnectionRow]
        if let proc = runningMatch {
            listeningPorts = store.detailedPorts.filter { $0.pid == proc.id && $0.state == .listening }
            externalConns = store.connectionRows.filter {
                $0.pid == proc.id &&
                $0.state == .established &&
                $0.remoteAddress != "127.0.0.1" &&
                $0.remoteAddress != "::1" &&
                $0.remoteAddress != "*"
            }
        } else {
            listeningPorts = []
            externalConns = []
        }

        var lines: [String] = []
        lines.append("Persistence Entry: \(item.label)")
        lines.append("Scope: \(item.scope.rawValue) | Risk: \(item.riskLevel.rawValue.uppercased()) | Auto-Run: RunAtLoad=\(item.runAtLoad), KeepAlive=\(item.keepAlive)")
        lines.append("Config / Plist Path: \(item.plistPath)")
        if let exec = item.executablePath {
            lines.append("Executable: \(exec) (exists=\(item.executableExists))")
        } else {
            lines.append("Executable: (inline script / non-binary configuration)")
        }
        if !item.programArguments.isEmpty {
            lines.append("ProgramArguments: \(item.programArguments.joined(separator: " ").prefix(260))")
        }

        let t = item.trustInfo
        var trustLine = "Code Signature Trust: \(t.status.rawValue) — \(t.summary)"
        if let sid = t.signingIdentifier { trustLine += " | SigningID=\(sid)" }
        if let tid = t.teamIdentifier { trustLine += " | TeamID=\(tid)" }
        trustLine += " | HardenedRuntime=\(t.isHardenedRuntime)"
        lines.append(trustLine)

        if !t.riskyEntitlements.isEmpty {
            lines.append("Risky Entitlements: \(t.riskyEntitlements.joined(separator: ", "))")
        }
        if let sha = item.sha256 {
            let iocNote = ThreatIntelService.shared.matchSHA256(sha).map { " [IOC HIT: \($0.label)]" } ?? " (0 offline SHA-256 IOC hits)"
            lines.append("SHA-256: \(sha)\(iocNote)")
        }
        if item.riskReasons.isEmpty {
            lines.append("Why Classified '\(item.riskLevel.rawValue)': Signed binary in expected location with no anomalous flags.")
        } else {
            lines.append("Risk Reasons: " + item.riskReasons.joined(separator: "; "))
        }
        if !plistMetadata.isEmpty {
            lines.append("Config / Plist Triggers: \(plistMetadata)")
        }

        if let proc = runningMatch {
            var rt = "Live Runtime Status: RUNNING as \(proc.name) (PID \(proc.id), user=\(proc.user), CPU=\(LimenCore.formatPercent(proc.cpuUsage)), Mem=\(LimenCore.formatBytes(proc.memoryBytes)))"
            if !listeningPorts.isEmpty {
                let portDesc = listeningPorts.prefix(4).map { ":\($0.number)/\($0.proto.rawValue)(\($0.isLANExposed ? "LAN" : "LOCAL"))" }.joined(separator: ", ")
                rt += " | Listening: \(portDesc)"
            }
            if !externalConns.isEmpty {
                let connDesc = externalConns.prefix(4).map { row in
                    let host = store.resolvedHostnames[row.remoteAddress].map { " (\($0))" } ?? ""
                    return "\(row.remoteAddress):\(row.remotePort)\(host)"
                }.joined(separator: ", ")
                rt += " | External Sockets: \(connDesc)"
            }
            lines.append(rt)
        } else {
            lines.append("Live Runtime Status: Not currently running in process table (on-demand or exited after RunAtLoad).")
        }

        let shortLabel = Self.shortPersistenceLabel(item.label)
        onProposeAction?(HostSecurityAIAction(
            id: "select-\(item.id)",
            label: "Select: \(shortLabel)",
            detail: "Open Persistence tab and focus '\(item.label)' in the inspector.",
            icon: "shippingbox",
            kind: .selectPersistence(item.id)
        ))

        let scanTarget = (item.executableExists ? item.executablePath : nil) ?? expandedPlistPath
        if FileManager.default.isReadableFile(atPath: scanTarget) {
            onProposeAction?(HostSecurityAIAction(
                id: "scan-\(item.id)",
                label: "NEON Scan: \(shortLabel)",
                detail: "Run 50 GB/s ARM64 NEON signature, Mach-O entitlement & SHA-256 IOC scan on '\(scanTarget)'.",
                icon: "doc.viewfinder",
                kind: .scanBinary(path: scanTarget, label: shortLabel, pid: runningMatch?.id)
            ))
        }

        if let proc = runningMatch {
            onProposeAction?(HostSecurityAIAction(
                id: "proc-\(proc.id)",
                label: "PID \(proc.id) (\(proc.name))",
                detail: "Jump to running process \(proc.name) (PID \(proc.id)) in Ports & Processes.",
                icon: "cpu",
                kind: .navigateProcess(proc.id)
            ))
            if let firstPort = listeningPorts.first {
                onProposeAction?(HostSecurityAIAction(
                    id: "port-\(firstPort.number)",
                    label: "Port :\(firstPort.number)",
                    detail: "Inspect listening port :\(firstPort.number) owned by \(proc.name).",
                    icon: "network",
                    kind: .navigatePort(firstPort.number)
                ))
            }
            let safety = ProcessSafety.classify(name: proc.name, pid: proc.id, userId: proc.userId)
            if item.riskLevel != .trusted && safety != .critical && safety != .system {
                onProposeAction?(HostSecurityAIAction(
                    id: "suspend-\(proc.id)",
                    label: "Suspend PID \(proc.id)",
                    detail: "Freeze \(proc.name) (PID \(proc.id)) in memory via SIGSTOP for forensic review.",
                    icon: "pause.circle",
                    kind: .suspendProcess(proc.id, proc.name)
                ))
            }
        }

        if FileManager.default.fileExists(atPath: expandedPlistPath) {
            onProposeAction?(HostSecurityAIAction(
                id: "reveal-\(item.id)",
                label: "Reveal Plist",
                detail: "Reveal '\(expandedPlistPath)' in Finder.",
                icon: "folder",
                kind: .revealPath(expandedPlistPath)
            ))
        }

        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1250)
    }

    // 2. `list_persistence_items`
    func listPersistenceItems(riskFilter: String, query: String) async -> String {
        onToolCall?("list_persistence_items")
        guard let store = desktopStore else { return "Host security store unavailable." }
        let items = store.persistenceItems
        guard !items.isEmpty else {
            return "No persistence entries audited yet. Click 'Audit Now' to scan LaunchAgents, LaunchDaemons, shell profiles, SSH keys, cron, and sudoers."
        }

        let rf = riskFilter.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        let highCount = items.filter { $0.riskLevel == .highRisk }.count
        let reviewCount = items.filter { $0.riskLevel == .review }.count
        let trustedCount = items.filter { $0.riskLevel == .trusted }.count

        let scopeBreakdown = Dictionary(grouping: items, by: \.scope)
            .map { "\($0.key.rawValue)=\($0.value.count)" }
            .sorted()
            .joined(separator: ", ")

        let filtered = items.filter { item in
            switch rf {
            case "high", "high_risk", "highrisk", "critical":
                if item.riskLevel != .highRisk { return false }
            case "review", "warn", "warning":
                if item.riskLevel != .review { return false }
            case "flagged", "untrusted", "suspicious", "risky":
                if item.riskLevel == .trusted { return false }
            case "trusted", "safe":
                if item.riskLevel != .trusted { return false }
            default:
                break
            }

            guard !q.isEmpty, q != "all" else { return true }
            if q == "unsigned" {
                return item.trustInfo.status == .unsigned || item.trustInfo.status == .invalid
            }
            if q == "adhoc" || q == "ad-hoc" {
                return item.trustInfo.status == .adHoc
            }
            if q == "keepalive" || q == "autorun" {
                return item.keepAlive || item.runAtLoad
            }
            return item.label.lowercased().contains(q)
                || item.scope.rawValue.lowercased().contains(q)
                || item.plistPath.lowercased().contains(q)
                || (item.executablePath?.lowercased().contains(q) ?? false)
                || item.trustInfo.status.rawValue.lowercased().contains(q)
                || item.riskReasons.contains(where: { $0.lowercased().contains(q) })
        }
        .sorted { lhs, rhs in
            if lhs.riskLevel != rhs.riskLevel { return lhs.riskLevel > rhs.riskLevel }
            return lhs.label < rhs.label
        }

        var lines: [String] = []
        lines.append("Persistence Inventory: \(items.count) total (\(highCount) High Risk, \(reviewCount) Review, \(trustedCount) Trusted)")
        lines.append("Scopes: \(scopeBreakdown)")
        lines.append("Matched Entries (\(filtered.count)):")

        if filtered.isEmpty {
            lines.append("- None matched risk='\(riskFilter)', query='\(query)'.")
        } else {
            for item in filtered.prefix(12) {
                let execDesc = item.executablePath ?? item.plistPath
                let autoDesc = item.keepAlive ? "KeepAlive" : (item.runAtLoad ? "RunAtLoad" : "OnDemand")
                let reasonSuffix = item.riskReasons.isEmpty ? "" : " — Reasons: \(item.riskReasons.joined(separator: "; "))"
                lines.append("- [\(item.riskLevel.rawValue.uppercased()) • \(item.trustInfo.status.rawValue) • \(item.scope.rawValue) • \(autoDesc)] \(item.label) -> \(execDesc)\(reasonSuffix)")
            }
            if filtered.count > 12 {
                lines.append("... (\(filtered.count - 12) additional entries)")
            }
        }

        if highCount > 0 {
            onProposeAction?(HostSecurityAIAction(
                id: "filter-high-risk",
                label: "Filter: High Risk (\(highCount))",
                detail: "Filter Persistence table to High Risk entries.",
                icon: "exclamationmark.shield",
                kind: .filterPersistence(risk: .highRisk, scope: nil, search: "")
            ))
        }
        if reviewCount > 0 {
            onProposeAction?(HostSecurityAIAction(
                id: "filter-review",
                label: "Filter: Review (\(reviewCount))",
                detail: "Filter Persistence table to entries marked Review.",
                icon: "magnifyingglass",
                kind: .filterPersistence(risk: .review, scope: nil, search: "")
            ))
        }
        if let topFlagged = filtered.first(where: { $0.riskLevel != .trusted }) ?? filtered.first {
            let shortLabel = Self.shortPersistenceLabel(topFlagged.label)
            onProposeAction?(HostSecurityAIAction(
                id: "select-\(topFlagged.id)",
                label: "Select: \(shortLabel)",
                detail: "Inspect '\(topFlagged.label)' in the Persistence inspector.",
                icon: "shippingbox",
                kind: .selectPersistence(topFlagged.id)
            ))
        }

        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1200)
    }

    // 3. `scan_persistence_binary`
    func scanPersistenceBinary(query: String) async -> String {
        onToolCall?("scan_persistence_binary")
        guard let store = desktopStore else { return "Host security store unavailable." }

        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let matchedItem = resolvePersistenceItem(query: trimmed, in: store.persistenceItems)

        let targetPath: String
        let targetLabel: String
        let runningPid: Int32?

        if let item = matchedItem {
            let expandedPlist = (item.plistPath as NSString).expandingTildeInPath
            if let exec = item.executablePath, item.executableExists {
                targetPath = (exec as NSString).expandingTildeInPath
            } else {
                targetPath = expandedPlist
            }
            targetLabel = item.label
            runningPid = findRunningProcess(for: item, in: store.processes)?.id
        } else if trimmed.hasPrefix("/") || trimmed.hasPrefix("~/") {
            targetPath = (trimmed as NSString).expandingTildeInPath
            targetLabel = (targetPath as NSString).lastPathComponent
            runningPid = nil
        } else {
            return "Could not find a persistence item or file path matching '\(query)'."
        }

        guard FileManager.default.isReadableFile(atPath: targetPath) else {
            return "File '\(targetPath)' for '\(targetLabel)' does not exist or requires elevated permissions to read."
        }

        let report = await store.scanBinaryAtPath(targetPath, pid: runningPid, processName: targetLabel)
        var lines: [String] = []
        lines.append("ARM64 NEON Binary & Entitlement Scan: \(targetLabel)")
        lines.append("Path: \(report.path) (\(LimenCore.formatBytes(report.fileSize)), scanned in \(String(format: "%.2f", report.scanDurationMs)) ms)")
        lines.append("Risk Score: \(report.riskScore)/100 | Trust: \(report.trustInfo.status.rawValue) (\(report.trustInfo.summary)) | HardenedRT=\(report.trustInfo.isHardenedRuntime)")
        if let sha = report.sha256 {
            lines.append("SHA-256: \(sha)")
        }
        if let hit = report.intelHit {
            lines.append("OFFLINE IOC HIT [\(hit.severity.rawValue.uppercased())]: \(hit.label) (\(hit.value))")
        } else {
            lines.append("Offline Threat Intel: 0 known-malicious SHA-256 hits")
        }
        if report.trustInfo.riskyEntitlements.isEmpty {
            lines.append("Risky Mach-O Entitlements: none")
        } else {
            lines.append("Risky Mach-O Entitlements: \(report.trustInfo.riskyEntitlements.joined(separator: ", "))")
        }
        if report.matchedSignatures.isEmpty {
            lines.append("NEON Byte-Pattern Signatures: 0 suspicious strings matched")
        } else {
            lines.append("NEON Byte-Pattern Signatures Matched (\(report.matchedSignatures.count)): \(report.matchedSignatures.joined(separator: ", "))")
        }

        if let item = matchedItem {
            onProposeAction?(HostSecurityAIAction(
                id: "select-\(item.id)",
                label: "Select: \(Self.shortPersistenceLabel(item.label))",
                detail: "Focus '\(item.label)' in the Persistence inspector.",
                icon: "shippingbox",
                kind: .selectPersistence(item.id)
            ))
        }
        if let pid = runningPid, report.riskScore >= 35 {
            let procName = store.processes.first(where: { $0.id == pid })?.name ?? targetLabel
            let uid = store.processes.first(where: { $0.id == pid })?.userId ?? 501
            let safety = ProcessSafety.classify(name: procName, pid: pid, userId: uid)
            if safety != .critical && safety != .system {
                onProposeAction?(HostSecurityAIAction(
                    id: "suspend-\(pid)",
                    label: "Suspend PID \(pid)",
                    detail: "Freeze \(procName) (PID \(pid)) in memory with SIGSTOP.",
                    icon: "pause.circle",
                    kind: .suspendProcess(pid, procName)
                ))
            }
        }

        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1150)
    }

    // 4. `audit_hardening_checks`
    func auditHardeningChecks(focus: String) async -> String {
        onToolCall?("audit_hardening_checks")
        guard let store = desktopStore else { return "Host security store unavailable." }
        guard let report = store.hardeningReport else {
            return "Host hardening audit has not run yet. Click 'Audit Now' to evaluate SIP, FileVault, Gatekeeper, Firewall, Stealth Mode, SSH, VNC, and XProtect."
        }

        let f = focus.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let checks: [HostHardeningCheck]
        if f == "failing" || f == "fail" || f == "warnings" || f == "issues" || f == "remediation" {
            let nonPass = report.checks.filter { $0.status != .pass }
            checks = nonPass.isEmpty ? report.checks : nonPass
        } else {
            checks = report.checks
        }

        var lines: [String] = []
        lines.append("macOS Host Hardening Score: \(report.score)/100 (\(report.passingCount) Pass, \(report.warningCount) Warning, \(report.failingCount) Fail)")
        for c in checks {
            var row = "- [\(c.status.rawValue.uppercased()) • \(c.category)] \(c.title): \(c.summary)"
            if let rem = c.remediation, c.status != .pass {
                row += " | Fix: \(rem)"
            }
            lines.append(row)
        }

        let lanPorts = store.detailedPorts.filter { $0.state == .listening && $0.isLANExposed }
        if !lanPorts.isEmpty {
            let desc = lanPorts.prefix(6).map { ":\($0.number)/\($0.proto.rawValue)(\($0.processName ?? "unknown"))" }.joined(separator: ", ")
            lines.append("Active Wildcard/LAN Listening Ports (\(lanPorts.count)): \(desc)")
            if let first = lanPorts.first {
                onProposeAction?(HostSecurityAIAction(
                    id: "port-\(first.number)",
                    label: "Port :\(first.number)",
                    detail: "Inspect LAN-exposed port :\(first.number) in Ports & Processes.",
                    icon: "network",
                    kind: .navigatePort(first.number)
                ))
            }
        }

        onProposeAction?(HostSecurityAIAction(
            id: "tab-hardening",
            label: "View Hardening",
            detail: "Switch Host Security to the Hardening checks view.",
            icon: "checkmark.shield",
            kind: .openSubTab(.hardening)
        ))

        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1150)
    }

    // 5. `analyze_baseline_and_fim`
    func analyzeBaselineAndFIM(focus: String) async -> String {
        onToolCall?("analyze_baseline_and_fim")
        guard let store = desktopStore else { return "Host security store unavailable." }

        var lines: [String] = []
        if let base = store.knownGoodBaseline {
            lines.append("Known-Good Baseline: Saved \(base.createdAt.formatted(date: .abbreviated, time: .shortened)) (\(base.approvedLANPorts.count) approved LAN ports, \(base.approvedPersistence.count) approved persistence hashes)")
        } else {
            lines.append("Known-Good Baseline: NONE SAVED (saving a baseline snapshots current LAN ports and persistence SHA-256 digests so future additions/modifications trigger drift alerts).")
            onProposeAction?(HostSecurityAIAction(
                id: "save-baseline",
                label: "Save Baseline",
                detail: "Snapshot current LAN ports and persistence entries as your Known-Good Baseline.",
                icon: "bookmark.shield",
                kind: .saveBaseline
            ))
        }

        lines.append("Baseline Drift & Untrusted Socket Alerts: \(store.baselineDrifts.count)")
        for d in store.baselineDrifts.prefix(6) {
            lines.append("- [\(d.severity.rawValue.uppercased()) • \(d.kind.rawValue)] \(d.title): \(d.detail)")
            if let pid = d.relatedPid {
                onProposeAction?(HostSecurityAIAction(
                    id: "drift-pid-\(pid)",
                    label: "PID \(pid)",
                    detail: "Inspect process PID \(pid) linked to drift '\(d.title)'.",
                    icon: "cpu",
                    kind: .navigateProcess(pid)
                ))
            } else if let port = d.relatedPort {
                onProposeAction?(HostSecurityAIAction(
                    id: "drift-port-\(port)",
                    label: "Port :\(port)",
                    detail: "Inspect port :\(port) linked to drift '\(d.title)'.",
                    icon: "network",
                    kind: .navigatePort(port)
                ))
            }
        }

        lines.append("Real-Time kqueue FIM (\(store.isFIMActive ? "ACTIVE" : "INACTIVE")): \(store.fimEvents.count) persistence/config file mutation(s)")
        for ev in store.fimEvents.prefix(6) {
            let hashNote = ev.currentSHA256.map { " sha256=\($0.prefix(12))…" } ?? ""
            lines.append("- [FIM \(ev.changeType.rawValue.uppercased())] \(ev.path)\(hashNote)")
        }

        onProposeAction?(HostSecurityAIAction(
            id: "tab-baseline",
            label: "View Baseline",
            detail: "Switch Host Security to the Baseline & Drift tab.",
            icon: "bookmark.shield",
            kind: .openSubTab(.baseline)
        ))

        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1150)
    }

    // 6. `correlate_persistence_runtime`
    func correlatePersistenceRuntime(query: String) async -> String {
        onToolCall?("correlate_persistence_runtime")
        guard let store = desktopStore else { return "Host security store unavailable." }
        let items = store.persistenceItems
        guard !items.isEmpty else {
            return "No persistence entries audited yet."
        }

        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        struct ActiveMatch {
            let item: PersistenceItem
            let proc: Process
            let ports: [DetailedPort]
            let conns: [DesktopConnectionRow]
        }

        var activeMatches: [ActiveMatch] = []
        for item in items {
            if !q.isEmpty && q != "all" {
                let hit = item.label.lowercased().contains(q)
                    || (item.executablePath?.lowercased().contains(q) ?? false)
                    || item.scope.rawValue.lowercased().contains(q)
                if !hit { continue }
            }
            if let proc = findRunningProcess(for: item, in: store.processes) {
                let ports = store.detailedPorts.filter { $0.pid == proc.id && $0.state == .listening }
                let conns = store.connectionRows.filter {
                    $0.pid == proc.id &&
                    $0.state == .established &&
                    $0.remoteAddress != "127.0.0.1" &&
                    $0.remoteAddress != "::1" &&
                    $0.remoteAddress != "*"
                }
                activeMatches.append(ActiveMatch(item: item, proc: proc, ports: ports, conns: conns))
            }
        }

        activeMatches.sort { lhs, rhs in
            if lhs.item.riskLevel != rhs.item.riskLevel { return lhs.item.riskLevel > rhs.item.riskLevel }
            if lhs.conns.count != rhs.conns.count { return lhs.conns.count > rhs.conns.count }
            return lhs.ports.count > rhs.ports.count
        }

        var lines: [String] = []
        lines.append("Live Runtime Correlation: \(activeMatches.count) of \(items.count) persistence entries have a live running process right now.")
        if activeMatches.isEmpty {
            lines.append("No matching persistent LaunchAgents or LaunchDaemons are currently active in the process table.")
        } else {
            for m in activeMatches.prefix(10) {
                var desc = "- [\(m.item.riskLevel.rawValue.uppercased()) • \(m.item.trustInfo.status.rawValue)] \(m.item.label) -> PID \(m.proc.id) (\(m.proc.name), user=\(m.proc.user))"
                if !m.ports.isEmpty {
                    desc += " | Ports: " + m.ports.prefix(3).map { ":\($0.number)(\($0.isLANExposed ? "LAN" : "LOCAL"))" }.joined(separator: ",")
                }
                if !m.conns.isEmpty {
                    desc += " | External: " + m.conns.prefix(3).map { row in
                        store.resolvedHostnames[row.remoteAddress] ?? "\(row.remoteAddress):\(row.remotePort)"
                    }.joined(separator: ",")
                }
                lines.append(desc)
            }
            if let top = activeMatches.first {
                onProposeAction?(HostSecurityAIAction(
                    id: "select-\(top.item.id)",
                    label: "Select: \(Self.shortPersistenceLabel(top.item.label))",
                    detail: "Inspect '\(top.item.label)' in the Persistence inspector.",
                    icon: "shippingbox",
                    kind: .selectPersistence(top.item.id)
                ))
                onProposeAction?(HostSecurityAIAction(
                    id: "proc-\(top.proc.id)",
                    label: "PID \(top.proc.id) (\(top.proc.name))",
                    detail: "Jump to running process \(top.proc.name) (PID \(top.proc.id)) in Ports & Processes.",
                    icon: "cpu",
                    kind: .navigateProcess(top.proc.id)
                ))
            }
        }

        return Self.clamp(lines.joined(separator: "\n"), maxChars: 1150)
    }

    // MARK: - Resolution & Config Sanitization Helpers

    func resolvePersistenceItem(query: String, in items: [PersistenceItem]) -> PersistenceItem? {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty || q == "selected" || q == "current" || q == "this" {
            if let id = activePersistenceID, let sel = items.first(where: { $0.id == id }) {
                return sel
            }
            return items.sorted(by: { $0.riskLevel > $1.riskLevel }).first
        }

        if let exact = items.first(where: { $0.label.lowercased() == q || $0.id.lowercased() == q }) {
            return exact
        }
        if let byLabel = items.first(where: { $0.label.lowercased().contains(q) }) {
            return byLabel
        }
        if let byPath = items.first(where: {
            $0.plistPath.lowercased().contains(q) ||
            ($0.executablePath?.lowercased().contains(q) ?? false) ||
            ($0.sha256?.lowercased().hasPrefix(q) ?? false)
        }) {
            return byPath
        }
        return nil
    }

    private func findRunningProcess(for item: PersistenceItem, in processes: [Process]) -> Process? {
        guard let exec = item.executablePath, !exec.isEmpty else { return nil }
        let expanded = (exec as NSString).expandingTildeInPath
        let resolved = (expanded as NSString).resolvingSymlinksInPath
        let baseName = (expanded as NSString).lastPathComponent

        if let exactPath = processes.first(where: {
            guard let p = $0.path else { return false }
            return p == expanded || (p as NSString).resolvingSymlinksInPath == resolved
        }) {
            return exactPath
        }
        // Avoid matching generic interpreters like `sh`, `bash`, `zsh`, `python3` purely by basename
        let genericInterpreters: Set<String> = ["sh", "bash", "zsh", "python", "python3", "node", "ruby", "perl", "osascript", "env"]
        if !genericInterpreters.contains(baseName.lowercased()) {
            return processes.first(where: { $0.name == baseName })
        }
        return nil
    }

    nonisolated static func readSanitizedPersistenceConfigSummary(atPath path: String, scope: PersistenceScope) -> String {
        HostSecurityAuditor.summarizePersistenceConfig(atPath: path, scope: scope)
    }

    nonisolated static func shortPersistenceLabel(_ label: String) -> String {
        if label.count <= 24 { return label }
        let parts = label.split(separator: ".")
        if parts.count >= 3 {
            let suffix = parts.suffix(2).joined(separator: ".")
            if suffix.count <= 24 { return suffix }
        }
        return String(label.prefix(22)) + "…"
    }

    private static func clamp(_ text: String, maxChars: Int) -> String {
        if text.count <= maxChars { return text }
        return String(text.prefix(maxChars)) + "\n…(truncated)"
    }
}

// MARK: - Apple Foundation Models `@Generable` Tools

#if canImport(FoundationModels)
private struct InspectPersistenceEntryTool: Tool {
    let name = "inspect_persistence_entry"
    let description = "Inspect a specific macOS persistence entry (LaunchAgent, LaunchDaemon, shell startup profile, SSH authorized_keys, cron job, or sudoers/hosts) in detail: plist triggers, executable path, ProgramArguments, SecCode signature & Team ID, risky Mach-O entitlements, SHA-256, risk reasons, and whether it is currently running or listening on network ports."
    let bridge: HostSecurityAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Persistence label, plist/binary path substring, SHA-256 prefix, or 'selected' for the currently selected persistence item")
        var query: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.inspectPersistenceEntry(query: arguments.query)
    }
}

private struct ListPersistenceItemsTool: Tool {
    let name = "list_persistence_items"
    let description = "List and filter persistence entries across User/System LaunchAgents, System LaunchDaemons, shell profiles, SSH keys, cron, and sudoers/hosts by risk level ('all', 'flagged', 'high_risk', 'review', 'trusted') and keyword ('unsigned', 'adhoc', 'keepalive', 'agent', 'daemon', 'shell', 'ssh', or label substring)."
    let bridge: HostSecurityAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Risk filter: 'all', 'flagged' (High Risk + Review), 'high_risk', 'review', or 'trusted'")
        var riskFilter: String
        @Guide(description: "Optional scope, trust, or keyword filter such as 'all', 'unsigned', 'adhoc', 'keepalive', 'daemon', 'shell', 'ssh', or a label substring")
        var query: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.listPersistenceItems(riskFilter: arguments.riskFilter, query: arguments.query)
    }
}

private struct ScanPersistenceBinaryTool: Tool {
    let name = "scan_persistence_binary"
    let description = "Run Limen's 50 GB/s ARM64 NEON binary IOC signature scanner, Mach-O risky entitlement check, and offline SHA-256 Threat Intel lookup on a persistence entry's executable or script ('selected', label, or file path)."
    let bridge: HostSecurityAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Persistence label, executable path, or 'selected' for the currently selected persistence entry")
        var query: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.scanPersistenceBinary(query: arguments.query)
    }
}

private struct AuditHardeningChecksTool: Tool {
    let name = "audit_hardening_checks"
    let description = "Inspect macOS Host Hardening checks (SIP, FileVault, Gatekeeper, Application Firewall, Stealth Mode, Remote Login SSH, Screen Sharing VNC, XProtect, and Wildcard LAN surface), hardening score, and exact remediation guidance."
    let bridge: HostSecurityAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Focus filter: 'all' for full posture or 'failing' for warnings/failures needing remediation")
        var focus: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.auditHardeningChecks(focus: arguments.focus)
    }
}

private struct AnalyzeBaselineAndFIMTool: Tool {
    let name = "analyze_baseline_and_fim"
    let description = "Inspect Known-Good Baseline status, active Baseline Drift alerts (new LAN ports, persistence hash drift, untrusted external sockets), and real-time kqueue File Integrity Monitor (FIM) file mutations."
    let bridge: HostSecurityAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Pass 'all', 'drift', or 'fim'")
        var focus: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.analyzeBaselineAndFIM(focus: arguments.focus)
    }
}

private struct CorrelatePersistenceRuntimeTool: Tool {
    let name = "correlate_persistence_runtime"
    let description = "Cross-reference persistence entries against currently running processes, listening TCP/UDP ports, and active external network connections to reveal which LaunchAgents/Daemons are actively executing or communicating externally right now."
    let bridge: HostSecurityAIToolBridge

    @Generable
    struct Arguments {
        @Guide(description: "Pass 'all' or a label/executable keyword")
        var query: String
    }

    @concurrent func call(arguments: Arguments) async throws -> String {
        await bridge.correlatePersistenceRuntime(query: arguments.query)
    }
}
#endif

// MARK: - Host Security AI Copilot ViewModel

@MainActor
final class HostSecurityAIAssistant: ObservableObject {
    @Published var isDrawerOpen: Bool = false
    @Published var messages: [HostSecurityAIMessage] = []
    @Published var isGenerating: Bool = false
    @Published var availability: AppleFMAvailability = .unavailable("Checking Apple Foundation Models…")
    @Published var errorMessage: String?
    @Published var showcaseSubTab: HostSecuritySubTab?
    @Published var showcaseSelectedPersistenceID: String?

    private var generationTask: Task<Void, Never>?
    let toolBridge = HostSecurityAIToolBridge()
    #if canImport(FoundationModels)
    private var session: LanguageModelSession?
    #endif

    private static let systemInstructions = """
    You are Limen Host Security AI, a macOS security & persistence analyst running 100% locally on Apple Silicon.
    You have 6 live read-only forensic tools operating on the user's audited host telemetry:
    - inspect_persistence_entry (deep-dive a LaunchAgent/Daemon/shell/SSH/cron entry: plist keys, code signature & Team ID, risky entitlements, SHA-256, risk reasons, and live running PID/ports/sockets)
    - list_persistence_items (filter persistence entries by risk 'all'/'flagged'/'high_risk'/'review'/'trusted' and scope/trust keywords)
    - scan_persistence_binary (run 50 GB/s ARM64 NEON binary IOC signature scan + Mach-O entitlement audit + SHA-256 IOC lookup)
    - audit_hardening_checks (evaluate SIP, FileVault, Gatekeeper, Firewall, Stealth Mode, SSH, VNC, XProtect, and remediation steps)
    - analyze_baseline_and_fim (check Known-Good Baseline drift and real-time kqueue FIM file mutations)
    - correlate_persistence_runtime (match persistence entries against live running processes, open ports, and external connections)

    Rules:
    - Always call the relevant tool(s) before answering so your explanation cites exact labels, paths, SecCode signing status/Team ID, SHA-256 prefixes, risk reasons, and live PIDs.
    - Help the user clearly distinguish benign developer/Apple background services (e.g. Developer Signed with Team ID or known local dev tooling) from genuinely suspicious persistence (e.g. unsigned binaries in /tmp or hidden folders, DYLD injection, unexpected KeepAlive agents, or unauthorized SSH keys).
    - Keep responses concise, structured, and scannable (under 180 words with short bullet points).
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
                availability = .unavailable("Using deterministic local host-forensics engine (Mac not eligible for Apple FM).")
            case .appleIntelligenceNotEnabled:
                availability = .unavailable("Enable Apple Intelligence in System Settings for LLM synthesis (local host-forensics engine active).")
            case .modelNotReady:
                availability = .unavailable("Apple Foundation Model is preparing (local host-forensics engine active).")
            @unknown default:
                availability = .unavailable("Apple Foundation Models unavailable (local host-forensics engine active).")
            }
        }
        #else
        availability = .unavailable("Local host-forensics engine active.")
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
            InspectPersistenceEntryTool(bridge: toolBridge),
            ListPersistenceItemsTool(bridge: toolBridge),
            ScanPersistenceBinaryTool(bridge: toolBridge),
            AuditHardeningChecksTool(bridge: toolBridge),
            AnalyzeBaselineAndFIMTool(bridge: toolBridge),
            CorrelatePersistenceRuntimeTool(bridge: toolBridge),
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
        store: LimenDesktopStore,
        activeSubTab: HostSecuritySubTab,
        selectedPersistence: PersistenceItem?
    ) {
        let trimmed = question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isGenerating else { return }

        if !isDrawerOpen {
            isDrawerOpen = true
        }

        errorMessage = nil
        refreshAvailability()

        messages.append(HostSecurityAIMessage(role: .user, content: trimmed))
        let assistantId = UUID()
        messages.append(HostSecurityAIMessage(id: assistantId, role: .assistant, content: ""))
        isGenerating = true

        toolBridge.desktopStore = store
        toolBridge.activeSubTab = activeSubTab
        toolBridge.activePersistenceID = selectedPersistence?.id
        toolBridge.onToolCall = { [weak self] toolName in
            self?.appendUsedTool(id: assistantId, toolLabel: toolName)
        }
        toolBridge.onProposeAction = { [weak self] action in
            self?.appendAction(id: assistantId, action: action)
        }

        if store.hardeningReport == nil && store.persistenceItems.isEmpty {
            generationTask = Task { [weak self] in
                await store.refreshHostSecurity()
                guard let self, !Task.isCancelled else { return }
                await self.continueGeneration(
                    trimmed: trimmed,
                    assistantId: assistantId,
                    store: store,
                    activeSubTab: activeSubTab,
                    selectedPersistence: selectedPersistence ?? store.persistenceItems.first
                )
            }
            return
        }

        generationTask = Task { [weak self] in
            guard let self else { return }
            await self.continueGeneration(
                trimmed: trimmed,
                assistantId: assistantId,
                store: store,
                activeSubTab: activeSubTab,
                selectedPersistence: selectedPersistence
            )
        }
    }

    private func continueGeneration(
        trimmed: String,
        assistantId: UUID,
        store: LimenDesktopStore,
        activeSubTab: HostSecuritySubTab,
        selectedPersistence: PersistenceItem?
    ) async {
        defer {
            isGenerating = false
            generationTask = nil
        }

        guard availability.isAvailable else {
            let fallbackText = await runDeterministicLocalAnalysis(
                question: trimmed,
                store: store,
                activeSubTab: activeSubTab,
                selectedPersistence: selectedPersistence
            )
            if !Task.isCancelled {
                updateMessage(id: assistantId, content: fallbackText)
            }
            return
        }

        #if canImport(FoundationModels)
        let contextHeader = buildHostSecurityGroundingContext(
            store: store,
            activeSubTab: activeSubTab,
            selectedPersistence: selectedPersistence
        )
        let prompt = """
        [HOST SECURITY CONTEXT]
        \(contextHeader)

        [USER QUESTION]
        \(trimmed)
        """

        let activeSession = ensureSession()
        do {
            let finalText = try await runStreaming(session: activeSession, prompt: prompt, assistantId: assistantId)
            if finalText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !Task.isCancelled {
                let resp = try await activeSession.respond(to: prompt)
                updateMessage(id: assistantId, content: resp.content)
            }
        } catch let genError as LanguageModelSession.GenerationError {
            guard !Task.isCancelled else { return }
            switch genError {
            case .exceededContextWindowSize:
                let fresh = LanguageModelSession(tools: makeTools(), instructions: Self.systemInstructions)
                session = fresh
                do {
                    let retry = try await runStreaming(session: fresh, prompt: prompt, assistantId: assistantId)
                    if retry.isEmpty {
                        let resp = try await fresh.respond(to: prompt)
                        updateMessage(id: assistantId, content: resp.content)
                    }
                } catch {
                    let fallback = await runDeterministicLocalAnalysis(question: trimmed, store: store, activeSubTab: activeSubTab, selectedPersistence: selectedPersistence)
                    updateMessage(id: assistantId, content: fallback)
                }
            default:
                hostAILogger.error("HostSecurityAI GenerationError: \(genError.localizedDescription)")
                let fallback = await runDeterministicLocalAnalysis(question: trimmed, store: store, activeSubTab: activeSubTab, selectedPersistence: selectedPersistence)
                updateMessage(id: assistantId, content: fallback)
            }
        } catch {
            if !Task.isCancelled {
                let fallback = await runDeterministicLocalAnalysis(question: trimmed, store: store, activeSubTab: activeSubTab, selectedPersistence: selectedPersistence)
                updateMessage(id: assistantId, content: fallback)
            }
        }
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

    // MARK: - Deterministic Local Engine Fallback

    func runDeterministicLocalAnalysis(
        question: String,
        store: LimenDesktopStore,
        activeSubTab: HostSecuritySubTab,
        selectedPersistence: PersistenceItem?
    ) async -> String {
        let lower = question.lowercased()

        // 1. Explicit NEON binary scan request
        if lower.contains("neon") || lower.contains("scan binary") || lower.contains("ioc scan") || lower.contains("entitlement") {
            let explicitItem = store.persistenceItems.first(where: { lower.contains($0.label.lowercased()) }) ?? selectedPersistence
            return await toolBridge.scanPersistenceBinary(query: explicitItem?.label ?? "selected")
        }

        // 2. Question naming a specific persistence item label or asking about "selected"/"this entry"
        if let namedItem = store.persistenceItems.first(where: { lower.contains($0.label.lowercased()) }) {
            return await toolBridge.inspectPersistenceEntry(query: namedItem.label)
        }
        if lower.contains("selected") || lower.contains("this entry") || lower.contains("this agent") || lower.contains("this daemon") || lower.contains("explain entry") {
            return await toolBridge.inspectPersistenceEntry(query: selectedPersistence?.label ?? "selected")
        }

        // 3. Hardening / SIP / FileVault / Gatekeeper / Firewall / Stealth / SSH / XProtect
        if lower.contains("hardening") || lower.contains("sip") || lower.contains("filevault") || lower.contains("gatekeeper") || lower.contains("stealth") || lower.contains("xprotect") || lower.contains("remediat") {
            return await toolBridge.auditHardeningChecks(focus: "all")
        }

        // 4. Baseline drift & FIM
        if lower.contains("baseline") || lower.contains("drift") || lower.contains("fim") || lower.contains("file integrity") || lower.contains("modified") {
            return await toolBridge.analyzeBaselineAndFIM(focus: "all")
        }

        // 5. Runtime process / socket correlation
        if lower.contains("running") || lower.contains("socket") || lower.contains("listening") || lower.contains("network") || lower.contains("active") {
            return await toolBridge.correlatePersistenceRuntime(query: "all")
        }

        // 6. Specific persistence scope / trust filters
        if lower.contains("unsigned") {
            return await toolBridge.listPersistenceItems(riskFilter: "all", query: "unsigned")
        }
        if lower.contains("ad-hoc") || lower.contains("adhoc") {
            return await toolBridge.listPersistenceItems(riskFilter: "all", query: "adhoc")
        }
        if lower.contains("shell") || lower.contains("zshrc") || lower.contains("profile") {
            return await toolBridge.listPersistenceItems(riskFilter: "all", query: "shell")
        }
        if lower.contains("ssh") || lower.contains("authorized_keys") {
            return await toolBridge.listPersistenceItems(riskFilter: "all", query: "ssh")
        }
        if lower.contains("persistence") || lower.contains("launchagent") || lower.contains("launchdaemon") || lower.contains("risk") || lower.contains("review") || lower.contains("flag") {
            let listOut = await toolBridge.listPersistenceItems(riskFilter: "flagged", query: "all")
            if let top = store.persistenceItems.sorted(by: { $0.riskLevel > $1.riskLevel }).first, top.riskLevel != .trusted {
                let detail = await toolBridge.inspectPersistenceEntry(query: top.label)
                return "\(listOut)\n\n\(detail)"
            }
            return listOut
        }

        // Default comprehensive host posture + persistence overview
        let hard = await toolBridge.auditHardeningChecks(focus: "failing")
        let pers = await toolBridge.listPersistenceItems(riskFilter: "flagged", query: "all")
        return "\(hard)\n\n\(pers)"
    }

    // MARK: - Grounding Context Builder

    private func buildHostSecurityGroundingContext(
        store: LimenDesktopStore,
        activeSubTab: HostSecuritySubTab,
        selectedPersistence: PersistenceItem?
    ) -> String {
        var lines: [String] = []
        let scoreStr = store.hardeningReport.map { "\($0.score)/100 (\($0.passingCount) pass, \($0.warningCount) warn, \($0.failingCount) fail)" } ?? "pending"
        let highCount = store.persistenceItems.filter { $0.riskLevel == .highRisk }.count
        let revCount = store.persistenceItems.filter { $0.riskLevel == .review }.count
        lines.append("Active Tab: \(activeSubTab.rawValue) | Hardening Score: \(scoreStr) | Persistence: \(store.persistenceItems.count) total (\(highCount) High Risk, \(revCount) Review) | Baseline Drifts: \(store.baselineDrifts.count) | FIM Events: \(store.fimEvents.count)")

        if let sel = selectedPersistence {
            lines.append("Currently Selected Persistence Item: '\(sel.label)' [\(sel.scope.rawValue), risk=\(sel.riskLevel.rawValue), trust=\(sel.trustInfo.status.rawValue)] exec=\(sel.executablePath ?? sel.plistPath)")
        }
        return lines.joined(separator: "\n")
    }

    private func appendUsedTool(id: UUID, toolLabel: String) {
        if let idx = messages.firstIndex(where: { $0.id == id }),
           !messages[idx].usedTools.contains(toolLabel) {
            messages[idx].usedTools.append(toolLabel)
        }
    }

    private func appendAction(id: UUID, action: HostSecurityAIAction) {
        if let idx = messages.firstIndex(where: { $0.id == id }),
           messages[idx].actions.count < 5,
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
