//
//  SecurityCommand.swift
//  LimenCLICore
//
//  `limen security` (aliases `sec`, `host`): host hardening posture, persistence &
//  LaunchAgent/Daemon auditing, ARM64 NEON binary IOC scanning, hardware privacy
//  state, real-time kqueue FIM, Unified Log security events, and baseline drift.
//

import ArgumentParser
import Foundation
import LimenCore

public struct SecurityCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "security",
        abstract: "Audit host hardening, persistence, binary IOCs, privacy, FIM, logs, and baseline drift.",
        discussion: """
        EXAMPLES:
          limen security audit --json
          limen security hardening --json
          limen security persistence --flagged-only --json
          limen security scan --pid 1234 --json
          limen security scan /path/to/binary --json
          limen security privacy --json
          limen security fim --duration 10 --json
          limen security logs --last-minutes 15 --json
          limen security baseline save
          limen security baseline check --fail-on-drift --json
        """,
        subcommands: [
            SecurityAuditCommand.self,
            SecurityHardeningCommand.self,
            SecurityPersistenceCommand.self,
            SecurityScanCommand.self,
            SecurityPrivacyCommand.self,
            SecurityFIMCommand.self,
            SecurityLogsCommand.self,
            SecurityBaselineCommand.self,
        ],
        defaultSubcommand: SecurityAuditCommand.self,
        aliases: ["sec", "host"]
    )

    public init() {}
}

// MARK: - `limen security audit`

public struct SecurityAuditCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "audit",
        abstract: "Run a consolidated host security audit (hardening, persistence, privacy, baseline drift, and logs)."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    @Flag(name: .long, help: "Emit single-line compact JSON.")
    var compact: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        async let procsTask = core.processes.listProcesses()
        async let snapTask = SocketSnapshotService.shared.snapshotAsync()
        async let ifacesTask = core.network.listInterfaces()
        let (procs, snap, ifaces) = try await (procsTask, snapTask, ifacesTask)

        let procByPid = Dictionary(uniqueKeysWithValues: procs.map { ($0.id, $0) })
        let dPorts = snap.allPorts.map { port in
            DetailedPort(port: port, process: port.pid.flatMap { procByPid[$0] }, siblingPorts: [])
        }
        let baseline = SecurityBaselineCommand.loadBaseline(from: nil)

        let hardening = HostSecurityAuditor.auditHardening(listeningPorts: snap.listeningPorts)
        let persistence = HostSecurityAuditor.auditPersistence()
        let privacy = HardwarePrivacyGuard.sampleState(interfaces: ifaces)
        let drifts = HostSecurityAuditor.evaluateDrift(
            baseline: baseline,
            detailedPorts: dPorts,
            connections: snap.connections,
            processes: procs,
            persistenceItems: persistence
        )
        let logs = UnifiedLogSecurityMonitor.queryRecentSecurityLogs(lastMinutes: 10)
        let flaggedPersistence = persistence.filter { $0.riskLevel != .trusted }

        if json {
            struct SecurityAuditPayload: Encodable {
                let timestamp: Date
                let hardening: HostHardeningReport
                let persistenceTotal: Int
                let flaggedPersistence: [PersistenceItem]
                let privacy: HardwarePrivacyState
                let hasBaseline: Bool
                let baselineDrifts: [BaselineDriftItem]
                let securityLogEvents: [SecurityLogEvent]
            }
            try JSONOutput.printJSON(
                SecurityAuditPayload(
                    timestamp: Date(),
                    hardening: hardening,
                    persistenceTotal: persistence.count,
                    flaggedPersistence: flaggedPersistence,
                    privacy: privacy,
                    hasBaseline: baseline != nil,
                    baselineDrifts: drifts,
                    securityLogEvents: logs
                ),
                compact: compact
            )
            return
        }

        let highRiskCount = persistence.filter { $0.riskLevel == .highRisk }.count
        print(style.bold(style.cyan("LIMEN HOST SECURITY AUDIT")))
        print(style.dim(String(repeating: "─", count: 78)))
        print("  Hardening   : \(hardening.score)/100 (\(hardening.passingCount) pass, \(hardening.warningCount) warn, \(hardening.failingCount) fail)")
        print("  Persistence : \(persistence.count) total (\(highRiskCount) high risk, \(flaggedPersistence.count - highRiskCount) review)")
        print("  Privacy     : Mic \(privacy.microphoneActive ? style.yellow("ACTIVE") : style.green("idle"))  •  Cam \(privacy.cameraActive ? style.red("ACTIVE") : style.green("idle"))  •  Tunnels \(privacy.activeTunnelInterfaces.count)  •  Ext NICs \(privacy.externalNetworkInterfaces.count)")
        print("  Baseline    : \(baseline != nil ? "saved" : style.dim("none"))  •  Drifts: \(drifts.isEmpty ? style.green("0") : style.yellow("\(drifts.count)"))")
        print("  Unified Log : \(logs.isEmpty ? style.green("0 alerts") : style.yellow("\(logs.count) alert(s)")) (last 10m)")

        let issues = hardening.checks.filter { $0.status == .fail || $0.status == .warn }
        if !issues.isEmpty {
            print("")
            print(style.bold("Hardening Findings"))
            for c in issues {
                let badge = c.status == .fail ? style.red("FAIL") : style.yellow("WARN")
                print("  [\(badge)] \(c.title) — \(c.summary)")
                if let rem = c.remediation {
                    print("         \(style.dim("→ " + rem))")
                }
            }
        }
        if !drifts.isEmpty {
            print("")
            print(style.bold("Baseline Drift & Untrusted Sockets"))
            for d in drifts.prefix(8) {
                print("  [\(style.severityLabel(d.severity))] \(d.title) — \(style.dim(d.detail))")
            }
        }
    }
}

// MARK: - `limen security hardening`

public struct SecurityHardeningCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "hardening",
        abstract: "Evaluate OS hardening controls (SIP, FileVault, Gatekeeper, Firewall, Stealth, SSH, VNC, XProtect)."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let listening = (try? await SocketSnapshotService.shared.snapshotAsync().listeningPorts) ?? []
        let report = HostSecurityAuditor.auditHardening(listeningPorts: listening)

        if json {
            try JSONOutput.printJSON(report)
            return
        }

        print(style.bold("Hardening Score: \(report.score)/100") + style.dim("  (\(report.passingCount) pass, \(report.warningCount) warn, \(report.failingCount) fail)"))
        let cols = [
            TableColumn("STATUS", minWidth: 7),
            TableColumn("CATEGORY", minWidth: 12, maxWidth: 16),
            TableColumn("CONTROL", minWidth: 20, maxWidth: 30),
            TableColumn("SUMMARY"),
        ]
        let rows = report.checks.map { c -> [String] in
            let statusStr: String
            switch c.status {
            case .pass: statusStr = style.green("PASS")
            case .warn: statusStr = style.yellow("WARN")
            case .fail: statusStr = style.red("FAIL")
            case .unknown: statusStr = style.dim("UNKNOWN")
            }
            return [statusStr, c.category, c.title, c.summary]
        }
        print(TableFormatter.render(columns: cols, rows: rows, style: style))

        let remChecks = report.checks.filter { $0.remediation != nil }
        if !remChecks.isEmpty {
            print("")
            print(style.bold("Remediation"))
            for c in remChecks {
                print("  • \(c.title): \(style.dim(c.remediation ?? ""))")
            }
        }
    }
}

// MARK: - `limen security persistence`

public struct SecurityPersistenceCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "persistence",
        abstract: "Audit LaunchAgents, LaunchDaemons, shell profiles, SSH authorized_keys, /etc/hosts, cron, and sudoers."
    )

    @Flag(name: .long, help: "Show only Review and High Risk items.")
    var flaggedOnly: Bool = false

    @Option(name: [.short, .long], help: "Filter by label, path, or SHA-256 substring.")
    var search: String?

    @Option(name: .shortAndLong, help: "Maximum rows to display (0 for all).")
    var limit: Int = 50

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        var items = HostSecurityAuditor.auditPersistence()

        if flaggedOnly {
            items = items.filter { $0.riskLevel != .trusted }
        }
        if let search, !search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let q = search.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            items = items.filter {
                $0.label.lowercased().contains(q)
                    || $0.plistPath.lowercased().contains(q)
                    || ($0.executablePath?.lowercased().contains(q) ?? false)
                    || ($0.sha256?.lowercased().contains(q) ?? false)
            }
        }
        if limit > 0 && items.count > limit {
            items = Array(items.prefix(limit))
        }

        if json {
            try JSONOutput.printJSON(items)
            return
        }

        guard !items.isEmpty else {
            print(style.green("No matching persistence items found."))
            return
        }

        let cols = [
            TableColumn("RISK", minWidth: 9),
            TableColumn("SCOPE", minWidth: 12, maxWidth: 20),
            TableColumn("TRUST", minWidth: 10, maxWidth: 16),
            TableColumn("LABEL", maxWidth: 32),
            TableColumn("REASONS"),
        ]
        let rows = items.map { item -> [String] in
            let riskStr: String
            switch item.riskLevel {
            case .highRisk: riskStr = style.red("HIGH RISK")
            case .review: riskStr = style.yellow("REVIEW")
            case .trusted: riskStr = style.green("TRUSTED")
            }
            return [
                riskStr,
                item.scope.rawValue,
                item.trustInfo.status.rawValue,
                item.label,
                item.riskReasons.joined(separator: "; "),
            ]
        }
        print(TableFormatter.render(columns: cols, rows: rows, style: style))
        print(style.dim("\n\(items.count) persistence entry(ies) shown."))
    }
}

// MARK: - `limen security scan`

public struct SecurityScanCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "scan",
        abstract: "Scan a binary or running PID with ARM64 NEON IOC patterns, SHA-256 intel, and Mach-O entitlements."
    )

    @Option(name: .long, help: "Inspect and scan the executable of a running PID.")
    var pid: Int32?

    @Argument(help: "File or binary path to scan (omit when using --pid).")
    var path: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let targetPath: String
        var processName: String?

        if let pid {
            guard let proc = try await LimenCore.shared.processes.getProcess(pid: pid) else {
                fputs("Error: Process PID \(pid) not found.\n", stderr)
                throw ExitCode.failure
            }
            guard let execPath = proc.path, !execPath.isEmpty else {
                fputs("Error: Executable path unavailable for PID \(pid).\n", stderr)
                throw ExitCode.failure
            }
            targetPath = execPath
            processName = proc.name
        } else if let path, !path.isEmpty {
            targetPath = (path as NSString).expandingTildeInPath
        } else {
            throw ValidationError("Provide either --pid <pid> or a file <path>.")
        }

        let report = ThreatIntelService.scanBinary(atPath: targetPath, pid: pid, processName: processName)
        if json {
            try JSONOutput.printJSON(report)
            return
        }

        let riskBadge = report.riskScore >= 60 ? style.red("\(report.riskScore)/100")
            : (report.riskScore >= 25 ? style.yellow("\(report.riskScore)/100") : style.green("\(report.riskScore)/100"))
        print(style.bold("IOC Scan Report") + style.dim("  (\(String(format: "%.2f ms", report.scanDurationMs)))"))
        print("  Path       : \(report.path)")
        if let procName = report.processName, let p = report.pid {
            print("  Process    : \(procName) (PID \(p))")
        }
        print("  Risk Score : \(riskBadge)")
        print("  File Size  : \(LimenCore.formatBytes(report.fileSize))")
        print("  SHA-256    : \(report.sha256 ?? "-")")
        print("  Trust      : \(report.trustInfo.summary)" + (report.trustInfo.isHardenedRuntime ? " [Hardened RT]" : ""))
        if let hit = report.intelHit {
            print("  Intel Hit  : \(style.red(hit.label)) (\(hit.value))")
        }
        if !report.trustInfo.riskyEntitlements.isEmpty {
            print("  Risky Ents : \(style.yellow(report.trustInfo.riskyEntitlements.joined(separator: "; ")))")
        }
        if report.matchedSignatures.isEmpty {
            print("  Signatures : \(style.green("none matched"))")
        } else {
            print("  Signatures : \(report.matchedSignatures.joined(separator: ", "))")
        }
    }
}

// MARK: - `limen security privacy`

public struct SecurityPrivacyCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "privacy",
        abstract: "Inspect CoreAudio microphone, CoreMediaIO camera, external NICs, and active VPN tunnels."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let ifaces = try await LimenCore.shared.network.listInterfaces()
        let state = HardwarePrivacyGuard.sampleState(interfaces: ifaces)

        if json {
            try JSONOutput.printJSON(state)
            return
        }

        print(style.bold("Hardware Privacy & Interface Guard"))
        print("  Microphone : \(state.microphoneActive ? style.yellow("ACTIVE (\(state.activeMicrophones.joined(separator: ", ")))") : style.green("Idle"))")
        print("  Camera     : \(state.cameraActive ? style.red("ACTIVE (\(state.activeCameras.joined(separator: ", ")))") : style.green("Idle"))")
        print("  Ext NICs   : \(state.externalNetworkInterfaces.isEmpty ? "None" : state.externalNetworkInterfaces.joined(separator: ", "))")
        print("  VPN/Tunnels: \(state.activeTunnelInterfaces.isEmpty ? "None" : state.activeTunnelInterfaces.joined(separator: ", "))")
    }
}

// MARK: - `limen security fim`

private final class FIMEventCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [FIMEvent] = []

    func append(_ newEvents: [FIMEvent]) {
        lock.lock()
        storage.append(contentsOf: newEvents)
        lock.unlock()
    }

    func snapshot() -> [FIMEvent] {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

public struct SecurityFIMCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "fim",
        abstract: "Snapshot watched integrity paths or stream kqueue file mutations for a bounded --duration."
    )

    @Option(name: .long, parsing: .upToNextOption, help: "Paths to watch (defaults to standard LaunchAgents, SSH, shell, and /etc paths).")
    var paths: [String] = []

    @Option(name: .long, help: "Watch duration in seconds via kqueue (0 = instant snapshot, max 300).")
    var duration: Double = 0

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let targetPaths = paths.isEmpty ? FileIntegrityMonitor.defaultWatchedPaths() : paths

        if duration <= 0 {
            let snaps = FileIntegrityMonitor.snapshotPaths(targetPaths)
            let sorted = snaps.values.sorted { $0.path < $1.path }
            if json {
                try JSONOutput.printJSON(sorted)
                return
            }
            print(style.bold("FIM Snapshot") + style.dim("  (\(sorted.count) file(s))"))
            for s in sorted.prefix(60) {
                let hash = s.sha256.map { String($0.prefix(12)) } ?? "-"
                print("  \(hash)  \(LimenCore.formatBytes(s.size))  \(s.path)")
            }
            return
        }

        let bounded = min(300.0, max(0.5, duration))
        let collector = FIMEventCollector()
        let monitor = FileIntegrityMonitor()
        if !json {
            fputs("Watching \(targetPaths.count) path(s) via kqueue for \(String(format: "%.1fs", bounded))...\n", stderr)
            fflush(stderr)
        }
        monitor.startWatching(paths: targetPaths) { events in
            collector.append(events)
        }
        try? await Task.sleep(nanoseconds: UInt64(bounded * 1_000_000_000))
        monitor.stopWatching()
        let events = collector.snapshot()

        if json {
            try JSONOutput.printJSON(events)
            return
        }
        if events.isEmpty {
            print(style.green("No file integrity mutations observed during \(String(format: "%.1fs", bounded))."))
        } else {
            for ev in events {
                print("  [\(style.severityLabel(ev.severity))] \(ev.changeType.rawValue.uppercased()) \(ev.path)")
            }
        }
    }
}

// MARK: - `limen security logs`

public struct SecurityLogsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "logs",
        abstract: "Query macOS Unified Log for auth failures, brute-force bursts, AMFI blocks, and XProtect alerts."
    )

    @Option(name: .long, help: "Lookback window in minutes (1-60).")
    var lastMinutes: Int = 10

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let events = UnifiedLogSecurityMonitor.queryRecentSecurityLogs(lastMinutes: lastMinutes)

        if json {
            try JSONOutput.printJSON(events)
            return
        }
        guard !events.isEmpty else {
            print(style.green("No matching security log events in the last \(lastMinutes) minute(s)."))
            return
        }
        for ev in events {
            print("  [\(style.severityLabel(ev.severity))] \(ev.category.rawValue) (\(ev.processName)): \(ev.message)")
        }
    }
}

// MARK: - `limen security baseline`

enum BaselineActionArg: String, ExpressibleByArgument, CaseIterable {
    case save
    case check
    case clear
}

public struct SecurityBaselineCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "baseline",
        abstract: "Save, verify (with optional --fail-on-drift exit code 2), or clear the known-good baseline."
    )

    @Argument(help: "Action: save, check, or clear.")
    var action: BaselineActionArg = .check

    @Option(name: .long, help: "Custom baseline JSON path (defaults to ~/Library/Application Support/Limen/known-good-baseline.json).")
    var file: String?

    @Flag(name: .long, help: "Exit with code 2 when drift is detected during `check`.")
    var failOnDrift: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    static func baselineURL(customPath: String?) -> URL? {
        if let customPath, !customPath.isEmpty {
            return URL(fileURLWithPath: (customPath as NSString).expandingTildeInPath)
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?
            .appendingPathComponent("Limen", isDirectory: true)
            .appendingPathComponent("known-good-baseline.json")
    }

    static func loadBaseline(from customPath: String?) -> KnownGoodBaseline? {
        guard let url = baselineURL(customPath: customPath),
              let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(KnownGoodBaseline.self, from: data)
    }

    public func run() async throws {
        let style = ANSIStyle.standard
        guard let url = Self.baselineURL(customPath: file) else {
            fputs("Error: Unable to determine baseline file path.\n", stderr)
            throw ExitCode.failure
        }

        switch action {
        case .clear:
            try? FileManager.default.removeItem(at: url)
            if json {
                struct ClearPayload: Encodable {
                    let cleared: Bool
                    let path: String
                }
                try JSONOutput.printJSON(ClearPayload(cleared: true, path: url.path))
            } else {
                print("Cleared baseline at \(url.path)")
            }
        case .save:
            let core = LimenCore.shared
            async let procsTask = core.processes.listProcesses()
            async let snapTask = SocketSnapshotService.shared.snapshotAsync()
            let (procs, snap) = try await (procsTask, snapTask)
            let procByPid = Dictionary(uniqueKeysWithValues: procs.map { ($0.id, $0) })
            let dPorts = snap.allPorts.map { DetailedPort(port: $0, process: $0.pid.flatMap { procByPid[$0] }, siblingPorts: []) }
            let persistence = HostSecurityAuditor.auditPersistence()
            let baseline = HostSecurityAuditor.buildBaseline(detailedPorts: dPorts, persistenceItems: persistence)

            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            try encoder.encode(baseline).write(to: url, options: .atomic)

            if json {
                try JSONOutput.printJSON(baseline)
            } else {
                print(style.green("Saved baseline") + " to \(url.path) (\(baseline.approvedLANPorts.count) LAN ports, \(baseline.approvedPersistence.count) persistence entries).")
            }
        case .check:
            let baseline = Self.loadBaseline(from: file)
            let core = LimenCore.shared
            async let procsTask = core.processes.listProcesses()
            async let snapTask = SocketSnapshotService.shared.snapshotAsync()
            let (procs, snap) = try await (procsTask, snapTask)
            let procByPid = Dictionary(uniqueKeysWithValues: procs.map { ($0.id, $0) })
            let dPorts = snap.allPorts.map { DetailedPort(port: $0, process: $0.pid.flatMap { procByPid[$0] }, siblingPorts: []) }
            let persistence = HostSecurityAuditor.auditPersistence()
            let drifts = HostSecurityAuditor.evaluateDrift(
                baseline: baseline,
                detailedPorts: dPorts,
                connections: snap.connections,
                processes: procs,
                persistenceItems: persistence
            )

            if json {
                struct DriftPayload: Encodable {
                    let hasBaseline: Bool
                    let driftCount: Int
                    let drifts: [BaselineDriftItem]
                }
                try JSONOutput.printJSON(DriftPayload(hasBaseline: baseline != nil, driftCount: drifts.count, drifts: drifts))
            } else if drifts.isEmpty {
                print(style.green("No baseline drift detected.") + (baseline == nil ? style.dim(" (Tip: run `limen security baseline save` first.)") : ""))
            } else {
                for d in drifts {
                    print("  [\(style.severityLabel(d.severity))] \(d.title) — \(d.detail)")
                }
            }

            if failOnDrift && !drifts.isEmpty {
                throw ExitCode(2)
            }
        }
    }
}
