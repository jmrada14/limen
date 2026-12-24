//
//  ProcessesCommand.swift
//  LimenCLICore
//
//  `limen ps`: list, inspect, render tree, and terminate processes.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct ProcessesCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "ps",
        abstract: "Monitor, search, inspect, and terminate running processes.",
        discussion: """
        EXAMPLES:
          limen ps list --sample --limit 15 --json
          limen ps list --tree
          limen ps info 1234 --json
          limen ps kill 1234 -e -y --json
        """,
        subcommands: [
            ProcessesListCommand.self,
            ProcessesInfoCommand.self,
            ProcessesKillCommand.self,
        ],
        defaultSubcommand: ProcessesListCommand.self
    )

    public init() {}
}

enum ProcessSortKey: String, ExpressibleByArgument, CaseIterable {
    case cpu
    case mem
    case pid
    case name
}

public struct ProcessesListCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List running processes sorted by CPU, memory, PID, or name."
    )

    @Option(name: .long, help: "Sort order (cpu, mem, pid, name).")
    var sort: ProcessSortKey = .cpu

    @Option(name: .shortAndLong, help: "Maximum number of processes to display (0 for all).")
    var limit: Int = 25

    @Option(name: [.short, .long], help: "Filter by process name or command line.")
    var search: String?

    @Option(name: .shortAndLong, help: "Filter by username.")
    var user: String?

    @Flag(name: .long, help: "Take a quick two-point sample (150ms) for instantaneous CPU%.")
    var sample: Bool = false

    @Flag(name: .long, help: "Display hierarchical process tree.")
    var tree: Bool = false

    @Flag(name: .shortAndLong, help: "Show full untruncated command column.")
    var wide: Bool = false

    @Flag(name: .shortAndLong, help: "Open the interactive multi-select process picker TUI.")
    var interactive: Bool = false

    @Flag(name: .shortAndLong, help: "Auto-escalate SIGTERM to SIGKILL when used with --interactive.")
    var escalate: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if interactive {
            let sortOrder: KillProcessSortOrder
            switch sort {
            case .cpu: sortOrder = .cpu
            case .mem: sortOrder = .memory
            case .pid: sortOrder = .pid
            case .name: sortOrder = .name
            }
            try await KillProcessCommand.runInteractive(
                filter: search,
                sortOrder: sortOrder,
                force: false,
                escalate: escalate,
                yes: false,
                sample: sample,
                json: json
            )
            return
        }

        let core = LimenCore.shared
        let style = ANSIStyle.standard

        var procs: [LimenProcess]
        if sample {
            procs = try await core.sampleTopProcesses(byMemory: sort == .mem, limit: 0, sampleDurationMs: 150)
        } else {
            procs = try await core.processes.listProcesses()
        }

        if let user, !user.isEmpty {
            let lowerUser = user.lowercased()
            procs = procs.filter { $0.user.lowercased() == lowerUser }
        }
        if let search, !search.isEmpty {
            let needle = search.lowercased()
            procs = procs.filter {
                $0.name.lowercased().contains(needle)
                    || ($0.command?.lowercased().contains(needle) ?? false)
                    || String($0.id).contains(needle)
            }
        }

        if tree {
            if json {
                let nodes = try await core.processes.getProcessTree()
                try JSONOutput.printJSON(nodes)
            } else {
                let nodes = try await core.processes.getProcessTree()
                print(TableFormatter.renderProcessTree(nodes: nodes, style: style))
            }
            return
        }

        switch sort {
        case .cpu: procs.sort { $0.cpuUsage > $1.cpuUsage }
        case .mem: procs.sort { $0.memoryBytes > $1.memoryBytes }
        case .pid: procs.sort { $0.id < $1.id }
        case .name: procs.sort { $0.name.lowercased() < $1.name.lowercased() }
        }

        if limit > 0 && procs.count > limit {
            procs = Array(procs.prefix(limit))
        }

        if json {
            try JSONOutput.printJSON(procs)
            return
        }

        if procs.isEmpty {
            print(style.dim("No matching processes found."))
            return
        }

        let columns = [
            TableColumn("PID", alignment: .right, minWidth: 5),
            TableColumn("PPID", alignment: .right, minWidth: 5),
            TableColumn("USER", minWidth: 4, maxWidth: 12),
            TableColumn("CPU%", alignment: .right, minWidth: 5),
            TableColumn("MEM", alignment: .right, minWidth: 8),
            TableColumn("MEM%", alignment: .right, minWidth: 5),
            TableColumn("THR", alignment: .right, minWidth: 3),
            TableColumn("UP", alignment: .right, minWidth: 4),
            TableColumn("SAFE", minWidth: 4),
            TableColumn("NAME", minWidth: 6, maxWidth: wide ? nil : 22),
            TableColumn("COMMAND", maxWidth: wide ? nil : 42),
        ]

        let rows = procs.map { p in
            [
                "\(p.id)",
                "\(p.parentId)",
                p.user,
                String(format: "%.1f", p.cpuUsage),
                LimenCore.formatBytes(p.memoryBytes),
                String(format: "%.1f", p.memoryPercent),
                "\(p.threadCount)",
                LimenCore.formatUptime(from: p.startTime),
                style.processSafetyLabel(p.safetyLevel),
                p.name,
                p.command ?? p.path ?? "",
            ]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
    }
}

public struct ProcessesInfoCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "info",
        abstract: "Show detailed information for a specific PID."
    )

    @Argument(help: "Process ID to inspect.")
    var pid: Int32

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard
        guard let proc = try await core.processes.getProcess(pid: pid) else {
            fputs("Process with PID \(pid) not found.\n", stderr)
            throw ExitCode.failure
        }
        let openPorts = try await core.ports.getPorts(forPid: pid)
        let allProcs = (try? await core.processes.listProcesses()) ?? [proc]
        let ancestry = HostSecurityAuditor.processAncestry(for: pid, in: allProcs)
        let trust = CodeSignatureInspector.inspect(pid: pid, startTime: proc.startTime)
        let sha256 = proc.path.flatMap { HostSecurityAuditor.sha256Hex(forFileAtPath: $0) }

        if json {
            struct Payload: Encodable {
                let process: LimenProcess
                let safetyLevel: ProcessSafetyLevel
                let ports: [LimenPort]
                let ancestry: [ProcessAncestryNode]
                let binaryTrust: BinaryTrustInfo
                let sha256: String?
            }
            try JSONOutput.printJSON(Payload(
                process: proc,
                safetyLevel: proc.safetyLevel,
                ports: openPorts,
                ancestry: ancestry,
                binaryTrust: trust,
                sha256: sha256
            ))
            return
        }

        print(style.bold("\(proc.name) (PID \(proc.id))"))
        print("  PPID    : \(proc.parentId)")
        if !ancestry.isEmpty {
            print("  Ancestry: " + ancestry.map { "\($0.name)(\($0.pid))" }.joined(separator: " → "))
        }
        print("  User    : \(proc.user) (uid \(proc.userId), gid \(proc.groupId))")
        print("  Status  : \(proc.status.rawValue)")
        print("  Safety  : \(style.processSafetyLabel(proc.safetyLevel))  (\(proc.safetyLevel.description))")
        print("  Trust   : \(trust.summary)" + (trust.isHardenedRuntime ? " [Hardened RT]" : ""))
        if !trust.riskyEntitlements.isEmpty {
            print("  RiskEnt : \(style.yellow(trust.riskyEntitlements.joined(separator: "; ")))")
        }
        if let sha256 {
            print("  SHA-256 : \(sha256)")
        }
        print("  CPU     : \(LimenCore.formatPercent(proc.cpuUsage))")
        print("  Memory  : \(LimenCore.formatBytes(proc.memoryBytes)) (\(LimenCore.formatPercent(proc.memoryPercent)))")
        print("  Threads : \(proc.threadCount)")
        print("  Uptime  : \(LimenCore.formatUptime(from: proc.startTime))")
        print("  Path    : \(proc.path ?? "-")")
        print("  Command : \(proc.command ?? "-")")
        if !openPorts.isEmpty {
            let portDesc = openPorts.map { "\($0.number)/\($0.protocol.rawValue) (\($0.state.rawValue))" }.joined(separator: ", ")
            print("  Ports   : \(portDesc)")
        }
    }
}

public struct ProcessesKillCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "kill",
        abstract: "Terminate one or more processes by PID with safety checks."
    )

    @Argument(help: "One or more PIDs to terminate.")
    var pids: [Int32]

    @Flag(name: .shortAndLong, help: "Force quit with SIGKILL (-9).")
    var force: Bool = false

    @Flag(name: .shortAndLong, help: "Send SIGTERM first, then escalate to SIGKILL (-9) if the process does not exit within the grace timeout.")
    var escalate: Bool = false

    @Flag(name: .shortAndLong, help: "Skip confirmation prompts.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard !pids.isEmpty else {
            throw ValidationError("Provide at least one PID.")
        }
        try await Self.executeKills(pids: pids, force: force, escalate: escalate, yes: yes, json: json)
    }

    static func executeKills(
        pids: [Int32],
        force: Bool,
        escalate: Bool,
        yes: Bool,
        json: Bool
    ) async throws {
        let core = LimenCore.shared
        var targets: [(Int32, LimenProcess?)] = []
        targets.reserveCapacity(pids.count)
        for pid in pids {
            targets.append((pid, try? await core.processes.getProcess(pid: pid)))
        }
        try await executeKills(targets: targets, force: force, escalate: escalate, yes: yes, json: json)
    }

    static func executeKills(
        targets: [(Int32, LimenProcess?)],
        force: Bool,
        escalate: Bool,
        yes: Bool,
        json: Bool
    ) async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        struct KillItem: Encodable {
            let pid: Int32
            let name: String?
            let result: KillResult
        }

        var outcomes: [KillItem] = []
        var hasFailure = false

        for (pid, proc) in targets {
            let validation: KillResult
            if let proc {
                validation = ProcessSafety.validateKill(
                    name: proc.name,
                    pid: pid,
                    userId: proc.userId,
                    force: force
                )
            } else {
                validation = await core.validateKill(pid: pid, force: force)
            }

            switch validation {
            case .blocked, .accessDenied, .processNotFound, .failed:
                outcomes.append(KillItem(pid: pid, name: proc?.name, result: validation))
                hasFailure = true
            case .requiresConfirmation(let level, _):
                if !yes && !json {
                    let warn = level == .system ? " [SYSTEM PROCESS]" : ""
                    let sig = force ? "SIGKILL" : (escalate ? "SIGTERM→KILL" : "SIGTERM")
                    if !(try SharedHelpers.confirmOrFailNonInteractive("Send \(sig) to \(proc?.name ?? "PID \(pid)") (\(pid))\(warn)?")) {
                        outcomes.append(KillItem(pid: pid, name: proc?.name, result: .blocked(reason: "Cancelled by user")))
                        hasFailure = true
                        continue
                    }
                }
                let result = await core.terminateProcessVerified(
                    pid: pid,
                    forceQuit: force,
                    expectedStartTime: proc?.startTime,
                    escalate: escalate
                )
                if case .success = result {} else { hasFailure = true }
                outcomes.append(KillItem(pid: pid, name: proc?.name, result: result))
            case .success:
                let result = await core.terminateProcessVerified(
                    pid: pid,
                    forceQuit: force,
                    expectedStartTime: proc?.startTime,
                    escalate: escalate
                )
                if case .success = result {} else { hasFailure = true }
                outcomes.append(KillItem(pid: pid, name: proc?.name, result: result))
            }
        }

        if json {
            try JSONOutput.printJSON(outcomes)
        } else {
            for item in outcomes {
                let nameStr = item.name ?? "(unknown)"
                switch item.result {
                case .success:
                    print("\(style.green("✓")) Terminated \(nameStr) (PID \(item.pid))")
                case .blocked(let reason):
                    print("\(style.red("✗")) Blocked \(nameStr) (PID \(item.pid)): \(reason.split(separator: "\n").first.map(String.init) ?? reason)")
                case .accessDenied:
                    print("\(style.red("✗")) Access denied for \(nameStr) (PID \(item.pid)) — try sudo")
                case .processNotFound:
                    print("\(style.dim("•")) Process \(item.pid) not found")
                case .failed(let error):
                    print("\(style.red("✗")) Failed \(nameStr) (PID \(item.pid)): \(error)")
                case .requiresConfirmation:
                    break
                }
            }
        }

        if hasFailure {
            throw ExitCode.failure
        }
    }
}
