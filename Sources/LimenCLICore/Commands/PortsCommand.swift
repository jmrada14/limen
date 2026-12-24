//
//  PortsCommand.swift
//  LimenCLICore
//
//  `limen ports`: list, inspect, and close ports.
//

import ArgumentParser
import Foundation
import LimenCore

public struct PortsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "ports",
        abstract: "List, inspect, and close network ports.",
        discussion: """
        EXAMPLES:
          limen ports list --lan-only --json
          limen ports list --proto tcp --closable
          limen ports info 5000 --json
          limen ports close 3000 8080 -e -y --json
        """,
        subcommands: [
            PortsListCommand.self,
            PortsInfoCommand.self,
            PortsCloseCommand.self,
        ],
        defaultSubcommand: PortsListCommand.self
    )

    public init() {}
}

enum PortSortKey: String, ExpressibleByArgument, CaseIterable {
    case port
    case process
    case pid
    case memory
    case cpu
    case conns
}

public struct PortsListCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List active network ports with owning process details."
    )

    @Flag(name: .shortAndLong, help: "Include established and bound ports, not only listening ports.")
    var all: Bool = false

    @Option(name: .long, help: "Filter by protocol (tcp or udp).")
    var proto: ProtocolFilter?

    @Option(name: .long, help: "Filter by owning PID.")
    var pid: Int32?

    @Option(name: [.short, .long], help: "Search by port, process, user, address, service, or command.")
    var search: String?

    @Flag(name: .long, help: "Only show closable (non-critical, non-system) ports.")
    var closable: Bool = false

    @Flag(name: .long, help: "Only show LAN-exposed listening ports (bound to *, 0.0.0.0, ::, or non-loopback IP).")
    var lanOnly: Bool = false

    @Option(name: .long, help: "Sort order (port, process, pid, memory, cpu, conns).")
    var sort: PortSortKey = .port

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        var items = try await LimenCore.shared.getDetailedPorts(listeningOnly: !all)

        items = SharedHelpers.filterDetailedPorts(items, proto: proto, query: search)
        if let pid {
            items = items.filter { $0.pid == pid }
        }
        if closable {
            items = items.filter { $0.safetyLevel != .critical && $0.safetyLevel != .system }
        }
        if lanOnly {
            items = items.filter { $0.state == .listening && AnomalyDetectionService.isLANExposedAddress($0.address) }
        }

        switch sort {
        case .port:
            items.sort { ($0.number, $0.proto.rawValue) < ($1.number, $1.proto.rawValue) }
        case .process:
            items.sort { ($0.processName?.lowercased() ?? "zzz") < ($1.processName?.lowercased() ?? "zzz") }
        case .pid:
            items.sort { ($0.pid ?? Int32.max) < ($1.pid ?? Int32.max) }
        case .memory:
            items.sort { $0.memoryBytes > $1.memoryBytes }
        case .cpu:
            items.sort { $0.cpuUsage > $1.cpuUsage }
        case .conns:
            items.sort { $0.connectionCount > $1.connectionCount }
        }

        if json {
            try JSONOutput.printJSON(items)
            return
        }

        if items.isEmpty {
            print(style.dim("No matching ports found."))
            return
        }

        let columns = [
            TableColumn("PORT", alignment: .right, minWidth: 5),
            TableColumn("PROTO", minWidth: 5),
            TableColumn("STATE", minWidth: 9),
            TableColumn("ADDRESS", minWidth: 7, maxWidth: 20),
            TableColumn("PID", alignment: .right, minWidth: 5),
            TableColumn("PROCESS", minWidth: 8, maxWidth: 20),
            TableColumn("USER", minWidth: 4, maxWidth: 12),
            TableColumn("CPU%", alignment: .right, minWidth: 5),
            TableColumn("MEM", alignment: .right, minWidth: 7),
            TableColumn("CONN", alignment: .right, minWidth: 4),
            TableColumn("SAFE", minWidth: 4),
            TableColumn("SERVICE", maxWidth: 18),
        ]

        let rows = items.map { item in
            [
                style.bold("\(item.number)"),
                item.proto.rawValue,
                item.state.rawValue,
                item.address,
                item.pid.map(String.init) ?? "-",
                item.processName ?? "(restricted)",
                item.user ?? "-",
                item.process != nil ? String(format: "%.1f", item.cpuUsage) : "-",
                item.process != nil ? LimenCore.formatBytes(item.memoryBytes) : "-",
                "\(item.connectionCount)",
                style.safetyLabel(item.safetyLevel),
                item.serviceName ?? "",
            ]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
        print(style.dim("\n\(items.count) port(s) shown. Run `limen kp` for interactive multi-select termination."))
    }
}

public struct PortsInfoCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "info",
        abstract: "Show detailed information for a specific port."
    )

    @Argument(help: "Port number to inspect.")
    var port: UInt16

    @Option(name: .long, help: "Filter by protocol (tcp or udp).")
    var proto: ProtocolFilter?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let allItems = try await LimenCore.shared.getDetailedPorts(listeningOnly: false)
        let matches = SharedHelpers.filterDetailedPorts(allItems.filter { $0.number == port }, proto: proto, query: nil)

        if json {
            struct EnrichedPortInfo: Encodable {
                let port: DetailedPort
                let isLANExposed: Bool
                let binaryTrust: BinaryTrustInfo?
            }
            let enriched = matches.map { item in
                EnrichedPortInfo(
                    port: item,
                    isLANExposed: AnomalyDetectionService.isLANExposedAddress(item.address),
                    binaryTrust: item.pid.map { CodeSignatureInspector.inspect(pid: $0, startTime: item.process?.startTime) }
                )
            }
            try JSONOutput.printJSON(enriched)
            return
        }

        guard !matches.isEmpty else {
            print(style.yellow("Port \(port) is not currently in use."))
            return
        }

        for (index, item) in matches.enumerated() {
            if index > 0 { print("") }
            let lanExposed = AnomalyDetectionService.isLANExposedAddress(item.address)
            let trust = item.pid.map { CodeSignatureInspector.inspect(pid: $0, startTime: item.process?.startTime) }
            print(style.bold("Port \(item.number) [\(item.proto.rawValue) \(item.state.rawValue)]"))
            print("  Address : \(item.address)")
            print("  Scope   : \(lanExposed ? style.yellow("LAN-EXPOSED") : style.green("LOOPBACK"))")
            print("  Service : \(item.serviceName ?? "-")")
            print("  Safety  : \(style.safetyLabel(item.safetyLevel))  (\(item.safetyLevel.description))")
            print("  Conns   : \(item.connectionCount)")
            print("  PID     : \(item.pid.map(String.init) ?? "N/A (restricted)")")
            print("  Process : \(item.processName ?? "Unknown")")
            if let trust {
                print("  Trust   : \(trust.summary)" + (trust.isHardenedRuntime ? " [Hardened RT]" : ""))
            }
            print("  User    : \(item.user ?? "-")")
            if let proc = item.process {
                print("  PPID    : \(proc.parentId)")
                print("  Status  : \(proc.status.rawValue)")
                print("  CPU     : \(LimenCore.formatPercent(proc.cpuUsage))")
                print("  Memory  : \(LimenCore.formatBytes(proc.memoryBytes)) (\(LimenCore.formatPercent(proc.memoryPercent)))")
                print("  Threads : \(proc.threadCount)")
                print("  Uptime  : \(LimenCore.formatUptime(from: proc.startTime))")
            }
            if let path = item.path {
                print("  Path    : \(path)")
            }
            if let cmd = item.command {
                print("  Command : \(cmd)")
            }
            if !item.siblingPorts.isEmpty {
                print("  Siblings: \(item.siblingPorts.map(String.init).joined(separator: ", "))")
            }
        }
    }
}

public struct PortsCloseCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "close",
        abstract: "Close one or more ports (or all non-critical listening ports)."
    )

    @Argument(help: "Port number(s) to close.")
    var ports: [UInt16] = []

    @Option(name: .long, help: "Filter by protocol (tcp or udp).")
    var proto: ProtocolFilter?

    @Flag(name: .shortAndLong, help: "Force close with SIGKILL (-9).")
    var force: Bool = false

    @Flag(name: .shortAndLong, help: "Send SIGTERM first, then escalate to SIGKILL (-9) if the process does not exit within the grace timeout.")
    var escalate: Bool = false

    @Flag(name: .shortAndLong, help: "Skip confirmation prompt.")
    var yes: Bool = false

    @Flag(name: .long, help: "Close all non-critical, non-system listening ports.")
    var allNonCritical: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        let result: BulkCloseResult
        if allNonCritical {
            let closable = try await core.getDetailedPorts(listeningOnly: true).filter {
                $0.safetyLevel != .critical && $0.safetyLevel != .system
            }
            if closable.isEmpty {
                if json {
                    try JSONOutput.printJSON(BulkCloseResult(results: []))
                } else {
                    print(style.dim("No non-critical, non-system listening ports to close."))
                }
                return
            }
            if !yes && !json {
                let list = closable.map { "\($0.number)/\($0.proto.rawValue)" }.joined(separator: ", ")
                guard try SharedHelpers.confirmOrFailNonInteractive("Close \(closable.count) non-critical port(s) [\(list)]?") else {
                    print("Cancelled.")
                    return
                }
            }
            result = await core.closeDetailedPorts(closable, forceQuit: force, allowSystem: false, escalate: escalate)
        } else {
            guard !ports.isEmpty else {
                throw ValidationError("Specify one or more port numbers, or pass --all-non-critical.")
            }
            let allItems = try await core.getDetailedPorts(listeningOnly: false)
            let portSet = Set(ports)
            let targets = SharedHelpers.filterDetailedPorts(
                allItems.filter { portSet.contains($0.number) },
                proto: proto,
                query: nil
            )
            guard !targets.isEmpty else {
                if json {
                    try JSONOutput.printJSON(BulkCloseResult(results: []))
                } else {
                    print(style.yellow("No matching active ports found."))
                }
                throw ExitCode.failure
            }
            let hasSystem = targets.contains { $0.safetyLevel == .system }
            if !yes && !json {
                let names = targets.map { "\($0.number)/\($0.proto.rawValue) (\($0.processName ?? "unknown"))" }.joined(separator: ", ")
                let warn = hasSystem ? " [INCLUDES SYSTEM PORT]" : ""
                guard try SharedHelpers.confirmOrFailNonInteractive("Close\(warn) \(names)?") else {
                    print("Cancelled.")
                    return
                }
            }
            result = await core.closeDetailedPorts(
                targets,
                forceQuit: force,
                allowSystem: yes || hasSystem,
                escalate: escalate
            )
        }

        if json {
            try JSONOutput.printJSON(result)
        } else {
            SharedHelpers.printBulkCloseSummary(result, forceKill: force, style: style)
        }

        if allNonCritical {
            if result.failed > 0 {
                throw ExitCode.failure
            }
        } else {
            if result.failed > 0 || result.skippedCritical > 0 || (result.totalAttempted > 0 && result.succeeded == 0) {
                throw ExitCode.failure
            }
        }
    }
}
