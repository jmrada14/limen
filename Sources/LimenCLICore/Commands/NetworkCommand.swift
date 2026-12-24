//
//  NetworkCommand.swift
//  LimenCLICore
//
//  `limen net`: active connections, network interfaces, and live stats.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct NetworkCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "net",
        abstract: "Inspect network connections, interfaces, and traffic statistics.",
        subcommands: [
            NetworkConnectionsCommand.self,
            NetworkInterfacesCommand.self,
            NetworkStatsCommand.self,
        ],
        defaultSubcommand: NetworkConnectionsCommand.self
    )

    public init() {}
}

public struct NetworkConnectionsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "connections",
        abstract: "List active TCP/UDP network connections."
    )

    @Option(name: .long, help: "Filter by state (e.g. ESTABLISHED, LISTEN, TIME_WAIT).")
    var state: String?

    @Option(name: .long, help: "Filter by PID.")
    var pid: Int32?

    @Option(name: .long, help: "Filter by process name substring.")
    var process: String?

    @Option(name: .long, help: "Filter by protocol (tcp or udp).")
    var proto: ProtocolFilter?

    @Flag(name: .long, help: "Resolve remote IP addresses via reverse DNS.")
    var resolve: Bool = false

    @Option(name: .shortAndLong, help: "Maximum number of connections to display (0 for all).")
    var limit: Int = 50

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard
        var connections = try await core.network.listConnections()

        if let state, !state.isEmpty {
            let target = state.uppercased()
            connections = connections.filter { $0.state.rawValue.uppercased() == target }
        }
        if let pid {
            connections = connections.filter { $0.pid == pid }
        }
        if let process, !process.isEmpty {
            let needle = process.lowercased()
            connections = connections.filter { $0.processName?.lowercased().contains(needle) ?? false }
        }
        if let proto {
            connections = connections.filter { proto.matches($0.protocol) }
        }

        if limit > 0 && connections.count > limit {
            connections = Array(connections.prefix(limit))
        }

        if json {
            try JSONOutput.printJSON(connections)
            return
        }

        if connections.isEmpty {
            print(style.dim("No matching connections found."))
            return
        }

        var resolvedCache: [String: String] = [:]
        if resolve {
            let uniqueRemotes = Set(connections.map(\.remoteAddress).filter { !$0.isEmpty && $0 != "*" && $0 != "0.0.0.0" && $0 != "::" })
            for ip in uniqueRemotes {
                if let host = await core.network.resolveHostname(for: ip) {
                    resolvedCache[ip] = host
                }
            }
        }

        let columns = [
            TableColumn("PROTO", minWidth: 5),
            TableColumn("STATE", minWidth: 11),
            TableColumn("LOCAL", maxWidth: 28),
            TableColumn("REMOTE", maxWidth: 32),
            TableColumn("PID", alignment: .right, minWidth: 5),
            TableColumn("PROCESS", maxWidth: 20),
        ]

        let rows = connections.map { conn in
            let remoteHost = resolvedCache[conn.remoteAddress] ?? conn.remoteAddress
            let remoteEndpoint = conn.remotePort > 0 ? "\(remoteHost):\(conn.remotePort)" : "-"
            return [
                conn.protocol.rawValue,
                style.stateLabel(conn.state),
                conn.localEndpoint,
                remoteEndpoint,
                conn.pid.map(String.init) ?? "-",
                conn.processName ?? "(restricted)",
            ]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
    }
}

public struct NetworkInterfacesCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "interfaces",
        abstract: "List network interfaces and zero-subprocess traffic counters."
    )

    @Flag(name: .long, help: "Only display interfaces that are UP.")
    var upOnly: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        var interfaces = try await LimenCore.shared.network.listInterfaces()
        if upOnly {
            interfaces = interfaces.filter(\.isUp)
        }

        if json {
            try JSONOutput.printJSON(interfaces)
            return
        }

        let columns = [
            TableColumn("NAME", minWidth: 6),
            TableColumn("TYPE", maxWidth: 16),
            TableColumn("UP", minWidth: 4),
            TableColumn("MTU", alignment: .right, minWidth: 5),
            TableColumn("MAC", minWidth: 17),
            TableColumn("IPv4", maxWidth: 22),
            TableColumn("RX", alignment: .right, minWidth: 9),
            TableColumn("TX", alignment: .right, minWidth: 9),
        ]

        let rows = interfaces.map { iface in
            [
                style.bold(iface.name),
                iface.displayName,
                iface.isUp ? style.green("UP") : style.dim("DOWN"),
                iface.mtu > 0 ? "\(iface.mtu)" : "-",
                iface.macAddress ?? "-",
                iface.ipv4Addresses.joined(separator: ", "),
                LimenCore.formatBytes(iface.bytesIn),
                LimenCore.formatBytes(iface.bytesOut),
            ]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
    }
}

public struct NetworkStatsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "stats",
        abstract: "Show aggregate network throughput and connection counts."
    )

    @Flag(name: .shortAndLong, help: "Continuously refresh network statistics.")
    var watch: Bool = false

    @Option(name: .shortAndLong, help: "Refresh interval in seconds when watching.")
    var interval: Double = 2.0

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        repeat {
            let stats = try await core.network.getStats()
            if json {
                try JSONOutput.printJSON(stats)
            } else {
                if watch {
                    print("\u{1B}[H\u{1B}[2J", terminator: "")
                }
                print(style.bold("Network Statistics"))
                print("  Active Connections : \(stats.activeConnections)")
                print("  Total RX           : \(LimenCore.formatBytes(stats.totalBytesIn)) (\(stats.totalPacketsIn) packets)")
                print("  Total TX           : \(LimenCore.formatBytes(stats.totalBytesOut)) (\(stats.totalPacketsOut) packets)")
                print("  RX Rate            : \(LimenCore.formatBytesPerSecond(stats.bytesInPerSecond))")
                print("  TX Rate            : \(LimenCore.formatBytesPerSecond(stats.bytesOutPerSecond))")
                fflush(stdout)
            }

            if watch {
                try? await Task.sleep(nanoseconds: UInt64(max(0.2, interval) * 1_000_000_000))
            }
        } while watch
    }
}
