//
//  NetworkMonitorCommand.swift
//  LimenCLICore
//
//  `limen nm` (alias `netmon`, also `limen net monitor`): full-screen interactive
//  real-time network monitor TUI with non-interactive `--once` / `--json` support.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum NetworkMonitorTabArg: String, ExpressibleByArgument, CaseIterable {
    case connections
    case processes
    case interfaces
    case wifi

    var tab: NetworkMonitorTab {
        switch self {
        case .connections: return .connections
        case .processes: return .processes
        case .interfaces: return .interfaces
        case .wifi: return .wifiAndHealth
        }
    }
}

public struct NetworkMonitorCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "nm",
        abstract: "Interactive live network monitor (throughput sparklines, sockets, interfaces, Wi-Fi & health).",
        discussion: """
        EXAMPLES:
          limen nm                     # Full-screen interactive TUI
          limen nm --once --json       # Non-interactive single snapshot for agents
          limen nm --probe --once --json
        """,
        aliases: ["netmon"]
    )

    @Option(name: .shortAndLong, help: "Refresh interval in seconds.")
    var interval: Double = 1.5

    @Option(name: .long, help: "Filter to a specific interface (or 'all' to include loopback).")
    var interface: String?

    @Option(name: .long, help: "Initial tab: connections, processes, interfaces, or wifi.")
    var tab: NetworkMonitorTabArg = .connections

    @Flag(name: .shortAndLong, help: "Enable reverse DNS resolution for remote endpoints.")
    var resolve: Bool = false

    @Flag(name: .shortAndLong, help: "Run active gateway/DNS/internet/Wi-Fi diagnostics on launch.")
    var probe: Bool = false

    @Flag(name: .long, help: "Capture a single snapshot and print non-interactively.")
    var once: Bool = false

    @Flag(name: .long, help: "Output JSON snapshot (implies --once).")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        try await Self.execute(
            interval: interval,
            interface: interface,
            tab: tab,
            resolve: resolve,
            probe: probe,
            once: once,
            json: json
        )
    }

    public static func execute(
        interval: Double,
        interface: String?,
        tab: NetworkMonitorTabArg,
        resolve: Bool,
        probe: Bool,
        once: Bool,
        json: Bool
    ) async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        let ifaceFilter: NetworkInterfaceFilterMode
        if let interface, !interface.trimmingCharacters(in: .whitespaces).isEmpty {
            let trimmed = interface.trimmingCharacters(in: .whitespaces)
            ifaceFilter = trimmed.lowercased() == "all" ? .allIncludingLoopback : .specific(trimmed)
        } else {
            ifaceFilter = .allExternal
        }

        // Perform a quick two-point sample (200ms) so RX/s and TX/s are immediately populated.
        _ = try await core.networkAnalyzer.sampleSnapshot(resolveHostnames: false)
        try? await Task.sleep(nanoseconds: 200_000_000)
        let snapshot = try await core.networkAnalyzer.sampleSnapshot(resolveHostnames: resolve)

        if json {
            if probe {
                let diag = try await core.networkAnalyzer.analyzeNetwork(includeWiFiScan: true)
                struct Payload: Encodable {
                    let snapshot: NetworkMonitorSnapshot
                    let diagnostics: NetworkAnalysisReport
                }
                try JSONOutput.printJSON(Payload(snapshot: snapshot, diagnostics: diag))
            } else {
                try JSONOutput.printJSON(snapshot)
            }
            return
        }

        if once || !TerminalController.isInteractiveTTY {
            let diag = probe ? try? await core.networkAnalyzer.analyzeNetwork(includeWiFiScan: true) : nil
            printNonInteractiveSummary(snapshot: snapshot, diagnostics: diag, ifaceFilter: ifaceFilter, style: style)
            return
        }

        let initialState = NetworkMonitorState(
            activeTab: tab.tab,
            interfaceFilter: ifaceFilter,
            resolveHostnames: resolve,
            snapshot: snapshot
        )
        let tui = NetworkMonitorTUI(core: core, style: style)
        try await tui.run(initialState: initialState, interval: interval, runInitialDiagnostics: probe)
    }

    private static func printNonInteractiveSummary(
        snapshot: NetworkMonitorSnapshot,
        diagnostics: NetworkAnalysisReport?,
        ifaceFilter: NetworkInterfaceFilterMode,
        style: ANSIStyle
    ) {
        let rxRate: Double
        let txRate: Double
        switch ifaceFilter {
        case .allExternal:
            rxRate = snapshot.externalRxBytesPerSecond
            txRate = snapshot.externalTxBytesPerSecond
        case .allIncludingLoopback:
            rxRate = snapshot.externalRxBytesPerSecond + snapshot.loopbackRxBytesPerSecond
            txRate = snapshot.externalTxBytesPerSecond + snapshot.loopbackTxBytesPerSecond
        case .specific(let name):
            let hit = snapshot.interfaces.first(where: { $0.id == name })
            rxRate = hit?.rxBytesPerSecond ?? 0
            txRate = hit?.txBytesPerSecond ?? 0
        }

        print(style.bold(style.cyan("LIMEN NETWORK MONITOR")) + style.dim("  •  \(snapshot.route.defaultInterface ?? "-")  •  GW \(snapshot.route.defaultGateway ?? "-")"))
        print(style.dim(String(repeating: "─", count: 78)))
        print("  Scope     : \(ifaceFilter.label)")
        print("  RX / TX   : \(LimenCore.formatBytesPerSecond(rxRate))  /  \(LimenCore.formatBytesPerSecond(txRate))  (loopback \(LimenCore.formatBytesPerSecond(snapshot.loopbackRxBytesPerSecond)) / \(LimenCore.formatBytesPerSecond(snapshot.loopbackTxBytesPerSecond)))")
        print("  Totals    : RX \(LimenCore.formatBytes(snapshot.totalBytesIn))  •  TX \(LimenCore.formatBytes(snapshot.totalBytesOut))")
        print("  DNS       : \(snapshot.route.dnsServers.isEmpty ? "-" : snapshot.route.dnsServers.joined(separator: ", "))")
        print("  Sockets   : \(snapshot.analytics.totalConnections) total  •  \(snapshot.analytics.stateCounts["ESTABLISHED"] ?? 0) ESTABLISHED  •  \(snapshot.analytics.stateCounts["LISTEN"] ?? 0) LISTEN  •  \(snapshot.analytics.stateCounts["CLOSE_WAIT"] ?? 0) CLOSE_WAIT")
        if let wifi = snapshot.wifi {
            print("  Wi-Fi     : \(wifi.displaySSID)  \(wifi.rssi.map { "\($0) dBm" } ?? "-")  \(wifi.channel?.displayString ?? "-")")
        }

        let topProcs = Array(snapshot.analytics.topProcesses.prefix(8))
        if !topProcs.isEmpty {
            print("")
            print(style.bold("Top Network Processes"))
            let cols = [
                TableColumn("PID", alignment: .right, minWidth: 6),
                TableColumn("PROCESS", maxWidth: 22),
                TableColumn("TOTAL", alignment: .right, minWidth: 5),
                TableColumn("ESTAB", alignment: .right, minWidth: 5),
                TableColumn("LISTEN", alignment: .right, minWidth: 6),
                TableColumn("REMOTES", alignment: .right, minWidth: 7),
            ]
            let rows = topProcs.map {
                [$0.pid.map(String.init) ?? "-", $0.processName, "\($0.totalConnections)", "\($0.establishedCount)", "\($0.listeningCount)", "\($0.uniqueRemoteHosts)"]
            }
            print(TableFormatter.render(columns: cols, rows: rows, style: style))
        }

        if let diag = diagnostics {
            print("")
            print(style.bold("Diagnostics Summary") + "  •  Score \(diag.healthScore)/100 (\(diag.status))")
            for f in diag.findings.prefix(6) {
                print("  [\(SparklineFormatter.diagnosticSeverityLabel(f.severity, style: style))] \(f.title)")
            }
        }
        fflush(stdout)
    }
}
