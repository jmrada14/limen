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
        abstract: "Inspect network connections, interfaces, traffic statistics, diagnostics, and Wi-Fi.",
        discussion: """
        EXAMPLES:
          limen net connections --state ESTABLISHED --resolve --json
          limen net interfaces --up-only --rates --json
          limen net analyze --json
          limen net ping 1.1.1.1 --port 443 --count 4 --json
        """,
        subcommands: [
            NetworkConnectionsCommand.self,
            NetworkInterfacesCommand.self,
            NetworkStatsCommand.self,
            NetworkMonitorSubcommand.self,
            NetworkAnalyzeCommand.self,
            NetworkPingCommand.self,
            WiFiCommand.self,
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
        abstract: "List network interfaces, zero-subprocess traffic counters, and optional live rates."
    )

    @Flag(name: .long, help: "Only display interfaces that are UP.")
    var upOnly: Bool = false

    @Flag(name: .shortAndLong, help: "Take a two-point sample to display RX/s, TX/s, and error/drop counters.")
    var rates: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let core = LimenCore.shared

        if rates {
            _ = try await core.networkAnalyzer.sampleSnapshot(resolveHostnames: false)
            try? await Task.sleep(nanoseconds: 250_000_000)
            let snap = try await core.networkAnalyzer.sampleSnapshot(resolveHostnames: false)
            var items = snap.interfaces
            if upOnly {
                items = items.filter { $0.interface.isUp }
            }
            if json {
                try JSONOutput.printJSON(items)
                return
            }

            let columns = [
                TableColumn("NAME", minWidth: 6),
                TableColumn("TYPE", maxWidth: 16),
                TableColumn("UP", minWidth: 4),
                TableColumn("RX/s", alignment: .right, minWidth: 10),
                TableColumn("TX/s", alignment: .right, minWidth: 10),
                TableColumn("ERR/DROP", alignment: .right, minWidth: 10),
                TableColumn("MTU", alignment: .right, minWidth: 5),
                TableColumn("IPv4", maxWidth: 22),
            ]
            let rows = items.map { item in
                let iface = item.interface
                let errs = iface.errorsIn + iface.errorsOut
                let drops = iface.dropsIn + iface.dropsOut
                let errDropStr = "\(errs)/\(drops)"
                return [
                    style.bold(iface.name),
                    iface.displayName,
                    iface.isUp ? style.green("UP") : style.dim("DOWN"),
                    LimenCore.formatBytesPerSecond(item.rxBytesPerSecond),
                    LimenCore.formatBytesPerSecond(item.txBytesPerSecond),
                    (errs > 0 || drops > 0) ? style.yellow(errDropStr) : errDropStr,
                    iface.mtu > 0 ? "\(iface.mtu)" : "-",
                    iface.ipv4Addresses.joined(separator: ", "),
                ]
            }
            print(TableFormatter.render(columns: columns, rows: rows, style: style))
            return
        }

        var interfaces = try await core.network.listInterfaces()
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
            TableColumn("ERR/DROP", alignment: .right, minWidth: 8),
        ]

        let rows = interfaces.map { iface in
            let errs = iface.errorsIn + iface.errorsOut
            let drops = iface.dropsIn + iface.dropsOut
            let errDrop = "\(errs)/\(drops)"
            return [
                style.bold(iface.name),
                iface.displayName,
                iface.isUp ? style.green("UP") : style.dim("DOWN"),
                iface.mtu > 0 ? "\(iface.mtu)" : "-",
                iface.macAddress ?? "-",
                iface.ipv4Addresses.joined(separator: ", "),
                LimenCore.formatBytes(iface.bytesIn),
                LimenCore.formatBytes(iface.bytesOut),
                (errs > 0 || drops > 0) ? style.yellow(errDrop) : errDrop,
            ]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
    }
}

public struct NetworkStatsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "stats",
        abstract: "Show aggregate network throughput, sparklines, state counts, and top talkers."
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
            let snap = try await core.networkAnalyzer.sampleSnapshot(resolveHostnames: false)
            if json {
                try JSONOutput.printJSON(snap)
            } else {
                if watch {
                    print("\u{1B}[H\u{1B}[2J", terminator: "")
                }
                let rxSpark = style.green(SparklineFormatter.render(snap.rxHistory, width: 24))
                let txSpark = style.cyan(SparklineFormatter.render(snap.txHistory, width: 24))

                print(style.bold(style.cyan("Network Statistics")) + style.dim("  •  \(snap.route.defaultInterface ?? "-")  •  GW \(snap.route.defaultGateway ?? "-")"))
                print(style.dim(String(repeating: "─", count: 72)))
                print("  Active Connections : \(snap.analytics.totalConnections)")
                print("  Total RX / TX      : \(LimenCore.formatBytes(snap.totalBytesIn))  /  \(LimenCore.formatBytes(snap.totalBytesOut))")
                print("  External RX Rate   : \(ANSIStyle.padLeft(LimenCore.formatBytesPerSecond(snap.externalRxBytesPerSecond), to: 10))  \(rxSpark)")
                print("  External TX Rate   : \(ANSIStyle.padLeft(LimenCore.formatBytesPerSecond(snap.externalTxBytesPerSecond), to: 10))  \(txSpark)")
                print("  Loopback RX / TX   : \(LimenCore.formatBytesPerSecond(snap.loopbackRxBytesPerSecond))  /  \(LimenCore.formatBytesPerSecond(snap.loopbackTxBytesPerSecond))")

                let stateOrder = ["ESTABLISHED", "LISTEN", "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT", "SYN_RECV"]
                let stateParts = stateOrder.compactMap { key -> String? in
                    guard let count = snap.analytics.stateCounts[key], count > 0 else { return nil }
                    return "\(key): \(count)"
                }
                if !stateParts.isEmpty {
                    print("  Socket States      : " + stateParts.joined(separator: "  •  "))
                }

                let topTalkers = Array(snap.analytics.topProcesses.prefix(5))
                if !topTalkers.isEmpty {
                    print("")
                    print(style.bold("Top Talkers (by connections)"))
                    let cols = [
                        TableColumn("PID", alignment: .right, minWidth: 6),
                        TableColumn("PROCESS", maxWidth: 22),
                        TableColumn("TOTAL", alignment: .right, minWidth: 5),
                        TableColumn("ESTAB", alignment: .right, minWidth: 5),
                        TableColumn("LISTEN", alignment: .right, minWidth: 6),
                        TableColumn("REMOTES", alignment: .right, minWidth: 7),
                    ]
                    let rows = topTalkers.map {
                        [$0.pid.map(String.init) ?? "-", $0.processName, "\($0.totalConnections)", "\($0.establishedCount)", "\($0.listeningCount)", "\($0.uniqueRemoteHosts)"]
                    }
                    print(TableFormatter.render(columns: cols, rows: rows, style: style))
                }
                fflush(stdout)
            }

            if watch {
                try? await Task.sleep(nanoseconds: UInt64(max(0.2, interval) * 1_000_000_000))
            }
        } while watch
    }
}

public struct NetworkMonitorSubcommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "monitor",
        abstract: "Launch the interactive live network monitor (alias for `limen nm`)."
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
        try await NetworkMonitorCommand.execute(
            interval: interval,
            interface: interface,
            tab: tab,
            resolve: resolve,
            probe: probe,
            once: once,
            json: json
        )
    }
}

public struct NetworkAnalyzeCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "analyze",
        abstract: "Run end-to-end network diagnostics across route, DNS, gateway/WAN latency, sockets, and Wi-Fi.",
        aliases: ["diag", "doctor"]
    )

    @Option(name: .long, help: "Internet target host to probe.")
    var target: String = "1.1.1.1"

    @Option(name: .long, help: "TCP port on the internet target.")
    var port: UInt16 = 443

    @Option(name: .long, help: "Hostname to resolve for DNS timing diagnostics.")
    var dnsHost: String = "one.one.one.one"

    @Option(name: .shortAndLong, help: "Number of probe samples per hop.")
    var samples: Int = 4

    @Flag(name: .long, help: "Skip nearby Wi-Fi AP scanning.")
    var noWifiScan: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard
        let report = try await core.networkAnalyzer.analyzeNetwork(
            internetTarget: target,
            internetPort: port,
            dnsTestHost: dnsHost,
            probeCount: max(1, samples),
            includeWiFiScan: !noWifiScan
        )

        if json {
            try JSONOutput.printJSON(report)
            return
        }

        let scoreText = report.healthScore >= 80
            ? style.green("\(report.healthScore)/100 (\(report.status))")
            : (report.healthScore >= 50 ? style.yellow("\(report.healthScore)/100 (\(report.status))") : style.red("\(report.healthScore)/100 (\(report.status))"))

        print(style.bold(style.cyan("LIMEN NETWORK ANALYSIS")) + style.dim("  •  Health: ") + scoreText)
        print(style.dim(String(repeating: "─", count: 78)))
        print("  Route / GW   : \(report.route.defaultInterface ?? "-")  →  \(report.route.defaultGateway ?? "-")")
        print("  DNS Servers  : \(report.route.dnsServers.isEmpty ? "-" : report.route.dnsServers.joined(separator: ", "))")
        print("  DNS Timing   : \(report.dnsLookupHost) → \(report.dnsResolvedAddress ?? "FAILED") (\(SparklineFormatter.formatMs(report.dnsLookupMs)))")
        if let wifi = report.wifiReport?.currentInterface {
            let bar = SparklineFormatter.signalBar(percent: wifi.signalQualityPercent, width: 10, style: style)
            print("  Wi-Fi Link   : \(wifi.displaySSID)  \(bar) \(wifi.rssi.map { "\($0) dBm" } ?? "-")  \(wifi.channel?.displayString ?? "-")")
        }

        print("")
        print(style.bold("Latency & Loss Probes"))
        let probeRows = [
            ("Gateway", report.gatewayProbe),
            ("DNS Server", report.dnsServerProbe),
            ("Internet", report.internetProbe),
        ].compactMap { label, p -> [String]? in
            guard let p else { return nil }
            let targetLabel = p.port.map { "\(p.target):\($0)" } ?? p.target
            return [
                label,
                targetLabel,
                p.method.rawValue,
                SparklineFormatter.formatMs(p.minMs),
                SparklineFormatter.formatMs(p.avgMs),
                SparklineFormatter.formatMs(p.p95Ms),
                SparklineFormatter.formatMs(p.jitterMs),
                String(format: "%.0f%%", p.packetLossPercent),
            ]
        }
        if !probeRows.isEmpty {
            let cols = [
                TableColumn("HOP", minWidth: 10),
                TableColumn("TARGET", maxWidth: 24),
                TableColumn("METHOD", minWidth: 6),
                TableColumn("MIN", alignment: .right, minWidth: 8),
                TableColumn("AVG", alignment: .right, minWidth: 8),
                TableColumn("P95", alignment: .right, minWidth: 8),
                TableColumn("JITTER", alignment: .right, minWidth: 8),
                TableColumn("LOSS", alignment: .right, minWidth: 5),
            ]
            print(TableFormatter.render(columns: cols, rows: probeRows, style: style))
        }

        print("")
        print(style.bold("Socket Summary"))
        let est = report.analytics.stateCounts["ESTABLISHED"] ?? 0
        let lst = report.analytics.stateCounts["LISTEN"] ?? 0
        let cw = report.analytics.stateCounts["CLOSE_WAIT"] ?? 0
        let syn = report.analytics.stateCounts["SYN_SENT"] ?? 0
        print("  Total: \(report.analytics.totalConnections)  •  ESTABLISHED: \(est)  •  LISTEN: \(lst)  •  CLOSE_WAIT: \(cw)  •  SYN_SENT: \(syn)")

        if !report.findings.isEmpty {
            print("")
            print(style.bold("Findings & Recommendations"))
            for f in report.findings {
                print("  [\(SparklineFormatter.diagnosticSeverityLabel(f.severity, style: style))] \(f.title)")
                print("             \(style.dim(f.detail))")
                if let rec = f.recommendation {
                    print("             \(style.cyan("→ " + rec))")
                }
            }
        }
    }
}

public struct NetworkPingCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "ping",
        abstract: "Measure RTT, p95 latency, jitter, and packet loss via ICMP or non-blocking TCP probes.",
        aliases: ["probe"]
    )

    @Argument(help: "Target host or host:port (omit to probe default gateway and 1.1.1.1:443).")
    var target: String?

    @Option(name: .shortAndLong, help: "TCP port to probe (switches probe mode to TCP).")
    var port: UInt16?

    @Flag(name: .long, help: "Prefer TCP connect probes instead of ICMP ping.")
    var tcp: Bool = false

    @Option(name: .shortAndLong, help: "Number of probe samples.")
    var count: Int = 5

    @Option(name: .long, help: "Per-probe timeout in milliseconds.")
    var timeoutMs: Int = 1000

    @Flag(name: .shortAndLong, help: "Continuously repeat probe rounds.")
    var watch: Bool = false

    @Option(name: .shortAndLong, help: "Interval between rounds in seconds when watching.")
    var interval: Double = 2.0

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        let targets: [(String, UInt16?, Bool)]
        if let target, !target.trimmingCharacters(in: .whitespaces).isEmpty {
            targets = [(target, port, tcp)]
        } else {
            let route = await core.networkAnalyzer.readRouteConfiguration()
            var defaults: [(String, UInt16?, Bool)] = []
            if let gw = route.defaultGateway {
                defaults.append((gw, nil, false))
            }
            defaults.append(("1.1.1.1", 443, true))
            targets = defaults
        }

        repeat {
            var results: [LatencyProbeResult] = []
            for (t, p, preferTCP) in targets {
                let res = await LatencyProber.probeHost(
                    target: t,
                    port: p,
                    count: max(1, count),
                    timeoutMs: max(100, timeoutMs),
                    preferTCP: preferTCP
                )
                results.append(res)
            }

            if json {
                try JSONOutput.printJSON(results)
            } else {
                if watch {
                    print("\u{1B}[H\u{1B}[2J", terminator: "")
                }
                for res in results {
                    let endpoint = res.port.map { "\(res.target):\($0)" } ?? res.target
                    let ipSuffix = (res.resolvedAddress != nil && res.resolvedAddress != res.target) ? " (\(res.resolvedAddress!))" : ""
                    let rtts = res.samples.compactMap { $0.succeeded ? $0.rttMs : nil }
                    let spark = style.cyan(SparklineFormatter.render(rtts, width: max(8, min(30, res.samples.count * 2)), minPeak: 1.0))

                    print(style.bold("Probe \(endpoint)\(ipSuffix)") + style.dim("  [\(res.method.rawValue)]"))
                    print("  RTT        : \(spark)  min \(SparklineFormatter.formatMs(res.minMs))  •  avg \(SparklineFormatter.formatMs(res.avgMs))  •  p95 \(SparklineFormatter.formatMs(res.p95Ms))  •  max \(SparklineFormatter.formatMs(res.maxMs))")
                    let lossColor = res.packetLossPercent == 0 ? style.green("0%") : style.red(String(format: "%.0f%%", res.packetLossPercent))
                    print("  Stability  : jitter \(SparklineFormatter.formatMs(res.jitterMs))  •  loss \(lossColor) (\(res.received)/\(res.transmitted) received)")
                    print("")
                }
                fflush(stdout)
            }

            if watch {
                try? await Task.sleep(nanoseconds: UInt64(max(0.5, interval) * 1_000_000_000))
            }
        } while watch
    }
}

