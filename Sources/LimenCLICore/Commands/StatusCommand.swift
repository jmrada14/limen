//
//  StatusCommand.swift
//  LimenCLICore
//
//  `limen status`: fast overview dashboard of processes, listening ports,
//  network stats, and active anomalies.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct StatusCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "status",
        abstract: "Show a concise overview of processes, ports, network traffic, and anomalies."
    )

    @Flag(name: .shortAndLong, help: "Continuously refresh the status dashboard.")
    var watch: Bool = false

    @Option(name: .shortAndLong, help: "Refresh interval in seconds when watching.")
    var interval: Double = 2.0

    @Flag(name: .long, help: "Output JSON snapshot.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        repeat {
            async let snapshotTask = core.getSystemSnapshot()
            async let interfacesTask = core.network.listInterfaces()
            let (snapshot, interfaces) = try await (snapshotTask, interfacesTask)

            let anomalies = core.anomalyDetection.analyze(
                processes: snapshot.processes,
                connections: snapshot.connections,
                ports: snapshot.listeningPorts,
                networkStats: snapshot.networkStats
            )

            if json {
                struct StatusPayload: Encodable {
                    let timestamp: Date
                    let processes: [LimenProcess]
                    let connections: [NetworkConnection]
                    let listeningPorts: [LimenPort]
                    let portSummary: PortSummary
                    let networkStats: NetworkStats
                    let interfaces: [NetworkInterface]
                    let anomalies: [Anomaly]
                }
                let payload = StatusPayload(
                    timestamp: snapshot.timestamp,
                    processes: snapshot.processes,
                    connections: snapshot.connections,
                    listeningPorts: snapshot.listeningPorts,
                    portSummary: snapshot.portSummary,
                    networkStats: snapshot.networkStats,
                    interfaces: interfaces,
                    anomalies: anomalies
                )
                try JSONOutput.printJSON(payload)
            } else {
                if watch {
                    print("\u{1B}[H\u{1B}[2J", terminator: "")
                }

                let activeIfaces = interfaces.filter(\.isUp).count
                print(style.bold(style.cyan("LIMEN STATUS")) + style.dim("  •  \(snapshot.processCount) processes  •  \(snapshot.listeningPortCount) listening ports  •  \(snapshot.connectionCount) connections  •  \(activeIfaces) up interfaces"))
                print(style.dim(String(repeating: "─", count: 78)))

                print(
                    "Traffic : RX \(LimenCore.formatBytes(snapshot.networkStats.totalBytesIn)) (\(LimenCore.formatBytesPerSecond(snapshot.networkStats.bytesInPerSecond)))  •  " +
                    "TX \(LimenCore.formatBytes(snapshot.networkStats.totalBytesOut)) (\(LimenCore.formatBytesPerSecond(snapshot.networkStats.bytesOutPerSecond)))"
                )
                print(
                    "Ports   : \(snapshot.portSummary.totalListening) listening  •  " +
                    "\(snapshot.portSummary.tcpPorts) TCP  •  " +
                    "\(snapshot.portSummary.udpPorts) UDP  •  " +
                    "\(snapshot.portSummary.portsUnder1024) privileged (<1024)"
                )
                print("Alerts  : \(anomalies.isEmpty ? style.green("0 active anomalies") : style.yellow("\(anomalies.count) anomaly(s) detected"))")
                print("")

                print(style.bold("Top Processes (by CPU)"))
                let topProcs = Array(snapshot.processes.prefix(5))
                let procCols = [
                    TableColumn("PID", alignment: .right, minWidth: 5),
                    TableColumn("USER", minWidth: 4, maxWidth: 12),
                    TableColumn("CPU%", alignment: .right, minWidth: 5),
                    TableColumn("MEM", alignment: .right, minWidth: 8),
                    TableColumn("PROCESS", maxWidth: 24),
                ]
                let procRows = topProcs.map {
                    ["\($0.id)", $0.user, String(format: "%.1f", $0.cpuUsage), LimenCore.formatBytes($0.memoryBytes), $0.name]
                }
                print(TableFormatter.render(columns: procCols, rows: procRows, style: style))

                if !snapshot.listeningPorts.isEmpty {
                    print("")
                    print(style.bold("Listening Ports"))
                    let topPorts = Array(snapshot.listeningPorts.prefix(8))
                    let portCols = [
                        TableColumn("PORT", alignment: .right, minWidth: 5),
                        TableColumn("PROTO", minWidth: 5),
                        TableColumn("ADDRESS", maxWidth: 18),
                        TableColumn("PID", alignment: .right, minWidth: 5),
                        TableColumn("PROCESS", maxWidth: 20),
                        TableColumn("SAFE", minWidth: 4),
                    ]
                    let portRows = topPorts.map {
                        [
                            "\($0.number)",
                            $0.protocol.rawValue,
                            $0.address,
                            $0.pid.map(String.init) ?? "-",
                            $0.processName ?? "(restricted)",
                            style.safetyLabel($0.safetyLevel),
                        ]
                    }
                    print(TableFormatter.render(columns: portCols, rows: portRows, style: style))
                }

                if !anomalies.isEmpty {
                    print("")
                    print(style.bold("Active Anomalies"))
                    for anomaly in anomalies.prefix(5) {
                        print("  [\(style.severityLabel(anomaly.severity))] \(anomaly.title) — \(style.dim(anomaly.description))")
                    }
                }

                fflush(stdout)
            }

            if watch {
                try? await Task.sleep(nanoseconds: UInt64(max(0.2, interval) * 1_000_000_000))
            }
        } while watch
    }
}
