//
//  AnomaliesCommand.swift
//  LimenCLICore
//
//  `limen anomalies`: stateless and multi-sample baseline anomaly detection report.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

enum AnomalyCategoryArg: String, ExpressibleByArgument, CaseIterable {
    case process
    case network
    case port

    var modelValue: AnomalyCategory {
        switch self {
        case .process: return .process
        case .network: return .network
        case .port: return .port
        }
    }
}

enum AnomalySeverityArg: String, ExpressibleByArgument, CaseIterable {
    case low
    case medium
    case high
    case critical

    var modelValue: AnomalySeverity {
        switch self {
        case .low: return .low
        case .medium: return .medium
        case .high: return .high
        case .critical: return .critical
        }
    }
}

public struct AnomaliesCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "anomalies",
        abstract: "Detect process, network, and port anomalies.",
        discussion: """
        EXAMPLES:
          limen anomalies --json
          limen anomalies --samples 5 --interval 0.5 --json
          limen anomalies --category port --min-severity high --json

        NOTES:
          `--samples 1` runs stateless checks immediately.
          `--samples 5+` builds a rolling baseline to detect CPU/memory/traffic spikes.
        """
    )

    @Option(name: .long, help: "Number of samples to collect (1 for immediate stateless checks, 5+ for baseline spike checks).")
    var samples: Int = 1

    @Option(name: .shortAndLong, help: "Interval in seconds between samples.")
    var interval: Double = 1.0

    @Flag(name: .shortAndLong, help: "Continuously monitor for anomalies.")
    var watch: Bool = false

    @Option(name: .long, help: "Filter by category (process, network, port).")
    var category: AnomalyCategoryArg?

    @Option(name: .long, help: "Filter by minimum severity (low, medium, high, critical).")
    var minSeverity: AnomalySeverityArg?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard
        let targetSamples = max(1, samples)
        var collected: [Anomaly] = []
        var iteration = 0

        repeat {
            iteration += 1
            let snapshot = try await core.getSystemSnapshot()
            let detected = core.anomalyDetection.analyze(
                processes: snapshot.processes,
                connections: snapshot.connections,
                ports: snapshot.listeningPorts,
                networkStats: snapshot.networkStats
            )

            var filtered = detected
            if let category {
                filtered = filtered.filter { $0.category == category.modelValue }
            }
            if let minSeverity {
                filtered = filtered.filter { $0.severity >= minSeverity.modelValue }
            }
            collected = filtered

            if watch {
                if json {
                    try JSONOutput.printJSON(filtered)
                } else {
                    print("\u{1B}[H\u{1B}[2J", terminator: "")
                    printReport(filtered, sampleIndex: iteration, style: style)
                    fflush(stdout)
                }
                try? await Task.sleep(nanoseconds: UInt64(max(0.2, interval) * 1_000_000_000))
            } else if iteration < targetSamples {
                try? await Task.sleep(nanoseconds: UInt64(max(0.1, interval) * 1_000_000_000))
            }
        } while watch || iteration < targetSamples

        if !watch {
            if json {
                try JSONOutput.printJSON(collected)
            } else {
                printReport(collected, sampleIndex: targetSamples, style: style)
            }
        }
    }

    private func printReport(_ anomalies: [Anomaly], sampleIndex: Int, style: ANSIStyle) {
        let summary = AnomalySummary(anomalies: anomalies)
        print(
            style.bold("Limen Anomaly Report") +
            style.dim("  (sample \(sampleIndex) • total \(summary.total): \(summary.critical) crit, \(summary.high) high, \(summary.medium) med, \(summary.low) low)")
        )
        print(style.dim(String(repeating: "─", count: 78)))

        guard !anomalies.isEmpty else {
            print(style.green("No anomalies detected."))
            return
        }

        let columns = [
            TableColumn("SEVERITY", minWidth: 8),
            TableColumn("CATEGORY", minWidth: 8),
            TableColumn("TYPE", minWidth: 16, maxWidth: 22),
            TableColumn("TITLE", maxWidth: 28),
            TableColumn("DESCRIPTION"),
        ]

        let rows = anomalies.map {
            [
                style.severityLabel($0.severity),
                $0.category.rawValue,
                $0.type.rawValue,
                $0.title,
                $0.description,
            ]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
    }
}
