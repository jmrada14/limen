//
//  WiFiCommand.swift
//  LimenCLICore
//
//  `limen wifi` (and `limen net wifi`): link status, nearby network scanning,
//  and RF channel congestion analysis.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct WiFiCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "wifi",
        abstract: "Inspect Wi-Fi link quality, scan nearby APs, and analyze RF channel congestion.",
        discussion: """
        EXAMPLES:
          limen wifi status --json
          limen wifi scan --band 5 --sort signal --json
          limen wifi analyze --json
        """,
        subcommands: [
            WiFiStatusCommand.self,
            WiFiScanCommand.self,
            WiFiAnalyzeCommand.self,
        ],
        defaultSubcommand: WiFiStatusCommand.self
    )

    public init() {}
}

public enum WiFiBandFilter: String, ExpressibleByArgument, CaseIterable {
    case all
    case two = "2.4"
    case five = "5"
    case six = "6"

    func matches(_ band: WiFiBand) -> Bool {
        switch self {
        case .all: return true
        case .two: return band == .band2_4GHz
        case .five: return band == .band5GHz
        case .six: return band == .band6GHz
        }
    }
}

public enum WiFiScanSort: String, ExpressibleByArgument, CaseIterable {
    case signal
    case channel
    case ssid
}

public struct WiFiStatusCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "status",
        abstract: "Show current Wi-Fi link metrics, signal quality bar, and instant RF warnings."
    )

    @Option(name: .shortAndLong, help: "Wireless interface name (e.g. en0, wlan0).")
    var interface: String?

    @Flag(name: .shortAndLong, help: "Continuously refresh Wi-Fi link status.")
    var watch: Bool = false

    @Option(name: .long, help: "Refresh interval in seconds when watching.")
    var interval: Double = 2.0

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        repeat {
            let report = await core.wifi.analyzeWiFi(interfaceName: interface, performScan: false)

            if json {
                try JSONOutput.printJSON(report)
            } else {
                if watch {
                    print("\u{1B}[H\u{1B}[2J", terminator: "")
                }

                if !report.isWiFiSupported {
                    print(style.yellow("No Wi-Fi interface detected on this host."))
                    print(style.dim("Use `limen net analyze` or `limen nm` to monitor wired and loopback interfaces."))
                    fflush(stdout)
                    return
                }

                guard let link = report.currentInterface else {
                    print(style.yellow("No matching Wi-Fi interface found."))
                    fflush(stdout)
                    return
                }

                print(style.bold(style.cyan("LIMEN WI-FI STATUS")) + style.dim("  •  \(link.interfaceName)  •  Health \(report.healthScore)/100"))
                print(style.dim(String(repeating: "─", count: 74)))
                print("  SSID / AP   : \(style.bold(link.displaySSID))" + (link.bssid.map { "  (\($0))" } ?? ""))
                print("  State       : \(link.isPoweredOn ? (link.isAssociated ? style.green("Connected") : style.yellow("Not Associated")) : style.red("Powered Off"))" + (link.interfaceMode.map { "  •  Mode: \($0)" } ?? ""))

                if link.isAssociated {
                    let bar = SparklineFormatter.signalBar(percent: link.signalQualityPercent, width: 16, style: style)
                    let rssiText = link.rssi.map { "\($0) dBm" } ?? "-"
                    let noiseText = link.noise.map { "\($0) dBm" } ?? "-"
                    let snrText = link.snr.map { "\($0) dB" } ?? "-"
                    print("  Signal      : \(bar) \(link.signalQualityPercent)% (\(link.quality.rawValue))")
                    print("  RSSI/Noise  : \(rssiText)  /  \(noiseText)  •  SNR: \(snrText)")
                    print("  Channel     : \(link.channel?.displayString ?? "-")")
                    let txStr = link.txRateMbps.map { String(format: "%.0f Mbps", $0) } ?? "-"
                    let rxStr = link.rxRateMbps.map { String(format: "%.0f Mbps", $0) } ?? "-"
                    let mcsStr = link.mcsIndex.map { "  •  MCS \($0)" } ?? ""
                    print("  Link Rate   : Tx \(txStr)  /  Rx \(rxStr)\(mcsStr)")
                    print("  PHY / Sec   : \(link.phyMode ?? "-")  •  \(link.security ?? "-")")
                    if let cc = link.countryCode {
                        print("  Country     : \(cc)")
                    }
                    if let mac = link.hardwareAddress {
                        print("  MAC Address : \(mac)")
                    }
                }

                if !report.findings.isEmpty {
                    print("")
                    print(style.bold("RF Findings"))
                    for f in report.findings {
                        print("  [\(SparklineFormatter.diagnosticSeverityLabel(f.severity, style: style))] \(f.title)")
                        if let rec = f.recommendation {
                            print("             \(style.dim("→ " + rec))")
                        }
                    }
                }
                fflush(stdout)
            }

            if watch {
                try? await Task.sleep(nanoseconds: UInt64(max(0.5, interval) * 1_000_000_000))
            }
        } while watch
    }
}

public struct WiFiScanCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "scan",
        abstract: "Scan for nearby Wi-Fi networks and display signal, channel, and security details."
    )

    @Option(name: .shortAndLong, help: "Wireless interface name.")
    var interface: String?

    @Option(name: .long, help: "Filter by band: all, 2.4, 5, or 6.")
    var band: WiFiBandFilter = .all

    @Option(name: .long, help: "Sort order: signal, channel, or ssid.")
    var sort: WiFiScanSort = .signal

    @Option(name: .shortAndLong, help: "Maximum number of networks to show (0 for all).")
    var limit: Int = 40

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard

        let available = await core.wifi.isWiFiAvailable()
        if !available {
            if json {
                try JSONOutput.printJSON([WiFiNetworkRecord]())
            } else {
                print(style.yellow("No Wi-Fi interface detected on this host."))
            }
            return
        }

        var networks = await core.wifi.scanNearbyNetworks(interfaceName: interface)
        if band != .all {
            networks = networks.filter { net in
                guard let b = net.channel?.band else { return false }
                return band.matches(b)
            }
        }

        switch sort {
        case .signal:
            networks.sort { ($0.rssi ?? -120) > ($1.rssi ?? -120) }
        case .channel:
            networks.sort { a, b in
                let bA = a.channel?.band.rawValue ?? "~"
                let bB = b.channel?.band.rawValue ?? "~"
                if bA != bB { return bA < bB }
                return (a.channel?.number ?? 0) < (b.channel?.number ?? 0)
            }
        case .ssid:
            networks.sort { $0.displaySSID.lowercased() < $1.displaySSID.lowercased() }
        }

        if limit > 0 && networks.count > limit {
            networks = Array(networks.prefix(limit))
        }

        if json {
            try JSONOutput.printJSON(networks)
            return
        }

        if networks.isEmpty {
            print(style.dim("No nearby Wi-Fi networks found (may require scan permissions or Location Services)."))
            return
        }

        let columns = [
            TableColumn("CUR", minWidth: 3),
            TableColumn("SSID", maxWidth: 26),
            TableColumn("BSSID", minWidth: 17),
            TableColumn("CH", alignment: .right, minWidth: 3),
            TableColumn("BAND", minWidth: 7),
            TableColumn("WIDTH", alignment: .right, minWidth: 5),
            TableColumn("RSSI", alignment: .right, minWidth: 7),
            TableColumn("QUAL", minWidth: 8),
            TableColumn("SECURITY", maxWidth: 20),
        ]

        let rows: [[String]] = networks.map { net in
            let curMarker = net.isCurrentNetwork ? style.green("*") : " "
            let ssidText = net.isCurrentNetwork ? style.bold(net.displaySSID) : net.displaySSID
            let bssidText = net.bssid ?? "<redacted>"
            let chText = net.channel.map { String($0.number) } ?? "-"
            let bandText = net.channel?.band.rawValue ?? "-"
            let widthText = net.channel?.widthMHz.map { String($0) } ?? "-"
            let rssiText = net.rssi.map { "\($0) dBm" } ?? "-"
            let qualBar = SparklineFormatter.signalBar(percent: net.signalQualityPercent, width: 8, style: style)
            let secText = net.security.isEmpty ? "-" : net.security.joined(separator: ", ")
            return [curMarker, ssidText, bssidText, chText, bandText, widthText, rssiText, qualBar, secText]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
        print(style.dim("\n\(networks.count) network(s) shown."))
    }
}

public struct WiFiAnalyzeCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "analyze",
        abstract: "Analyze Wi-Fi signal health, channel overlap/congestion, and optimal channels."
    )

    @Option(name: .shortAndLong, help: "Wireless interface name.")
    var interface: String?

    @Flag(name: .long, help: "Skip active nearby AP scanning.")
    var noScan: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard
        let report = await core.wifi.analyzeWiFi(interfaceName: interface, performScan: !noScan)

        if json {
            try JSONOutput.printJSON(report)
            return
        }

        if !report.isWiFiSupported {
            print(style.bold(style.cyan("LIMEN WI-FI ANALYSIS")))
            print(style.dim(String(repeating: "─", count: 74)))
            print(style.yellow("No Wi-Fi interface detected on this host."))
            for f in report.findings {
                print("  [\(SparklineFormatter.diagnosticSeverityLabel(f.severity, style: style))] \(f.title) — \(f.detail)")
                if let rec = f.recommendation {
                    print("             \(style.dim("→ " + rec))")
                }
            }
            return
        }

        let scoreStr = report.healthScore >= 80
            ? style.green("\(report.healthScore)/100")
            : (report.healthScore >= 50 ? style.yellow("\(report.healthScore)/100") : style.red("\(report.healthScore)/100"))

        print(style.bold(style.cyan("LIMEN WI-FI ANALYSIS")) + style.dim("  •  Health Score: ") + scoreStr + style.dim("  •  \(report.nearbyNetworks.count) APs seen"))
        print(style.dim(String(repeating: "─", count: 74)))

        if let link = report.currentInterface {
            let bar = SparklineFormatter.signalBar(percent: link.signalQualityPercent, width: 12, style: style)
            print("Current Link : \(style.bold(link.displaySSID)) on \(link.interfaceName)  \(bar) \(link.rssi.map { "\($0) dBm" } ?? "-")")
            let snrStr = link.snr.map { "SNR \($0) dB" } ?? "SNR -"
            let txStr = link.txRateMbps.map { String(format: "Tx %.0f Mbps", $0) } ?? "Tx -"
            print("Telemetry    : \(link.channel?.displayString ?? "-")  •  \(snrStr)  •  \(txStr)  •  \(link.phyMode ?? "-")  •  \(link.security ?? "-")")
        }

        var recs: [String] = []
        if let r2 = report.recommended2_4GHzChannel { recs.append("2.4 GHz → Ch \(r2)") }
        if let r5 = report.recommended5GHzChannel { recs.append("5 GHz → Ch \(r5)") }
        if let r6 = report.recommended6GHzChannel { recs.append("6 GHz → Ch \(r6)") }
        if !recs.isEmpty {
            print("Recommended  : " + style.green(recs.joined(separator: "  •  ")))
        }

        for band in [WiFiBand.band2_4GHz, .band5GHz, .band6GHz] {
            let utils = report.channelUtilization.filter { $0.band == band }
            guard !utils.isEmpty else { continue }
            print("")
            print(style.bold("\(band.rawValue) Channel Congestion"))
            let columns = [
                TableColumn("CH", alignment: .right, minWidth: 3),
                TableColumn("CO", alignment: .right, minWidth: 2),
                TableColumn("OVLP", alignment: .right, minWidth: 4),
                TableColumn("STRONG", alignment: .right, minWidth: 7),
                TableColumn("CONGESTION", minWidth: 18),
                TableColumn("NOTES"),
            ]
            let rows = utils.map { u -> [String] in
                var notes: [String] = []
                if u.isCurrentChannel { notes.append(style.cyan("● current")) }
                if u.isRecommended { notes.append(style.green("★ recommended")) }
                if band == .band5GHz && WiFiBand.isDFSChannel(u.channelNumber, band: band) {
                    notes.append(style.dim("DFS"))
                }
                if band == .band2_4GHz && !u.isNonOverlappingStandard {
                    notes.append(style.yellow("overlapping"))
                }
                let bar = SparklineFormatter.congestionBar(score: u.congestionScore, width: 12, style: style)
                return [
                    "\(u.channelNumber)",
                    "\(u.coChannelNetworkCount)",
                    "\(u.overlappingNetworkCount)",
                    u.strongestRSSI.map { "\($0) dBm" } ?? "-",
                    "\(bar) \(ANSIStyle.padLeft("\(Int(u.congestionScore.rounded()))", to: 3))%",
                    notes.joined(separator: "  "),
                ]
            }
            print(TableFormatter.render(columns: columns, rows: rows, style: style))
        }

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
