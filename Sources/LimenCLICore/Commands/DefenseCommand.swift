//
//  DefenseCommand.swift
//  LimenCLICore
//
//  `limen defense` (aliases `def`, `shield`): NIDS detection (JA3, DNS DGA/tunneling,
//  C2 beaconing, SYN scans, ARP spoofing), PF anchor containment (`com.apple/limen.defense`),
//  process freeze/resume (SIGSTOP/SIGCONT), and offline custom IOC management.
//

import ArgumentParser
import Foundation
import LimenCore

public struct DefenseCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "defense",
        abstract: "Active defense: NIDS detection, PF firewall containment, process freeze, and offline IOCs.",
        discussion: """
        EXAMPLES:
          limen defense nids --json
          limen defense nids --pcap capture.pcap --json
          limen defense block-ip 198.51.100.42 --dry-run
          limen defense shield-port 8080 --proto tcp --dry-run
          limen defense lockdown dry-run
          limen defense freeze 1234 -y --json
          limen defense resume 1234 --json
          limen defense ioc add --type ip --value 198.51.100.9 --label "C2" --severity critical
          limen defense ioc match 198.51.100.9 --json

        SAFETY:
          Pass `--dry-run` on PF commands to validate and preview rules unprivileged.
        """,
        subcommands: [
            DefenseNIDSCommand.self,
            DefenseBlockIPCommand.self,
            DefenseShieldPortCommand.self,
            DefenseLockdownCommand.self,
            DefenseFlushPFCommand.self,
            DefenseFreezeCommand.self,
            DefenseResumeCommand.self,
            DefenseIOCCommand.self,
        ],
        defaultSubcommand: DefenseNIDSCommand.self,
        aliases: ["def", "shield"]
    )

    public init() {}
}

// MARK: - `limen defense nids`

public struct DefenseNIDSCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "nids",
        abstract: "Run passive NIDS and offline Threat Intel checks on live sockets/Wi-Fi and optional PCAP files."
    )

    @Option(name: [.short, .long], help: "Optional .pcap or .pcapng file to analyze on Apple Silicon P-cores.")
    var pcap: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        _ = ThreatIntelService.shared.loadCustomIOCs()

        let snap = try await SocketSnapshotService.shared.snapshotAsync()
        let wifiReport = await LimenCore.shared.wifi.analyzeWiFi(interfaceName: nil, performScan: false)
        var packets: [DissectedPacket] = []

        if let pcap {
            let url = URL(fileURLWithPath: (pcap as NSString).expandingTildeInPath)
            let (_, raw) = try PCAPFileReader.read(url: url)
            packets = PacketParallelEngine.dissectBatch(raw)
        }

        let spoofTracker = SpoofingAndScanTracker()
        var threats = spoofTracker.checkWiFiIntegrity(report: wifiReport)
        if !packets.isEmpty {
            threats.append(contentsOf: NetworkThreatAnalyzer.analyzePackets(packets))
        }
        let intelHits = ThreatIntelService.shared.evaluateTelemetry(
            connections: snap.connections,
            resolvedHostnames: [:],
            packets: packets
        )

        if json {
            struct NIDSPayload: Encodable {
                let packetsAnalyzed: Int
                let threats: [NetworkThreatFinding]
                let intelHits: [ThreatIntelHit]
            }
            try JSONOutput.printJSON(NIDSPayload(
                packetsAnalyzed: packets.count,
                threats: threats,
                intelHits: intelHits
            ))
            return
        }

        print(style.bold(style.cyan("LIMEN NIDS & THREAT INTEL")) + (packets.isEmpty ? "" : style.dim("  •  \(packets.count) packet(s) analyzed")))
        if threats.isEmpty && intelHits.isEmpty {
            print(style.green("No NIDS findings or Threat Intel matches detected."))
            return
        }
        for hit in intelHits {
            print("  [\(style.red("IOC HIT"))] \(hit.indicator.label) — \(hit.context)")
        }
        for t in threats {
            print("  [\(style.severityLabel(t.severity))] \(t.kind.rawValue): \(t.title) — \(style.dim(t.detail))")
        }
    }
}

// MARK: - PF Containment Commands

public struct DefenseBlockIPCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "block-ip",
        abstract: "Block an IP or CIDR target inside PF anchor com.apple/limen.defense."
    )

    @Argument(help: "IPv4, IPv6, or CIDR to block (loopback and wildcard are rejected for safety).")
    var target: String

    @Option(name: .long, help: "Reason note for the block rule.")
    var reason: String = "Blocked via limen CLI"

    @Flag(name: .long, help: "Validate and print PF rules without invoking sudo pfctl.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard let valid = FirewallContainmentService.validateIPOrCIDR(target) else {
            fputs("Error: Invalid or protected IP/CIDR '\(target)'. Loopback and wildcard targets are rejected.\n", stderr)
            throw ExitCode.failure
        }
        let rule = FirewallBlockRule(kind: .blockIP, target: valid, proto: "any", reason: reason)
        let pfText = FirewallContainmentService.renderPFAnchorRules(rules: [rule], lockdownEnabled: false)

        if dryRun {
            if json {
                struct DryRunPayload: Encodable {
                    let dryRun: Bool
                    let target: String
                    let anchor: String
                    let rules: String
                }
                try JSONOutput.printJSON(DryRunPayload(
                    dryRun: true,
                    target: valid,
                    anchor: FirewallContainmentService.pfAnchorName,
                    rules: pfText
                ))
            } else {
                print(pfText, terminator: "")
            }
            return
        }

        let res = FirewallContainmentService.applyAnchorRules(rules: [rule], lockdownEnabled: false, password: nil)
        try DefenseHelpers.handlePFResult(res, json: json)
    }
}

public struct DefenseShieldPortCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "shield-port",
        abstract: "Allow loopback (lo0) and drop LAN access to a local port via PF anchor com.apple/limen.defense."
    )

    @Argument(help: "Local port number (1-65535).")
    var port: UInt16

    @Option(name: .long, help: "Protocol: tcp, udp, or any.")
    var proto: String = "tcp"

    @Flag(name: .long, help: "Validate and print PF rules without invoking sudo pfctl.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard port > 0 else {
            throw ValidationError("Port must be between 1 and 65535.")
        }
        let normProto = ["tcp", "udp"].contains(proto.lowercased()) ? proto.lowercased() : "any"
        let rule = FirewallBlockRule(kind: .shieldLANPort, target: "\(port)", proto: normProto, reason: "Shielded via CLI")
        let pfText = FirewallContainmentService.renderPFAnchorRules(rules: [rule], lockdownEnabled: false)

        if dryRun {
            if json {
                struct DryRunPortPayload: Encodable {
                    let dryRun: Bool
                    let port: UInt16
                    let proto: String
                    let anchor: String
                    let rules: String
                }
                try JSONOutput.printJSON(DryRunPortPayload(
                    dryRun: true,
                    port: port,
                    proto: normProto,
                    anchor: FirewallContainmentService.pfAnchorName,
                    rules: pfText
                ))
            } else {
                print(pfText, terminator: "")
            }
            return
        }

        let res = FirewallContainmentService.applyAnchorRules(rules: [rule], lockdownEnabled: false, password: nil)
        try DefenseHelpers.handlePFResult(res, json: json)
    }
}

public struct DefenseLockdownCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "lockdown",
        abstract: "Enable, disable, or preview Emergency Host Lockdown in PF anchor com.apple/limen.defense."
    )

    @Argument(help: "Mode: on, off, or dry-run.")
    var mode: String

    @Flag(name: .shortAndLong, help: "Skip confirmation prompt when enabling lockdown.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let lower = mode.lowercased()
        if lower == "dry-run" {
            let pfText = FirewallContainmentService.renderPFAnchorRules(rules: [], lockdownEnabled: true)
            if json {
                struct DryRunLockdownPayload: Encodable {
                    let dryRun: Bool
                    let lockdown: Bool
                    let anchor: String
                    let rules: String
                }
                try JSONOutput.printJSON(DryRunLockdownPayload(
                    dryRun: true,
                    lockdown: true,
                    anchor: FirewallContainmentService.pfAnchorName,
                    rules: pfText
                ))
            } else {
                print(pfText, terminator: "")
            }
            return
        }
        guard lower == "on" || lower == "off" else {
            throw ValidationError("Mode must be 'on', 'off', or 'dry-run'.")
        }
        let enable = (lower == "on")
        if enable && !yes && !json {
            guard try SharedHelpers.confirmOrFailNonInteractive("Enable Emergency Host Lockdown (drops all non-loopback traffic except DHCP)?") else {
                print("Cancelled.")
                return
            }
        }
        let res = FirewallContainmentService.applyAnchorRules(rules: [], lockdownEnabled: enable, password: nil)
        try DefenseHelpers.handlePFResult(res, json: json)
    }
}

public struct DefenseFlushPFCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "flush-pf",
        abstract: "Flush all rules from PF anchor com.apple/limen.defense."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = FirewallContainmentService.applyAnchorRules(rules: [], lockdownEnabled: false, password: nil)
        try DefenseHelpers.handlePFResult(res, json: json)
    }
}

// MARK: - Process Freeze / Resume

public struct DefenseFreezeCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "freeze",
        abstract: "Suspend a non-critical process in memory using SIGSTOP for inspection."
    )

    @Argument(help: "PID to suspend.")
    var pid: Int32

    @Flag(name: .shortAndLong, help: "Skip confirmation prompt.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard let proc = try await LimenCore.shared.processes.getProcess(pid: pid) else {
            fputs("Error: Process PID \(pid) not found.\n", stderr)
            throw ExitCode.failure
        }
        if !yes && !json {
            guard try SharedHelpers.confirmOrFailNonInteractive("Suspend \(proc.name) (PID \(pid)) with SIGSTOP?") else {
                print("Cancelled.")
                return
            }
        }
        let res = FirewallContainmentService.suspendProcess(pid: pid, name: proc.name, userId: proc.userId)
        try DefenseHelpers.handlePFResult(res, json: json)
    }
}

public struct DefenseResumeCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "resume",
        abstract: "Resume a previously suspended process using SIGCONT."
    )

    @Argument(help: "PID to resume.")
    var pid: Int32

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let name = (try? await LimenCore.shared.processes.getProcess(pid: pid))?.name ?? "PID \(pid)"
        let res = FirewallContainmentService.resumeProcess(pid: pid, name: name)
        try DefenseHelpers.handlePFResult(res, json: json)
    }
}

// MARK: - Offline IOC Management (`limen defense ioc`)

public struct DefenseIOCCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "ioc",
        abstract: "Manage and query local offline Threat Intelligence indicators (IP, CIDR, domain, SHA-256, JA3).",
        subcommands: [
            DefenseIOCListCommand.self,
            DefenseIOCAddCommand.self,
            DefenseIOCRemoveCommand.self,
            DefenseIOCMatchCommand.self,
        ],
        defaultSubcommand: DefenseIOCListCommand.self
    )

    public init() {}
}

enum IOCTypeArg: String, ExpressibleByArgument, CaseIterable {
    case ip, cidr, domain, sha256, ja3

    var modelValue: IOCIndicatorType {
        switch self {
        case .ip: return .ip
        case .cidr: return .cidr
        case .domain: return .domain
        case .sha256: return .sha256
        case .ja3: return .ja3
        }
    }
}

public struct DefenseIOCListCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List built-in and custom offline IOC entries."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        _ = ThreatIntelService.shared.loadCustomIOCs()
        let entries = ThreatIntelService.shared.getAllIOCs()
        if json {
            try JSONOutput.printJSON(entries)
            return
        }
        for e in entries {
            let tag = e.isBuiltIn ? "[builtin]" : "[custom]"
            print("  \(tag) \(e.type.rawValue)\t\(e.value)\t(\(e.severity.rawValue)) \(e.label)  id=\(e.id)")
        }
    }
}

public struct DefenseIOCAddCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "add",
        abstract: "Add a persistent custom offline IOC indicator."
    )

    @Option(name: .long, help: "Type: ip, cidr, domain, sha256, or ja3.")
    var type: IOCTypeArg

    @Option(name: .long, help: "Indicator value.")
    var value: String

    @Option(name: .long, help: "Human-readable label.")
    var label: String

    @Option(name: .long, help: "Severity: low, medium, high, or critical.")
    var severity: AnomalySeverityArg = .high

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        _ = ThreatIntelService.shared.loadCustomIOCs()
        let entry = IOCEntry(type: type.modelValue, value: value, label: label, severity: severity.modelValue, isBuiltIn: false)
        ThreatIntelService.shared.addCustomIOC(entry)
        ThreatIntelService.shared.saveCustomIOCs()
        if json {
            try JSONOutput.printJSON(entry)
        } else {
            print("Added \(entry.type.rawValue) IOC '\(entry.value)' (\(entry.label)) id=\(entry.id)")
        }
    }
}

public struct DefenseIOCRemoveCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "remove",
        abstract: "Remove a custom offline IOC by ID."
    )

    @Argument(help: "Custom IOC ID to remove.")
    var id: String

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        _ = ThreatIntelService.shared.loadCustomIOCs()
        ThreatIntelService.shared.removeCustomIOC(id: id)
        ThreatIntelService.shared.saveCustomIOCs()
        if json {
            try JSONOutput.printJSON(["removed": id])
        } else {
            print("Removed custom IOC \(id)")
        }
    }
}

public struct DefenseIOCMatchCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "match",
        abstract: "Check an IP, domain, SHA-256, or JA3 against offline Threat Intelligence."
    )

    @Argument(help: "Indicator string to test.")
    var indicator: String

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        _ = ThreatIntelService.shared.loadCustomIOCs()
        let match = ThreatIntelService.shared.matchIP(indicator)
            ?? ThreatIntelService.shared.matchDomain(indicator)
            ?? ThreatIntelService.shared.matchSHA256(indicator)
            ?? ThreatIntelService.shared.matchJA3(indicator)

        if json {
            struct MatchPayload: Encodable {
                let indicator: String
                let matched: Bool
                let entry: IOCEntry?
            }
            try JSONOutput.printJSON(MatchPayload(indicator: indicator, matched: match != nil, entry: match))
            return
        }
        if let match {
            print("MATCH: [\(match.severity.rawValue)] \(match.label) (\(match.type.rawValue): \(match.value))")
        } else {
            print("No offline IOC match for '\(indicator)'.")
        }
    }
}

enum DefenseHelpers {
    private struct ActionResultPayload: Encodable {
        let ok: Bool
        let message: String?
        let error: String?
        let requiresSudo: Bool?
    }

    static func handlePFResult(_ result: ContainmentActionResult, json: Bool) throws {
        switch result {
        case .success(let msg):
            if json {
                try JSONOutput.printJSON(ActionResultPayload(ok: true, message: msg, error: nil, requiresSudo: nil))
            } else {
                print(msg)
            }
        case .requiresPassword:
            let msg = "Administrator privileges required. Re-run with `sudo` or preview with `--dry-run`."
            if json {
                try JSONOutput.printJSON(ActionResultPayload(ok: false, message: nil, error: msg, requiresSudo: true))
            } else {
                fputs("Error: \(msg)\n", stderr)
            }
            throw ExitCode.failure
        case .authFailed(let msg), .blockedSafety(let msg), .failed(let msg):
            if json {
                try JSONOutput.printJSON(ActionResultPayload(ok: false, message: nil, error: msg, requiresSudo: nil))
            } else {
                fputs("Error: \(msg)\n", stderr)
            }
            throw ExitCode.failure
        }
    }
}
