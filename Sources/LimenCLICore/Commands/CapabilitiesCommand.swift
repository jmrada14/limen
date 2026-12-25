//
//  CapabilitiesCommand.swift
//  LimenCLICore
//
//  `limen capabilities` (aliases `agent-guide`, `schema`): machine-readable capability
//  manifest enabling AI agents and automation scripts to discover Limen's full feature
//  set, flags, privilege requirements, exit codes, and Wireshark display-filter fields.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct CommandCapabilityDescriptor: Codable, Equatable, Sendable {
    public let name: String
    public let category: String
    public let summary: String
    public let supportsJSON: Bool
    public let requiresSudo: String
    public let safeAgentExamples: [String]
}

public struct LimenCapabilitiesManifest: Codable, Equatable, Sendable {
    public let version: String
    public let os: String
    public let hardware: HardwareAccelerationProfile
    public let isRoot: Bool
    public let hasDirectBPFAccess: Bool
    public let agentRules: [String]
    public let exitCodes: [String: String]
    public let commands: [CommandCapabilityDescriptor]
    public let displayFilterFields: [String]
}

public struct CapabilitiesCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "capabilities",
        abstract: "Print a machine-readable capability manifest, agent rules, and display-filter fields.",
        discussion: """
        EXAMPLES:
          limen capabilities
          limen capabilities --json
          limen capabilities --json --compact
        """,
        aliases: ["agent-guide", "schema"]
    )

    @Flag(name: .long, help: "Emit JSON manifest for AI agents and scripts.")
    var json: Bool = false

    @Flag(name: .long, help: "Emit single-line compact JSON.")
    var compact: Bool = false

    public init() {}

    public static func buildManifest() -> LimenCapabilitiesManifest {
        #if os(macOS)
        let osName = "macOS"
        let hasBPF = access("/dev/bpf0", R_OK) == 0
        #elseif os(Linux)
        let osName = "Linux"
        let hasBPF = geteuid() == 0
        #else
        let osName = "unknown"
        let hasBPF = false
        #endif

        let commands: [CommandCapabilityDescriptor] = [
            CommandCapabilityDescriptor(
                name: "status",
                category: "Overview & Agent Discovery",
                summary: "Snapshot of top processes, listening ports, external sockets, throughput, and anomalies.",
                supportsJSON: true,
                requiresSudo: "no",
                safeAgentExamples: ["LIMEN_JSON_COMPACT=1 limen status --json --top 10", "limen status --json --full"]
            ),
            CommandCapabilityDescriptor(
                name: "anomalies",
                category: "Overview & Agent Discovery",
                summary: "Stateless (sample 1) and rolling baseline (5+ samples) anomaly detection.",
                supportsJSON: true,
                requiresSudo: "no",
                safeAgentExamples: ["limen anomalies --json", "limen anomalies --samples 5 --interval 0.5 --json"]
            ),
            CommandCapabilityDescriptor(
                name: "capabilities",
                category: "Overview & Agent Discovery",
                summary: "Self-describing capability manifest, exit codes, and display filter field reference.",
                supportsJSON: true,
                requiresSudo: "no",
                safeAgentExamples: ["limen capabilities --json --compact"]
            ),
            CommandCapabilityDescriptor(
                name: "security",
                category: "Host & Active Defense",
                summary: "Host hardening, persistence audit, NEON IOC binary scan, privacy guard, kqueue FIM, Unified Logs, and baseline drift.",
                supportsJSON: true,
                requiresSudo: "no",
                safeAgentExamples: [
                    "limen security audit --json",
                    "limen security persistence --flagged-only --json",
                    "limen security scan --pid <pid> --json",
                    "limen security baseline check --fail-on-drift --json",
                ]
            ),
            CommandCapabilityDescriptor(
                name: "defense",
                category: "Host & Active Defense",
                summary: "NIDS (JA3, DGA, beaconing, SYN scan, ARP), PF anchor containment, SIGSTOP/SIGCONT freeze, and offline IOC store.",
                supportsJSON: true,
                requiresSudo: "PF apply only (--dry-run is unprivileged)",
                safeAgentExamples: [
                    "limen defense nids --json",
                    "limen defense nids --pcap trace.pcap --json",
                    "limen defense block-ip 198.51.100.42 --dry-run --json",
                    "limen defense ioc match 198.51.100.42 --json",
                ]
            ),
            CommandCapabilityDescriptor(
                name: "sandbox",
                category: "Agent Sandboxes (Apple Container)",
                summary: "Create, configure, spec (limen-sandbox.json), TTL-reap, diff, NEON-audit cp/task stage-outs, exec, trace, manage vmnet/OCI images, and enforce per-sandbox PF rules for Apple Container VMs.",
                supportsJSON: true,
                requiresSudo: "no (PF quarantine/net-policy apply only; --dry-run is unprivileged)",
                safeAgentExamples: [
                    "limen sandbox system status --json",
                    "limen sandbox presets --json",
                    "limen sandbox init --preset workspace-ro --ttl 30m --json",
                    "limen sandbox validate --json",
                    "limen sandbox up --dry-run --json",
                    "limen sandbox run --preset workspace-ro --workspace . --ttl 30m --block-lan --dry-run --json",
                    "limen sandbox task --preset airgapped --block-executables --dry-run --json -- uname -a",
                    "limen sandbox diff sbx-1 --path /workspace --baseline . --json",
                    "limen sandbox reap --dry-run --json",
                    "limen sandbox profile list --json",
                    "limen sandbox image list --json",
                    "limen sandbox network list --json",
                    "limen sandbox net-policy verify --json",
                    "limen sandbox trace --limit 20 --json",
                ]
            ),
            CommandCapabilityDescriptor(
                name: "net",
                category: "Network, Wi-Fi & Packet Analysis",
                summary: "Active connections (with optional reverse DNS), interface counters/rates, stats, diagnostics, and TCP/ICMP ping.",
                supportsJSON: true,
                requiresSudo: "no",
                safeAgentExamples: [
                    "limen net connections --state ESTABLISHED --resolve --json",
                    "limen net interfaces --up-only --rates --json",
                    "limen net analyze --json",
                    "limen net ping 1.1.1.1 --port 443 --count 4 --json",
                ]
            ),
            CommandCapabilityDescriptor(
                name: "wifi",
                category: "Network, Wi-Fi & Packet Analysis",
                summary: "Wi-Fi link metrics, SNR/RSSI quality, nearby AP scan, and RF channel congestion analysis.",
                supportsJSON: true,
                requiresSudo: "no",
                safeAgentExamples: ["limen wifi status --json", "limen wifi scan --band 5 --json", "limen wifi analyze --json"]
            ),
            CommandCapabilityDescriptor(
                name: "pkt",
                category: "Network, Wi-Fi & Packet Analysis",
                summary: "Wireshark-class packet capture, P-core PCAP/PCAPNG dissection, -Y filters, -e extraction, stream follow, stats, and expert info.",
                supportsJSON: true,
                requiresSudo: "live capture only (offline read is unprivileged)",
                safeAgentExamples: [
                    "limen pkt interfaces --json",
                    "limen pkt read trace.pcap -Y \"dns || tls\" --json",
                    "limen pkt expert trace.pcap --json",
                    "limen pkt follow trace.pcap --stream 0 --format ascii",
                ]
            ),
            CommandCapabilityDescriptor(
                name: "nm",
                category: "Network, Wi-Fi & Packet Analysis",
                summary: "Live network monitor TUI (use --once --json in non-TTY agent sessions).",
                supportsJSON: true,
                requiresSudo: "no",
                safeAgentExamples: ["limen nm --once --json"]
            ),
            CommandCapabilityDescriptor(
                name: "ports",
                category: "Ports & Process Control",
                summary: "List (--lan-only, --closable), inspect (with SecCode trust), and close network ports.",
                supportsJSON: true,
                requiresSudo: "only for foreign-owned ports",
                safeAgentExamples: ["limen ports list --lan-only --json", "limen ports info 5000 --json"]
            ),
            CommandCapabilityDescriptor(
                name: "ps",
                category: "Ports & Process Control",
                summary: "List/tree processes, inspect (with ancestry, SecCode entitlements, SHA-256), and safely terminate PIDs.",
                supportsJSON: true,
                requiresSudo: "only for foreign-owned PIDs",
                safeAgentExamples: ["limen ps list --sample --limit 15 --json", "limen ps info <pid> --json"]
            ),
            CommandCapabilityDescriptor(
                name: "kp",
                category: "Ports & Process Control",
                summary: "Interactive port killer TUI, or direct non-interactive killer when port numbers and -y are passed.",
                supportsJSON: true,
                requiresSudo: "only for foreign-owned ports",
                safeAgentExamples: ["limen kp 3000 -e -y --json"]
            ),
            CommandCapabilityDescriptor(
                name: "pk",
                category: "Ports & Process Control",
                summary: "Interactive process killer TUI, or direct non-interactive killer when PIDs and -y are passed.",
                supportsJSON: true,
                requiresSudo: "only for foreign-owned PIDs",
                safeAgentExamples: ["limen pk 12345 -e -y --json"]
            ),
        ]

        return LimenCapabilitiesManifest(
            version: "1.5.0",
            os: osName,
            hardware: PacketParallelEngine.hardwareProfile,
            isRoot: geteuid() == 0,
            hasDirectBPFAccess: hasBPF,
            agentRules: [
                "Always pass --json for structured parsing; set LIMEN_JSON_COMPACT=1 (or --compact where supported) to save context tokens.",
                "Never launch interactive TUIs in non-TTY sessions: use `limen nm --once --json`, `limen kp <port> -y --json`, `limen pk <pid> -y --json`, and `limen pkt read` instead of `pkt tui`.",
                "Always bound streaming commands: pass `-c <N>` or `--duration <sec>` to `limen pkt capture`, `--duration <sec>` to `limen security fim`, and `--follow-seconds <sec>` to `limen sandbox logs`.",
                "Pass `-y` / `--yes` on destructive or mutating commands (close/kill/freeze/lockdown on) to avoid non-interactive exit failure.",
                "Preview PF containment rules unprivileged with `--dry-run` before requesting `sudo`.",
                "Respect CRITICAL and SYSTEM safety labels; Limen hard-blocks killing/freezing PID 1 and critical OS daemons.",
            ],
            exitCodes: [
                "0": "Success",
                "1": "Runtime error, missing target, sudo required, or safety-blocked action",
                "2": "Baseline drift detected (--fail-on-drift) or argument error",
                "64": "CLI usage/flag syntax error",
            ],
            commands: commands,
            displayFilterFields: [
                "frame.len",
                "eth.src", "eth.dst",
                "arp.src.proto_ipv4", "arp.src.hw_mac",
                "ip.src", "ip.dst", "ip.ttl",
                "ipv6.src", "ipv6.dst",
                "tcp.srcport", "tcp.dstport", "tcp.seq", "tcp.ack", "tcp.window_size",
                "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.rst", "tcp.flags.fin",
                "udp.srcport", "udp.dstport",
                "dns.id", "dns.qry.name", "dns.qry.type", "dns.flags.rcode",
                "tls.record.version", "tls.handshake.extensions_server_name",
                "tls.handshake.ja3", "tls.handshake.ja3_full",
                "http.request.method", "http.host", "http.request.uri", "http.response.code",
                "quic.version", "ssh.protocol",
            ]
        )
    }

    public func run() async throws {
        let manifest = Self.buildManifest()
        if json {
            try JSONOutput.printJSON(manifest, compact: compact)
            return
        }

        let style = ANSIStyle.standard
        print(style.bold(style.cyan("LIMEN CAPABILITIES")) + style.dim("  •  v\(manifest.version)  •  \(manifest.os)  •  \(manifest.hardware.cpuBrand)"))
        print("  Privileges : root=\(manifest.isRoot)  •  directBPF=\(manifest.hasDirectBPFAccess)")
        print("")
        print(style.bold("Agent Rules"))
        for rule in manifest.agentRules {
            print("  • \(rule)")
        }
        print("")
        print(style.bold("Command Families"))
        for cmd in manifest.commands {
            print("  \(style.bold(cmd.name.padding(toLength: 13, withPad: " ", startingAt: 0))) \(cmd.summary)")
        }
        print("")
        print(style.dim("Run `limen capabilities --json --compact` for the full machine-readable manifest."))
    }
}
