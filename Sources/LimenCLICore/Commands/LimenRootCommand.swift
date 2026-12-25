//
//  LimenRootCommand.swift
//  LimenCLICore
//
//  Root command definition for the `limen` CLI.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct LimenRootCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "limen",
        abstract: "Fast defensive security, network, Wi-Fi, port, process, and packet-analysis CLI built for humans and AI agents.",
        discussion: """
        QUICK EXAMPLES:
          limen status --json --top 10              Compact posture snapshot for agents
          limen ports list --lan-only --json        Find LAN-exposed listening services
          limen security audit --json               Hardening, persistence, privacy & drift
          limen security scan --pid 1234 --json     NEON IOC scan + entitlements + SHA-256
          limen defense nids --pcap out.pcap        JA3, DGA, beaconing, SYN scan & ARP
          limen defense block-ip 198.51.100.42 --dry-run
          limen sandbox run --preset airgapped --dry-run
          limen net analyze --json                  Gateway, DNS, internet & Wi-Fi doctor
          limen pkt capture -i en0 -c 200 -w out.pcap

        AGENT & SCRIPTING ERGONOMICS:
          --json                 Deterministic sorted ISO-8601 JSON across all commands
          LIMEN_JSON_COMPACT=1   Single-line compact JSON (saves context-window tokens)
          -y, --yes              Skip interactive confirmation prompts (required non-TTY)
          --once                 Single-shot non-TTY mode for `limen nm`
          -c / --duration        Always bound `limen pkt capture` and `limen security fim`
          limen capabilities --json  Full machine-readable manifest & filter fields

        PRIVILEGES & EXIT CODES:
          Unprivileged: status, anomalies, security, defense nids/ioc/dry-run, net, wifi,
                        ports/ps inspection, and offline `limen pkt read/expert/follow`.
          Requires sudo: live `pkt capture` (without /dev/bpf access), PF rule apply,
                         and killing/freezing foreign-owned PIDs.
          Exit codes: 0 success • 1 error/blocked/sudo-needed • 2 drift/validation • 64 usage
        """,
        version: "1.5.0",
        groupedSubcommands: [
            CommandGroup(
                name: "Overview & Agent Discovery",
                subcommands: [
                    StatusCommand.self,
                    AnomaliesCommand.self,
                    CapabilitiesCommand.self,
                ]
            ),
            CommandGroup(
                name: "Host & Active Defense",
                subcommands: [
                    SecurityCommand.self,
                    DefenseCommand.self,
                ]
            ),
            CommandGroup(
                name: "Agent Sandboxes (Apple Container)",
                subcommands: [
                    SandboxCommand.self,
                ]
            ),
            CommandGroup(
                name: "Network, Wi-Fi & Packet Analysis",
                subcommands: [
                    NetworkCommand.self,
                    WiFiCommand.self,
                    PacketCommand.self,
                    NetworkMonitorCommand.self,
                ]
            ),
            CommandGroup(
                name: "Ports & Process Control",
                subcommands: [
                    PortsCommand.self,
                    ProcessesCommand.self,
                    KillPortCommand.self,
                    KillProcessCommand.self,
                ]
            ),
            CommandGroup(
                name: "Shell Integration",
                subcommands: [
                    CompletionsCommand.self,
                ]
            ),
        ],
        defaultSubcommand: StatusCommand.self
    )

    public init() {}
}

enum ProtocolFilter: String, ExpressibleByArgument, CaseIterable {
    case tcp
    case udp

    func matches(_ proto: LimenPort.PortProtocol) -> Bool {
        switch self {
        case .tcp: return proto == .tcp || proto == .tcp6
        case .udp: return proto == .udp || proto == .udp6
        }
    }

    func matches(_ proto: NetworkConnection.NetworkProtocol) -> Bool {
        switch self {
        case .tcp: return proto == .tcp || proto == .tcp6
        case .udp: return proto == .udp || proto == .udp6
        }
    }
}

enum SharedHelpers {
    static func promptConfirmation(_ message: String) -> Bool {
        fputs("\(message) [y/N]: ", stderr)
        fflush(stderr)
        guard let line = readLine()?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return false
        }
        return line == "y" || line == "yes"
    }

    static func confirmOrFailNonInteractive(_ message: String) throws -> Bool {
        guard TerminalController.isInteractiveTTY else {
            fputs(
                "Error: Non-interactive session cannot prompt for confirmation: \(message)\n" +
                "Pass --yes (-y) (or --json where supported) to confirm non-interactively.\n",
                stderr
            )
            throw ExitCode.failure
        }
        return promptConfirmation(message)
    }

    static func formatCloseResult(_ result: PortCloseResult, style: ANSIStyle) -> String {
        switch result {
        case .success:
            return style.green("CLOSED")
        case .blocked(let reason):
            return style.red("BLOCKED") + " (\(reason.split(separator: "\n").first.map(String.init) ?? reason))"
        case .requiresConfirmation(_, let message, _):
            return style.yellow("CONFIRM") + " (\(message.split(separator: "\n").first.map(String.init) ?? ""))"
        case .accessDenied:
            return style.red("ACCESS DENIED") + " (try sudo)"
        case .portNotInUse:
            return style.dim("NOT IN USE")
        case .failed(let error):
            return style.red("FAILED") + " (\(error))"
        }
    }

    static func printBulkCloseSummary(_ result: BulkCloseResult, forceKill: Bool, style: ANSIStyle) {
        let sigName = forceKill ? "SIGKILL (-9)" : "SIGTERM (-15)"
        print(style.bold("Port termination summary (\(sigName)):"))

        let columns = [
            TableColumn("PORT", alignment: .right, minWidth: 5),
            TableColumn("PROTO", minWidth: 5),
            TableColumn("PROCESS", minWidth: 10, maxWidth: 22),
            TableColumn("SAFETY", minWidth: 4),
            TableColumn("RESULT"),
        ]

        let rows = result.results.map { item in
            [
                "\(item.port)",
                item.protocol.rawValue,
                item.processName ?? "(unknown)",
                style.safetyLabel(item.safetyLevel),
                formatCloseResult(item.result, style: style),
            ]
        }

        print(TableFormatter.render(columns: columns, rows: rows, style: style))
        print("")
        print(
            "\(style.green("\(result.succeeded) closed"))  •  " +
            "\(result.failed > 0 ? style.red("\(result.failed) failed") : "\(result.failed) failed")  •  " +
            "\(result.skippedCritical + result.skippedSystem) protected"
        )
    }

    static func filterDetailedPorts(
        _ items: [DetailedPort],
        proto: ProtocolFilter?,
        query: String?
    ) -> [DetailedPort] {
        var result = items
        if let proto {
            result = result.filter { proto.matches($0.proto) }
        }
        if let query, !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            result = result.filter { item in
                String(item.number).contains(needle)
                    || item.proto.rawValue.lowercased().contains(needle)
                    || item.address.lowercased().contains(needle)
                    || (item.processName?.lowercased().contains(needle) ?? false)
                    || (item.pid.map { String($0).contains(needle) } ?? false)
                    || (item.user?.lowercased().contains(needle) ?? false)
                    || (item.serviceName?.lowercased().contains(needle) ?? false)
                    || (item.command?.lowercased().contains(needle) ?? false)
            }
        }
        return result
    }
}
