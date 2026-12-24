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
        abstract: "Fast system, network, Wi-Fi, and port monitoring CLI with interactive pickers and diagnostics.",
        version: "1.2.0",
        subcommands: [
            KillPortCommand.self,
            KillProcessCommand.self,
            PortsCommand.self,
            ProcessesCommand.self,
            NetworkMonitorCommand.self,
            NetworkCommand.self,
            PacketCommand.self,
            WiFiCommand.self,
            StatusCommand.self,
            AnomaliesCommand.self,
            CompletionsCommand.self,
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
