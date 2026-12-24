//
//  KillPortCommand.swift
//  LimenCLICore
//
//  `limen kp` (alias `kill-port`): interactive multi-select TUI or direct port killer.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct KillPortCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "kp",
        abstract: "Interactively select and terminate processes listening on one or more ports.",
        discussion: """
        EXAMPLES:
          limen kp                          # Interactive multi-select TUI
          limen kp 3000 8080 -e -y --json   # Non-interactive direct close

        AGENT NOTES:
          Always pass explicit port numbers and `-y` (plus `--json`) in non-TTY sessions.
        """,
        aliases: ["kill-port"]
    )

    @Argument(help: "Optional port number(s) to terminate directly without launching the interactive selector.")
    var ports: [UInt16] = []

    @Flag(name: .shortAndLong, help: "Include established and bound ports, not only listening ports.")
    var all: Bool = false

    @Option(name: .long, help: "Filter by protocol (tcp or udp).")
    var proto: ProtocolFilter?

    @Option(name: [.customShort("q"), .long], help: "Initial filter query (port, process, PID, user, service, or command).")
    var filter: String?

    @Flag(name: .shortAndLong, help: "Use SIGKILL (-9) instead of SIGTERM (-15).")
    var force: Bool = false

    @Flag(name: .shortAndLong, help: "Send SIGTERM first, then escalate to SIGKILL (-9) if the process does not exit within the grace timeout.")
    var escalate: Bool = false

    @Flag(name: .shortAndLong, help: "Skip confirmation prompts for direct termination or system ports.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON (for direct port arguments).")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let core = LimenCore.shared
        let style = ANSIStyle.standard
        let listeningOnly = !all

        // Direct non-interactive mode when explicit port numbers are passed.
        if !ports.isEmpty {
            let detailed = try await core.getDetailedPorts(listeningOnly: false)
            let requestedSet = Set(ports)
            let matching = SharedHelpers.filterDetailedPorts(
                detailed.filter { requestedSet.contains($0.number) && (!listeningOnly || $0.state == .listening) },
                proto: proto,
                query: filter
            )

            // Fallback: if listeningOnly hid a matching established/bound port, check all.
            let targets: [DetailedPort]
            if matching.isEmpty && listeningOnly {
                targets = SharedHelpers.filterDetailedPorts(
                    detailed.filter { requestedSet.contains($0.number) },
                    proto: proto,
                    query: filter
                )
            } else {
                targets = matching
            }

            if targets.isEmpty {
                if json {
                    try JSONOutput.printJSON(BulkCloseResult(results: []))
                } else {
                    print(style.yellow("No active processes found on port(s): \(ports.map(String.init).joined(separator: ", "))."))
                }
                throw ExitCode.failure
            }

            let hasSystem = targets.contains { $0.safetyLevel == .system }
            if !yes && !json {
                let targetSummary = targets.map { "\($0.number)/\($0.proto.rawValue) (\($0.processName ?? "unknown"), PID \($0.pid.map(String.init) ?? "?"))" }
                    .joined(separator: ", ")
                let warning = hasSystem ? " [INCLUDES SYSTEM PORT]" : ""
                let sigLabel = force ? "SIGKILL" : (escalate ? "SIGTERM→KILL" : "SIGTERM")
                guard try SharedHelpers.confirmOrFailNonInteractive("Terminate\(warning) with \(sigLabel): \(targetSummary)?") else {
                    print("Cancelled.")
                    return
                }
            }

            let result = await core.closeDetailedPorts(
                targets,
                forceQuit: force,
                allowSystem: yes || hasSystem,
                escalate: escalate
            )

            if json {
                try JSONOutput.printJSON(result)
            } else {
                SharedHelpers.printBulkCloseSummary(result, forceKill: force, style: style)
            }

            if result.failed > 0 || result.skippedCritical > 0 || (result.totalAttempted > 0 && result.succeeded == 0) {
                throw ExitCode.failure
            }
            return
        }

        // Interactive multi-select TUI mode.
        guard TerminalController.isInteractiveTTY else {
            fputs(
                "Error: `limen kp` interactive mode requires a TTY.\n" +
                "Pass port numbers directly instead, e.g.: limen kp 3000 8080 -y\n",
                stderr
            )
            throw ExitCode.failure
        }

        let initialItems = SharedHelpers.filterDetailedPorts(
            try await core.getDetailedPorts(listeningOnly: listeningOnly),
            proto: proto,
            query: nil
        )

        let state = KillPortState(
            items: initialItems,
            filterQuery: filter ?? "",
            forceKill: force,
            escalateToKill: escalate,
            listeningOnly: listeningOnly,
            skipConfirmation: yes
        )

        let tui = KillPortTUI(core: core, style: style)
        let outcome = try await tui.run(initialState: state)

        switch outcome {
        case .cancelled:
            return
        case .execute(let selected, let forceKill, let shouldEscalate):
            guard !selected.isEmpty else { return }
            let allowSystem = selected.contains { $0.safetyLevel == .system }
            let result = await core.closeDetailedPorts(
                selected,
                forceQuit: forceKill,
                allowSystem: allowSystem,
                escalate: shouldEscalate
            )
            if json {
                try JSONOutput.printJSON(result)
            } else {
                SharedHelpers.printBulkCloseSummary(result, forceKill: forceKill, style: style)
            }
            if result.failed > 0 || result.skippedCritical > 0 || (result.totalAttempted > 0 && result.succeeded == 0) {
                throw ExitCode.failure
            }
        }
    }
}
