//
//  KillProcessCommand.swift
//  LimenCLICore
//
//  `limen pk` (alias `kill-process`): interactive multi-select TUI or direct process killer.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct KillProcessCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "pk",
        abstract: "Interactively select and terminate running processes.",
        discussion: """
        EXAMPLES:
          limen pk                          # Interactive multi-select TUI
          limen pk 1234 5678 -e -y --json   # Non-interactive direct kill

        AGENT NOTES:
          Always pass explicit PIDs and `-y` (plus `--json`) in non-TTY sessions.
        """,
        aliases: ["kill-process"]
    )

    @Argument(help: "Optional PID(s) to terminate directly without launching the interactive selector.")
    var pids: [Int32] = []

    @Option(name: [.customShort("q"), .long], help: "Initial filter query (name, PID, PPID, user, or command).")
    var filter: String?

    @Option(name: .long, help: "Initial sort order (cpu, mem, pid, name).")
    var sort: ProcessSortKey = .cpu

    @Flag(name: .shortAndLong, help: "Use SIGKILL (-9) instead of SIGTERM (-15).")
    var force: Bool = false

    @Flag(name: .shortAndLong, help: "Send SIGTERM first, then escalate to SIGKILL (-9) if the process does not exit within the grace timeout.")
    var escalate: Bool = false

    @Flag(name: .shortAndLong, help: "Skip confirmation prompts.")
    var yes: Bool = false

    @Flag(name: .long, help: "Take a quick two-point sample (150ms) for instantaneous CPU%.")
    var sample: Bool = false

    @Flag(name: .long, help: "Output JSON (for direct PID arguments).")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if !pids.isEmpty {
            try await ProcessesKillCommand.executeKills(
                pids: pids,
                force: force,
                escalate: escalate,
                yes: yes,
                json: json
            )
            return
        }

        let sortOrder: KillProcessSortOrder
        switch sort {
        case .cpu: sortOrder = .cpu
        case .mem: sortOrder = .memory
        case .pid: sortOrder = .pid
        case .name: sortOrder = .name
        }

        try await Self.runInteractive(
            filter: filter,
            sortOrder: sortOrder,
            force: force,
            escalate: escalate,
            yes: yes,
            sample: sample,
            json: json
        )
    }

    static func runInteractive(
        filter: String?,
        sortOrder: KillProcessSortOrder,
        force: Bool,
        escalate: Bool,
        yes: Bool,
        sample: Bool,
        json: Bool
    ) async throws {
        guard TerminalController.isInteractiveTTY else {
            fputs(
                "Error: interactive process picker requires a TTY.\n" +
                "Pass PIDs directly instead, e.g.: limen pk 1234 5678 -y\n",
                stderr
            )
            throw ExitCode.failure
        }

        let core = LimenCore.shared
        let procs = sample
            ? try await core.sampleTopProcesses(byMemory: sortOrder == .memory, limit: 0, sampleDurationMs: 150)
            : try await core.processes.listProcesses()

        let state = KillProcessState(
            items: procs,
            filterQuery: filter ?? "",
            sortOrder: sortOrder,
            forceKill: force,
            escalateToKill: escalate,
            skipConfirmation: yes
        )

        let tui = KillProcessTUI(core: core, style: .standard)
        let outcome = try await tui.run(initialState: state)

        switch outcome {
        case .cancelled:
            return
        case .execute(let selected, let forceKill, let shouldEscalate):
            guard !selected.isEmpty else { return }
            try await ProcessesKillCommand.executeKills(
                targets: selected.map { ($0.id, $0) },
                force: forceKill,
                escalate: shouldEscalate,
                yes: true,
                json: json
            )
        }
    }
}
