//
//  KillProcessTUI.swift
//  LimenCLICore
//
//  Interactive full-screen multi-select process killer TUI for `limen pk` / `limen ps -i`.
//

import Foundation
import LimenCore

public enum KillProcessTUIOutcome: Sendable {
    case cancelled
    case execute(processes: [LimenProcess], forceKill: Bool, escalate: Bool)
}

public final class KillProcessTUI {
    private let core: LimenCore
    private let terminal: TerminalController
    private let style: ANSIStyle

    public init(
        core: LimenCore = .shared,
        terminal: TerminalController = TerminalController(),
        style: ANSIStyle = .standard
    ) {
        self.core = core
        self.terminal = terminal
        self.style = style
    }

    public func run(initialState: KillProcessState) async throws -> KillProcessTUIOutcome {
        var state = initialState
        try terminal.enterRawModeAndAlternateScreen()
        defer { terminal.restore() }

        var lastSize: TerminalSize?
        var lastFrame: String?

        while true {
            let size = TerminalController.windowSize()
            let viewportRows = max(3, size.rows - 15)
            state.clampCursor(viewportRows: viewportRows)

            let resized = (lastSize != size)
            let frame = renderFrame(state: state, size: size, viewportRows: viewportRows, clearAll: resized)
            if frame != lastFrame || resized {
                terminal.writeRaw(frame)
                lastFrame = frame
                lastSize = size
            }

            guard let key = terminal.readKey(timeoutMs: 250) else { continue }
            if key == .resize {
                continue
            }

            let action = state.handleKey(key, viewportRows: viewportRows)

            switch action {
            case .none:
                continue
            case .cancel:
                return .cancelled
            case .confirmAndExecute(let procs, let forceKill, let escalate):
                return .execute(processes: procs, forceKill: forceKill, escalate: escalate)
            case .reload:
                do {
                    let refreshed = try await core.sampleTopProcesses(byMemory: false, limit: 0, sampleDurationMs: 120)
                    state.updateItems(refreshed, message: "Refreshed (\(refreshed.count) processes).")
                } catch {
                    state.statusMessage = "Refresh failed: \(error.localizedDescription)"
                }
            }
        }
    }

    public func renderFrame(state: KillProcessState, size: TerminalSize, viewportRows: Int, clearAll: Bool = false) -> String {
        let cols = size.columns
        let visible = state.visibleItems
        var lines: [String] = []
        lines.reserveCapacity(size.rows + 2)

        // 1. Header bar
        let sortBadge = style.cyan("Sort: \(state.sortOrder.rawValue)")
        let signalBadge: String
        if state.forceKill {
            signalBadge = style.bgRed(" SIGKILL (-9) ")
        } else if state.escalateToKill {
            signalBadge = style.bgYellow(" SIGTERM→KILL ")
        } else {
            signalBadge = style.bgGreen(" SIGTERM (-15) ")
        }
        let selSummary = state.selectedPIDs.isEmpty
            ? style.dim("0 selected")
            : style.bold(style.green("\(state.selectedPIDs.count) selected"))

        let titleLeft = "\(style.bold(style.cyan("LIMEN PK")))  •  \(sortBadge)  •  \(visible.count)/\(state.allItems.count) procs  •  \(selSummary)"
        let gap = max(2, cols - ANSIStyle.visibleLength(titleLeft) - ANSIStyle.visibleLength(signalBadge))
        lines.append(titleLeft + String(repeating: " ", count: gap) + signalBadge)
        lines.append(style.dim(String(repeating: "─", count: cols)))

        // 2. Filter bar
        let filterPrefix = state.isFiltering ? style.cyan("Filter / ") : style.dim("Filter [/]: ")
        let filterCursor = state.isFiltering ? style.inverse(" ") : ""
        let filterText = state.filterQuery.isEmpty && !state.isFiltering
            ? style.dim("type '/' to search name, PID, PPID, user, command…")
            : state.filterQuery
        lines.append("\(filterPrefix)\(filterText)\(filterCursor)")
        lines.append("")

        // 3. Process table
        let showCmd = cols >= 96
        let showUptime = cols >= 84

        var headerParts: [String] = [
            ANSIStyle.padRight("SEL", to: 4),
            ANSIStyle.padRight("SAFE", to: 4),
            ANSIStyle.padLeft("PID", to: 7),
            ANSIStyle.padLeft("PPID", to: 6),
            ANSIStyle.padRight("USER", to: 11),
            ANSIStyle.padLeft("CPU%", to: 5),
            ANSIStyle.padLeft("MEM", to: 8),
        ]
        if showUptime { headerParts.append(ANSIStyle.padLeft("UP", to: 7)) }
        headerParts.append(ANSIStyle.padRight("NAME", to: 18))
        if showCmd { headerParts.append("COMMAND") }

        lines.append(style.bold(ANSIStyle.truncate(headerParts.joined(separator: " "), to: cols)))
        lines.append(style.dim(String(repeating: "─", count: cols)))

        let endIdx = min(visible.count, state.scrollOffset + viewportRows)
        if visible.isEmpty {
            lines.append(style.dim("  No matching processes found."))
            for _ in 1..<viewportRows {
                lines.append("")
            }
        } else {
            for idx in state.scrollOffset..<endIdx {
                let proc = visible[idx]
                let isHighlighted = idx == state.cursor
                let isSelected = state.selectedPIDs.contains(proc.id)

                let marker: String
                if proc.safetyLevel == .critical {
                    marker = "🔒  "
                } else if isSelected {
                    marker = style.green("[✓] ")
                } else {
                    marker = "[ ] "
                }

                var rowParts: [String] = [
                    marker,
                    style.processSafetyLabel(proc.safetyLevel),
                    ANSIStyle.padLeft("\(proc.id)", to: 7),
                    ANSIStyle.padLeft("\(proc.parentId)", to: 6),
                    ANSIStyle.padRight(ANSIStyle.truncate(proc.user, to: 11), to: 11),
                    ANSIStyle.padLeft(String(format: "%.1f", proc.cpuUsage), to: 5),
                    ANSIStyle.padLeft(LimenCore.formatBytes(proc.memoryBytes), to: 8),
                ]
                if showUptime {
                    rowParts.append(ANSIStyle.padLeft(ANSIStyle.truncate(LimenCore.formatUptime(from: proc.startTime), to: 7), to: 7))
                }
                rowParts.append(ANSIStyle.padRight(ANSIStyle.truncate(proc.name, to: 18), to: 18))
                if showCmd {
                    rowParts.append(ANSIStyle.truncate(proc.command ?? proc.path ?? "", to: max(0, cols - 82)))
                }

                let rowLine = rowParts.joined(separator: " ")
                if isHighlighted {
                    lines.append(style.bgBlue(ANSIStyle.padRight(rowLine, to: cols)))
                } else {
                    lines.append(rowLine)
                }
            }
            for _ in (endIdx - state.scrollOffset)..<viewportRows {
                lines.append("")
            }
        }

        // 4. Bottom live Process Details Inspector Box
        let innerWidth = max(20, cols - 4)
        lines.append(style.dim("┌─ Process Details " + String(repeating: "─", count: max(0, cols - 20)) + "┐"))
        if let proc = state.highlightedItem {
            let line1 = "Process : \(proc.name)  •  PID: \(proc.id)  PPID: \(proc.parentId)  •  User: \(proc.user) (uid \(proc.userId), gid \(proc.groupId))"
            let line2 = "Status  : \(proc.status.rawValue)  •  Threads: \(proc.threadCount)  •  Uptime: \(LimenCore.formatUptime(from: proc.startTime))"
            let safetyNote = proc.safetyLevel == .critical ? "PROTECTED (cannot kill)" : proc.safetyLevel.description
            let line3 = "Metrics : CPU \(LimenCore.formatPercent(proc.cpuUsage))  •  MEM \(LimenCore.formatBytes(proc.memoryBytes)) (\(LimenCore.formatPercent(proc.memoryPercent)))  •  Safety: \(safetyNote)"
            let line4 = "Path    : \(proc.path ?? "(unavailable — may require sudo)")"
            let line5 = "Command : \(proc.command ?? proc.path ?? "(unavailable)")"

            for content in [line1, line2, line3, line4, line5] {
                let padded = ANSIStyle.padRight(ANSIStyle.truncate(content, to: innerWidth), to: innerWidth)
                lines.append(style.dim("│ ") + padded + style.dim(" │"))
            }
        } else {
            for _ in 0..<5 {
                lines.append(style.dim("│ ") + String(repeating: " ", count: innerWidth) + style.dim(" │"))
            }
        }
        lines.append(style.dim("└" + String(repeating: "─", count: max(0, cols - 2)) + "┘"))

        // 5. Footer / inline confirmation / status line
        if state.pendingConfirmation {
            let flagged = state.selectedItems
                .filter { $0.safetyLevel == .system || $0.safetyLevel == .important }
                .map { "\($0.name)(\($0.id))" }
                .prefix(4)
                .joined(separator: ", ")
            let sigName = state.forceKill ? "SIGKILL" : (state.escalateToKill ? "SIGTERM→KILL" : "SIGTERM")
            lines.append(style.bgYellow(" ⚠ WARNING: Selection includes system/important process(es) [\(flagged)]. Send \(sigName)? [y/N] "))
        } else if let message = state.statusMessage {
            lines.append(style.yellow(ANSIStyle.truncate(message, to: cols)))
        } else {
            lines.append("")
        }

        let controls = "↑↓/jk Move • Space Select • a All Safe • / Filter • s Sort • f Force • e Escalate • r Refresh • Enter Kill • q Quit"
        lines.append(style.dim(ANSIStyle.truncate(controls, to: cols)))

        let prefix = clearAll ? "\u{1B}[H\u{1B}[2J" : "\u{1B}[H"
        return prefix + lines.map { $0 + "\u{1B}[K" }.joined(separator: "\r\n") + "\u{1B}[J"
    }
}
