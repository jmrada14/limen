//
//  KillPortTUI.swift
//  LimenCLICore
//
//  Interactive full-screen multi-select port killer TUI for `limen kp`.
//

import Foundation
import LimenCore

public enum KillPortTUIOutcome: Sendable {
    case cancelled
    case execute(ports: [DetailedPort], forceKill: Bool, escalate: Bool)
}

public final class KillPortTUI {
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

    public func run(initialState: KillPortState) async throws -> KillPortTUIOutcome {
        var state = initialState
        try terminal.enterRawModeAndAlternateScreen()
        defer { terminal.restore() }

        var lastSize: TerminalSize?
        var lastFrame: String?

        while true {
            let size = TerminalController.windowSize()
            // Reserve lines for header (2), filter bar (2), table header (2),
            // detail box (7), footer/status (2) = 15 lines.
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
            case .confirmAndExecute(let ports, let forceKill):
                return .execute(ports: ports, forceKill: forceKill, escalate: state.escalateToKill)
            case .reload(let listeningOnly):
                do {
                    let refreshed = try await core.getDetailedPorts(listeningOnly: listeningOnly)
                    state.updateItems(refreshed, message: "Refreshed (\(refreshed.count) ports).")
                } catch {
                    state.statusMessage = "Refresh failed: \(error.localizedDescription)"
                }
            }
        }
    }

    public func renderFrame(state: KillPortState, size: TerminalSize, viewportRows: Int, clearAll: Bool = false) -> String {
        let cols = size.columns
        let visible = state.visibleItems
        var lines: [String] = []
        lines.reserveCapacity(size.rows + 2)

        // 1. Header bar
        let modeBadge = state.listeningOnly ? style.cyan("Listening") : style.yellow("All Active")
        let signalBadge: String
        if state.forceKill {
            signalBadge = style.bgRed(" SIGKILL (-9) ")
        } else if state.escalateToKill {
            signalBadge = style.bgYellow(" SIGTERM→KILL ")
        } else {
            signalBadge = style.bgGreen(" SIGTERM (-15) ")
        }
        let selectionSummary = state.selectedKeys.isEmpty
            ? style.dim("0 selected")
            : style.bold(style.green("\(state.selectedKeys.count) selected (\(state.selectedUniquePIDCount) PID\(state.selectedUniquePIDCount == 1 ? "" : "s"))"))

        let titleLeft = "\(style.bold(style.cyan("LIMEN KP")))  •  \(modeBadge)  •  \(visible.count)/\(state.allItems.count) ports  •  \(selectionSummary)"
        let gap = max(2, cols - ANSIStyle.visibleLength(titleLeft) - ANSIStyle.visibleLength(signalBadge))
        lines.append(titleLeft + String(repeating: " ", count: gap) + signalBadge)
        lines.append(style.dim(String(repeating: "─", count: cols)))

        // 2. Search/filter bar
        let filterPrefix = state.isFiltering ? style.cyan("Filter / ") : style.dim("Filter [/]: ")
        let filterCursor = state.isFiltering ? style.inverse(" ") : ""
        let filterText = state.filterQuery.isEmpty && !state.isFiltering
            ? style.dim("type '/' to search port, process, PID, user, service, cmd…")
            : state.filterQuery
        lines.append("\(filterPrefix)\(filterText)\(filterCursor)")
        lines.append("")

        // 3. Scrollable port table
        let showService = cols >= 104
        let showConn = cols >= 92
        let showAddr = cols >= 82
        let showCpuMem = cols >= 84

        var headerParts: [String] = [
            ANSIStyle.padRight("SEL", to: 4),
            ANSIStyle.padRight("SAFE", to: 4),
            ANSIStyle.padLeft("PORT", to: 5),
            ANSIStyle.padRight("PROTO", to: 5),
            ANSIStyle.padRight("STATE", to: 6),
        ]
        if showAddr { headerParts.append(ANSIStyle.padRight("ADDRESS", to: 15)) }
        headerParts.append(ANSIStyle.padLeft("PID", to: 7))
        headerParts.append(ANSIStyle.padRight("PROCESS", to: 16))
        headerParts.append(ANSIStyle.padRight("USER", to: 10))
        if showCpuMem {
            headerParts.append(ANSIStyle.padLeft("CPU%", to: 5))
            headerParts.append(ANSIStyle.padLeft("MEM", to: 8))
        }
        if showConn { headerParts.append(ANSIStyle.padLeft("CONN", to: 4)) }
        if showService { headerParts.append("SERVICE") }

        lines.append(style.bold(ANSIStyle.truncate(headerParts.joined(separator: " "), to: cols)))
        lines.append(style.dim(String(repeating: "─", count: cols)))

        let endIdx = min(visible.count, state.scrollOffset + viewportRows)
        if visible.isEmpty {
            lines.append(style.dim("  No matching ports found."))
            for _ in 1..<viewportRows {
                lines.append("")
            }
        } else {
            for idx in state.scrollOffset..<endIdx {
                let item = visible[idx]
                let isHighlighted = idx == state.cursor
                let isSelected = state.selectedKeys.contains(item.id)

                let marker: String
                if item.safetyLevel == .critical {
                    marker = "🔒  "
                } else if isSelected {
                    marker = style.green("[✓] ")
                } else {
                    marker = "[ ] "
                }

                let stateShort: String
                switch item.state {
                case .listening: stateShort = "LISTEN"
                case .established: stateShort = "ESTAB"
                case .bound: stateShort = "BOUND"
                case .closed: stateShort = "CLOSED"
                }

                var rowParts: [String] = [
                    marker,
                    style.safetyLabel(item.safetyLevel),
                    ANSIStyle.padLeft("\(item.number)", to: 5),
                    ANSIStyle.padRight(item.proto.rawValue, to: 5),
                    ANSIStyle.padRight(stateShort, to: 6),
                ]
                if showAddr {
                    rowParts.append(ANSIStyle.padRight(ANSIStyle.truncate(item.address, to: 15), to: 15))
                }
                rowParts.append(ANSIStyle.padLeft(item.pid.map(String.init) ?? "-", to: 7))
                rowParts.append(ANSIStyle.padRight(ANSIStyle.truncate(item.processName ?? "(restricted)", to: 16), to: 16))
                rowParts.append(ANSIStyle.padRight(ANSIStyle.truncate(item.user ?? "-", to: 10), to: 10))
                if showCpuMem {
                    let cpuStr = item.process != nil ? String(format: "%.1f", item.cpuUsage) : "-"
                    let memStr = item.process != nil ? LimenCore.formatBytes(item.memoryBytes) : "-"
                    rowParts.append(ANSIStyle.padLeft(cpuStr, to: 5))
                    rowParts.append(ANSIStyle.padLeft(memStr, to: 8))
                }
                if showConn {
                    rowParts.append(ANSIStyle.padLeft("\(item.connectionCount)", to: 4))
                }
                if showService {
                    rowParts.append(ANSIStyle.truncate(item.serviceName ?? "", to: max(0, cols - 96)))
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

        // 4. Bottom live Detail Inspector Box
        let innerWidth = max(20, cols - 4)
        lines.append(style.dim("┌─ Details " + String(repeating: "─", count: max(0, cols - 12)) + "┐"))
        if let item = state.highlightedItem {
            let servicePart = item.serviceName.map { " (\($0))" } ?? ""
            let line1 = "Endpoint: \(item.address):\(item.number) [\(item.proto.rawValue) \(item.state.rawValue)]\(servicePart)  •  Conns: \(item.connectionCount)"

            let proc = item.process
            let pidStr = item.pid.map(String.init) ?? "N/A (root/restricted)"
            let ppidStr = proc.map { String($0.parentId) } ?? "-"
            let statusStr = proc?.status.rawValue ?? "Unknown"
            let uptimeStr = LimenCore.formatUptime(from: proc?.startTime)
            let threadsStr = proc.map { String($0.threadCount) } ?? "-"
            let line2 = "Process : \(item.processName ?? "Unknown")  •  PID: \(pidStr)  PPID: \(ppidStr)  •  User: \(item.user ?? "-")  •  State: \(statusStr)  •  Up: \(uptimeStr)  •  Thr: \(threadsStr)"

            let cpuStr = proc.map { LimenCore.formatPercent($0.cpuUsage) } ?? "-"
            let memStr = proc.map { "\(LimenCore.formatBytes($0.memoryBytes)) (\(LimenCore.formatPercent($0.memoryPercent)))" } ?? "-"
            let safetyNote = item.safetyLevel == .critical
                ? "PROTECTED (cannot kill)"
                : item.safetyLevel.description
            let line3 = "Metrics : CPU \(cpuStr)  •  MEM \(memStr)  •  Safety: \(safetyNote)"

            let pathOrCmd: String
            if let cmd = item.command, !cmd.isEmpty {
                pathOrCmd = cmd
            } else if let path = item.path, !path.isEmpty {
                pathOrCmd = path
            } else {
                pathOrCmd = "(executable path / cmdline unavailable — may require sudo)"
            }
            let line4 = "Command : \(pathOrCmd)"

            let siblingLine: String
            if !item.siblingPorts.isEmpty {
                let list = item.siblingPorts.map(String.init).joined(separator: ", ")
                siblingLine = "Siblings: Also using ports: \(list) (terminating kills this shared PID)"
            } else if item.safetyLevel == .critical {
                siblingLine = "Notice  : Critical system port is locked for safety and skipped by select-all."
            } else {
                siblingLine = "Siblings: None — no other ports detected for this PID."
            }

            for content in [line1, line2, line3, line4, siblingLine] {
                let padded = ANSIStyle.padRight(ANSIStyle.truncate(content, to: innerWidth), to: innerWidth)
                lines.append(style.dim("│ ") + padded + style.dim(" │"))
            }
        } else {
            for _ in 0..<5 {
                let padded = String(repeating: " ", count: innerWidth)
                lines.append(style.dim("│ ") + padded + style.dim(" │"))
            }
        }
        lines.append(style.dim("└" + String(repeating: "─", count: max(0, cols - 2)) + "┘"))

        // 5. Footer / inline prompt / status line
        if state.pendingSystemConfirmation {
            let sysPorts = state.selectedItems.filter { $0.safetyLevel == .system }.map { String($0.number) }.joined(separator: ", ")
            let sigName = state.forceKill ? "SIGKILL" : (state.escalateToKill ? "SIGTERM→KILL" : "SIGTERM")
            lines.append(style.bgYellow(" ⚠ SYSTEM PORT WARNING: Selected includes system port(s) [\(sysPorts)]. Send \(sigName)? [y/N] "))
        } else if let message = state.statusMessage {
            lines.append(style.yellow(ANSIStyle.truncate(message, to: cols)))
        } else {
            lines.append("")
        }

        let controls = "↑↓/jk Move • Space Select • a All • / Filter • f Force • e Escalate • l Listen/All • r Refresh • Enter Kill • q Quit"
        lines.append(style.dim(ANSIStyle.truncate(controls, to: cols)))

        let prefix = clearAll ? "\u{1B}[H\u{1B}[2J" : "\u{1B}[H"
        return prefix + lines.map { $0 + "\u{1B}[K" }.joined(separator: "\r\n") + "\u{1B}[J"
    }
}
