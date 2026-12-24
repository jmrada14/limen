//
//  KillProcessState.swift
//  LimenCLICore
//
//  Pure value-type state machine for the interactive `limen pk` / `limen ps -i`
//  multi-select process killer TUI.
//

import Foundation
import LimenCore

public enum KillProcessSortOrder: String, CaseIterable, Sendable {
    case cpu = "CPU"
    case memory = "MEM"
    case pid = "PID"
    case name = "NAME"

    public var next: KillProcessSortOrder {
        let all = Self.allCases
        guard let idx = all.firstIndex(of: self) else { return .cpu }
        return all[(idx + 1) % all.count]
    }
}

public enum KillProcessAction: Equatable, Sendable {
    case none
    case reload
    case confirmAndExecute(processes: [LimenProcess], forceKill: Bool, escalate: Bool)
    case cancel
}

public struct KillProcessState: Sendable {
    public private(set) var allItems: [LimenProcess]
    public var filterQuery: String
    public var isFiltering: Bool
    public var cursor: Int
    public var scrollOffset: Int
    public var selectedPIDs: Set<Int32>
    public var sortOrder: KillProcessSortOrder
    public var forceKill: Bool
    public var escalateToKill: Bool
    public var skipConfirmation: Bool
    public var pendingConfirmation: Bool
    public var statusMessage: String?

    public init(
        items: [LimenProcess],
        filterQuery: String = "",
        sortOrder: KillProcessSortOrder = .cpu,
        forceKill: Bool = false,
        escalateToKill: Bool = false,
        skipConfirmation: Bool = false
    ) {
        self.allItems = items
        self.filterQuery = filterQuery
        self.isFiltering = false
        self.cursor = 0
        self.scrollOffset = 0
        self.selectedPIDs = []
        self.sortOrder = sortOrder
        self.forceKill = forceKill
        self.escalateToKill = escalateToKill
        self.skipConfirmation = skipConfirmation
        self.pendingConfirmation = false
        self.statusMessage = nil
    }

    public var visibleItems: [LimenProcess] {
        let query = filterQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var result = allItems
        if !query.isEmpty {
            result = result.filter { proc in
                proc.name.lowercased().contains(query)
                    || String(proc.id).contains(query)
                    || String(proc.parentId).contains(query)
                    || proc.user.lowercased().contains(query)
                    || (proc.command?.lowercased().contains(query) ?? false)
                    || (proc.path?.lowercased().contains(query) ?? false)
            }
        }
        switch sortOrder {
        case .cpu:
            result.sort { ($0.cpuUsage, $0.memoryBytes) > ($1.cpuUsage, $1.memoryBytes) }
        case .memory:
            result.sort { ($0.memoryBytes, $0.cpuUsage) > ($1.memoryBytes, $1.cpuUsage) }
        case .pid:
            result.sort { $0.id < $1.id }
        case .name:
            result.sort { ($0.name.lowercased(), $0.id) < ($1.name.lowercased(), $1.id) }
        }
        return result
    }

    public var highlightedItem: LimenProcess? {
        let items = visibleItems
        guard cursor >= 0 && cursor < items.count else { return nil }
        return items[cursor]
    }

    public var selectedItems: [LimenProcess] {
        allItems.filter { selectedPIDs.contains($0.id) }
    }

    public mutating func updateItems(_ items: [LimenProcess], message: String? = nil) {
        self.allItems = items
        let validPIDs = Set(items.map(\.id))
        self.selectedPIDs = selectedPIDs.intersection(validPIDs)
        self.pendingConfirmation = false
        clampCursor(viewportRows: 10)
        if let message {
            self.statusMessage = message
        }
    }

    public mutating func handleKey(_ key: KeyEvent, viewportRows: Int) -> KillProcessAction {
        let safeViewport = max(1, viewportRows)

        if key == .resize {
            return .none
        }

        if pendingConfirmation {
            switch key {
            case .char("y"), .char("Y"), .enter:
                pendingConfirmation = false
                let chosen = selectedItems
                guard !chosen.isEmpty else { return .none }
                return .confirmAndExecute(processes: chosen, forceKill: forceKill, escalate: escalateToKill)
            case .char("n"), .char("N"), .escape:
                pendingConfirmation = false
                statusMessage = "Cancelled termination prompt."
                return .none
            case .ctrlC, .char("q"), .char("Q"):
                return .cancel
            default:
                return .none
            }
        }

        if isFiltering {
            switch key {
            case .escape:
                isFiltering = false
                if !filterQuery.isEmpty {
                    filterQuery = ""
                    cursor = 0
                    scrollOffset = 0
                    statusMessage = "Cleared filter (selections preserved)."
                }
                return .none
            case .enter:
                isFiltering = false
                clampCursor(viewportRows: safeViewport)
                return .none
            case .backspace:
                if !filterQuery.isEmpty {
                    filterQuery.removeLast()
                    cursor = 0
                    scrollOffset = 0
                }
                return .none
            case .ctrlC:
                return .cancel
            case .up:
                moveCursor(by: -1, viewportRows: safeViewport)
                return .none
            case .down:
                moveCursor(by: 1, viewportRows: safeViewport)
                return .none
            case .char(let ch) where !ch.isNewline:
                filterQuery.append(ch)
                cursor = 0
                scrollOffset = 0
                return .none
            default:
                return .none
            }
        }

        switch key {
        case .ctrlC, .char("q"), .char("Q"):
            return .cancel

        case .escape:
            if !filterQuery.isEmpty {
                filterQuery = ""
                cursor = 0
                scrollOffset = 0
                statusMessage = "Cleared filter."
                return .none
            }
            return .cancel

        case .up, .char("k"), .char("K"):
            statusMessage = nil
            moveCursor(by: -1, viewportRows: safeViewport)
            return .none

        case .down, .char("j"), .char("J"):
            statusMessage = nil
            moveCursor(by: 1, viewportRows: safeViewport)
            return .none

        case .pageUp:
            statusMessage = nil
            moveCursor(by: -safeViewport, viewportRows: safeViewport)
            return .none

        case .pageDown:
            statusMessage = nil
            moveCursor(by: safeViewport, viewportRows: safeViewport)
            return .none

        case .home:
            statusMessage = nil
            cursor = 0
            scrollOffset = 0
            return .none

        case .end:
            statusMessage = nil
            cursor = max(0, visibleItems.count - 1)
            adjustScroll(viewportRows: safeViewport)
            return .none

        case .space:
            toggleHighlightedSelection()
            return .none

        case .char("a"), .char("A"), .ctrlA:
            toggleSelectAllSafe()
            return .none

        case .ctrlD:
            selectedPIDs.removeAll()
            statusMessage = "Cleared all selections."
            return .none

        case .char("/"):
            isFiltering = true
            statusMessage = nil
            return .none

        case .char("s"), .char("S"):
            sortOrder = sortOrder.next
            cursor = 0
            scrollOffset = 0
            statusMessage = "Sorted by \(sortOrder.rawValue)."
            return .none

        case .char("f"), .char("F"), .ctrlF:
            forceKill.toggle()
            statusMessage = forceKill
                ? "Signal switched to SIGKILL (-9) — force termination."
                : "Signal switched to SIGTERM (-15) — graceful termination."
            return .none

        case .char("e"), .char("E"):
            escalateToKill.toggle()
            statusMessage = escalateToKill
                ? "Auto-escalation enabled (SIGTERM → SIGKILL after grace timeout)."
                : "Auto-escalation disabled (SIGTERM only)."
            return .none

        case .char("r"), .char("R"):
            statusMessage = "Refreshed process list."
            return .reload

        case .enter:
            let chosen = selectedItems
            if chosen.isEmpty {
                statusMessage = "Press Space to select one or more processes first (or 'q' to quit)."
                return .none
            }
            let needsWarn = chosen.contains { $0.safetyLevel == .system || $0.safetyLevel == .important }
            if needsWarn && !skipConfirmation {
                pendingConfirmation = true
                statusMessage = nil
                return .none
            }
            return .confirmAndExecute(processes: chosen, forceKill: forceKill, escalate: escalateToKill)

        default:
            return .none
        }
    }

    private mutating func toggleHighlightedSelection() {
        guard let item = highlightedItem else { return }
        if item.safetyLevel == .critical {
            statusMessage = "'\(item.name)' (PID \(item.id)) is a protected critical system process and cannot be terminated."
            return
        }
        if selectedPIDs.contains(item.id) {
            selectedPIDs.remove(item.id)
            statusMessage = nil
        } else {
            selectedPIDs.insert(item.id)
            statusMessage = "Selected \(item.name) (PID \(item.id)) (\(selectedPIDs.count) selected)."
        }
    }

    private mutating func toggleSelectAllSafe() {
        let safe = visibleItems.filter { $0.safetyLevel == .normal || $0.safetyLevel == .background }
        guard !safe.isEmpty else {
            statusMessage = "No normal/background processes match the current view."
            return
        }
        let safeSet = Set(safe.map(\.id))
        if safeSet.isSubset(of: selectedPIDs) {
            selectedPIDs.subtract(safeSet)
            statusMessage = "Deselected \(safe.count) visible process(es)."
        } else {
            selectedPIDs.formUnion(safeSet)
            statusMessage = "Selected \(safe.count) visible process(es) (critical, system & important skipped)."
        }
    }

    private mutating func moveCursor(by delta: Int, viewportRows: Int) {
        let count = visibleItems.count
        guard count > 0 else {
            cursor = 0
            scrollOffset = 0
            return
        }
        cursor = max(0, min(count - 1, cursor + delta))
        adjustScroll(viewportRows: viewportRows)
    }

    public mutating func clampCursor(viewportRows: Int) {
        let count = visibleItems.count
        if count == 0 {
            cursor = 0
            scrollOffset = 0
            return
        }
        cursor = max(0, min(count - 1, cursor))
        adjustScroll(viewportRows: max(1, viewportRows))
    }

    private mutating func adjustScroll(viewportRows: Int) {
        if cursor < scrollOffset {
            scrollOffset = cursor
        } else if cursor >= scrollOffset + viewportRows {
            scrollOffset = cursor - viewportRows + 1
        }
        if scrollOffset < 0 {
            scrollOffset = 0
        }
    }
}
