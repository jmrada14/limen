//
//  KillPortState.swift
//  LimenCLICore
//
//  Pure value-type state machine for the interactive `limen kp` multi-select TUI.
//

import Foundation
import LimenCore

public enum KillPortAction: Equatable, Sendable {
    case none
    case reload(listeningOnly: Bool)
    case confirmAndExecute(ports: [DetailedPort], forceKill: Bool)
    case cancel
}

public struct KillPortState: Sendable {
    public private(set) var allItems: [DetailedPort]
    public var filterQuery: String
    public var isFiltering: Bool
    public var cursor: Int
    public var scrollOffset: Int
    public var selectedKeys: Set<String>
    public var forceKill: Bool
    public var escalateToKill: Bool
    public var listeningOnly: Bool
    public var skipConfirmation: Bool
    public var pendingSystemConfirmation: Bool
    public var statusMessage: String?

    public init(
        items: [DetailedPort],
        filterQuery: String = "",
        forceKill: Bool = false,
        escalateToKill: Bool = false,
        listeningOnly: Bool = true,
        skipConfirmation: Bool = false
    ) {
        self.allItems = items
        self.filterQuery = filterQuery
        self.isFiltering = false
        self.cursor = 0
        self.scrollOffset = 0
        self.selectedKeys = []
        self.forceKill = forceKill
        self.escalateToKill = escalateToKill
        self.listeningOnly = listeningOnly
        self.skipConfirmation = skipConfirmation
        self.pendingSystemConfirmation = false
        self.statusMessage = nil
    }

    public var visibleItems: [DetailedPort] {
        let query = filterQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return allItems }
        return allItems.filter { item in
            String(item.number).contains(query)
                || item.proto.rawValue.lowercased().contains(query)
                || item.state.rawValue.lowercased().contains(query)
                || item.address.lowercased().contains(query)
                || (item.processName?.lowercased().contains(query) ?? false)
                || (item.pid.map { String($0).contains(query) } ?? false)
                || (item.user?.lowercased().contains(query) ?? false)
                || (item.serviceName?.lowercased().contains(query) ?? false)
                || (item.command?.lowercased().contains(query) ?? false)
        }
    }

    public var highlightedItem: DetailedPort? {
        let items = visibleItems
        guard cursor >= 0 && cursor < items.count else { return nil }
        return items[cursor]
    }

    public var selectedItems: [DetailedPort] {
        allItems.filter { selectedKeys.contains($0.id) }
    }

    public var selectedUniquePIDCount: Int {
        Set(selectedItems.compactMap(\.pid)).count
    }

    public mutating func updateItems(_ items: [DetailedPort], message: String? = nil) {
        self.allItems = items
        let validKeys = Set(items.map(\.id))
        self.selectedKeys = selectedKeys.intersection(validKeys)
        self.pendingSystemConfirmation = false
        clampCursor(viewportRows: 10)
        if let message {
            self.statusMessage = message
        }
    }

    public mutating func handleKey(_ key: KeyEvent, viewportRows: Int) -> KillPortAction {
        let safeViewport = max(1, viewportRows)

        if key == .resize {
            return .none
        }

        // System-port confirmation modal state.
        if pendingSystemConfirmation {
            switch key {
            case .char("y"), .char("Y"), .enter:
                pendingSystemConfirmation = false
                let chosen = selectedItems
                guard !chosen.isEmpty else { return .none }
                return .confirmAndExecute(ports: chosen, forceKill: forceKill)
            case .char("n"), .char("N"), .escape:
                pendingSystemConfirmation = false
                statusMessage = "Cancelled termination prompt."
                return .none
            case .ctrlC, .char("q"), .char("Q"):
                return .cancel
            default:
                return .none
            }
        }

        // Live search/filter typing mode.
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
            case .char(let ch) where ch.isASCII || !ch.isNewline:
                if !ch.isNewline {
                    filterQuery.append(ch)
                    cursor = 0
                    scrollOffset = 0
                }
                return .none
            default:
                return .none
            }
        }

        // Normal navigation & action mode.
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
            let count = visibleItems.count
            cursor = max(0, count - 1)
            adjustScroll(viewportRows: safeViewport)
            return .none

        case .space:
            toggleHighlightedSelection()
            return .none

        case .char("a"), .char("A"), .ctrlA:
            toggleSelectAllClosable()
            return .none

        case .ctrlD:
            selectedKeys.removeAll()
            statusMessage = "Cleared all selections."
            return .none

        case .char("/"):
            isFiltering = true
            statusMessage = nil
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

        case .char("l"), .char("L"):
            listeningOnly.toggle()
            statusMessage = listeningOnly ? "Showing listening ports only." : "Showing all active ports."
            return .reload(listeningOnly: listeningOnly)

        case .char("r"), .char("R"):
            statusMessage = "Refreshed port list."
            return .reload(listeningOnly: listeningOnly)

        case .enter:
            let chosen = selectedItems
            if chosen.isEmpty {
                statusMessage = "Press Space to select one or more ports first (or 'q' to quit)."
                return .none
            }
            let hasSystem = chosen.contains { $0.safetyLevel == .system }
            if hasSystem && !skipConfirmation {
                pendingSystemConfirmation = true
                statusMessage = nil
                return .none
            }
            return .confirmAndExecute(ports: chosen, forceKill: forceKill)

        default:
            return .none
        }
    }

    private mutating func toggleHighlightedSelection() {
        guard let item = highlightedItem else { return }
        if item.safetyLevel == .critical {
            statusMessage = "Port \(item.number) is a protected critical system port and cannot be terminated."
            return
        }
        if selectedKeys.contains(item.id) {
            selectedKeys.remove(item.id)
            statusMessage = nil
        } else {
            selectedKeys.insert(item.id)
            statusMessage = "Selected port \(item.number)/\(item.proto.rawValue) (\(selectedKeys.count) selected)."
        }
    }

    private mutating func toggleSelectAllClosable() {
        let closable = visibleItems.filter { $0.safetyLevel != .critical && $0.safetyLevel != .system }
        guard !closable.isEmpty else {
            statusMessage = "No closable non-system ports match the current view."
            return
        }
        let closableKeys = Set(closable.map(\.id))
        let allSelected = closableKeys.isSubset(of: selectedKeys)
        if allSelected {
            selectedKeys.subtract(closableKeys)
            statusMessage = "Deselected \(closable.count) visible closable port(s)."
        } else {
            selectedKeys.formUnion(closableKeys)
            statusMessage = "Selected \(closable.count) visible closable port(s) (critical & system skipped)."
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
