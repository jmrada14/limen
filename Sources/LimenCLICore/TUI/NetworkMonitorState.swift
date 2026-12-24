//
//  NetworkMonitorState.swift
//  LimenCLICore
//
//  Pure, unit-testable state machine for the `limen nm` live network monitor TUI.
//

import Foundation
import LimenCore

public enum NetworkMonitorTab: Int, CaseIterable, Sendable {
    case connections = 0
    case processes = 1
    case interfaces = 2
    case wifiAndHealth = 3

    public var title: String {
        switch self {
        case .connections: return "Connections"
        case .processes: return "Processes"
        case .interfaces: return "Interfaces"
        case .wifiAndHealth: return "Wi-Fi & Health"
        }
    }

    public var cliName: String {
        switch self {
        case .connections: return "connections"
        case .processes: return "processes"
        case .interfaces: return "interfaces"
        case .wifiAndHealth: return "wifi"
        }
    }

    public var next: NetworkMonitorTab {
        let all = Self.allCases
        return all[(rawValue + 1) % all.count]
    }
}

public enum NetworkConnectionSortOrder: String, CaseIterable, Sendable {
    case state = "State"
    case process = "Process"
    case localPort = "Local Port"
    case remote = "Remote"

    public var next: NetworkConnectionSortOrder {
        let all = Self.allCases
        guard let idx = all.firstIndex(of: self) else { return .state }
        return all[(idx + 1) % all.count]
    }
}

public enum NetworkInterfaceFilterMode: Equatable, Sendable {
    case allExternal
    case allIncludingLoopback
    case specific(String)

    public var label: String {
        switch self {
        case .allExternal: return "All External"
        case .allIncludingLoopback: return "All + Loopback"
        case .specific(let name): return name
        }
    }
}

public enum NetworkMonitorAction: Equatable, Sendable {
    case none
    case quit
    case refreshNow
    case runDiagnostics
}

public struct NetworkMonitorState: Sendable {
    public var activeTab: NetworkMonitorTab
    public var sortOrder: NetworkConnectionSortOrder
    public var interfaceFilter: NetworkInterfaceFilterMode
    public var filterQuery: String
    public var isFiltering: Bool
    public var isPaused: Bool
    public var resolveHostnames: Bool
    public var cursor: Int
    public var scrollOffset: Int
    public var statusMessage: String?

    public var snapshot: NetworkMonitorSnapshot?
    public var diagnosticReport: NetworkAnalysisReport?
    public var wifiReport: WiFiAnalysisReport?
    public var isRunningDiagnostics: Bool

    public init(
        activeTab: NetworkMonitorTab = .connections,
        sortOrder: NetworkConnectionSortOrder = .state,
        interfaceFilter: NetworkInterfaceFilterMode = .allExternal,
        filterQuery: String = "",
        resolveHostnames: Bool = false,
        snapshot: NetworkMonitorSnapshot? = nil,
        diagnosticReport: NetworkAnalysisReport? = nil,
        wifiReport: WiFiAnalysisReport? = nil
    ) {
        self.activeTab = activeTab
        self.sortOrder = sortOrder
        self.interfaceFilter = interfaceFilter
        self.filterQuery = filterQuery
        self.isFiltering = false
        self.isPaused = false
        self.resolveHostnames = resolveHostnames
        self.cursor = 0
        self.scrollOffset = 0
        self.statusMessage = nil
        self.snapshot = snapshot
        self.diagnosticReport = diagnosticReport
        self.wifiReport = wifiReport
        self.isRunningDiagnostics = false
    }

    // MARK: - Filtered / Sorted Views

    public var visibleConnections: [NetworkConnection] {
        guard let snapshot else { return [] }
        var items = snapshot.connections
        let needle = filterQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        if !needle.isEmpty {
            items = items.filter { conn in
                conn.state.rawValue.lowercased().contains(needle)
                    || conn.protocol.rawValue.lowercased().contains(needle)
                    || conn.localAddress.lowercased().contains(needle)
                    || String(conn.localPort).contains(needle)
                    || conn.remoteAddress.lowercased().contains(needle)
                    || String(conn.remotePort).contains(needle)
                    || (conn.processName?.lowercased().contains(needle) ?? false)
                    || (conn.pid.map { String($0).contains(needle) } ?? false)
            }
        }

        switch sortOrder {
        case .state:
            return items.sorted { a, b in
                let rankA = Self.stateRank(a.state)
                let rankB = Self.stateRank(b.state)
                if rankA != rankB { return rankA < rankB }
                return a.localPort < b.localPort
            }
        case .process:
            return items.sorted { a, b in
                let nA = (a.processName ?? "~").lowercased()
                let nB = (b.processName ?? "~").lowercased()
                if nA != nB { return nA < nB }
                return a.localPort < b.localPort
            }
        case .localPort:
            return items.sorted { a, b in
                if a.localPort != b.localPort { return a.localPort < b.localPort }
                return a.protocol.rawValue < b.protocol.rawValue
            }
        case .remote:
            return items.sorted { a, b in
                if a.remoteAddress != b.remoteAddress { return a.remoteAddress < b.remoteAddress }
                return a.remotePort < b.remotePort
            }
        }
    }

    public var visibleProcesses: [ProcessNetworkSummary] {
        guard let snapshot else { return [] }
        let items = snapshot.analytics.topProcesses
        let needle = filterQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !needle.isEmpty else { return items }
        return items.filter { p in
            p.processName.lowercased().contains(needle)
                || (p.pid.map { String($0).contains(needle) } ?? false)
                || p.sampleRemoteAddresses.contains { $0.lowercased().contains(needle) }
        }
    }

    public var visibleInterfaces: [InterfaceThroughput] {
        guard let snapshot else { return [] }
        var items = snapshot.interfaces
        switch interfaceFilter {
        case .allExternal:
            items = items.filter { !$0.interface.isLoopback }
        case .allIncludingLoopback:
            break
        case .specific(let name):
            items = items.filter { $0.interface.name == name }
        }
        let needle = filterQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !needle.isEmpty else { return items }
        return items.filter { item in
            item.interface.name.lowercased().contains(needle)
                || item.interface.displayName.lowercased().contains(needle)
                || item.interface.ipv4Addresses.contains { $0.contains(needle) }
        }
    }

    public var visibleFindingCount: Int {
        if let diag = diagnosticReport {
            return diag.findings.count
        }
        if let wifi = wifiReport {
            return wifi.findings.count
        }
        return 0
    }

    public var activeRowCount: Int {
        switch activeTab {
        case .connections: return visibleConnections.count
        case .processes: return visibleProcesses.count
        case .interfaces: return visibleInterfaces.count
        case .wifiAndHealth: return visibleFindingCount
        }
    }

    public var activeRxRate: Double {
        guard let snapshot else { return 0 }
        switch interfaceFilter {
        case .allExternal:
            return snapshot.externalRxBytesPerSecond
        case .allIncludingLoopback:
            return snapshot.externalRxBytesPerSecond + snapshot.loopbackRxBytesPerSecond
        case .specific(let name):
            return snapshot.interfaces.first(where: { $0.id == name })?.rxBytesPerSecond ?? 0
        }
    }

    public var activeTxRate: Double {
        guard let snapshot else { return 0 }
        switch interfaceFilter {
        case .allExternal:
            return snapshot.externalTxBytesPerSecond
        case .allIncludingLoopback:
            return snapshot.externalTxBytesPerSecond + snapshot.loopbackTxBytesPerSecond
        case .specific(let name):
            return snapshot.interfaces.first(where: { $0.id == name })?.txBytesPerSecond ?? 0
        }
    }

    // MARK: - Navigation & Input Handling

    public mutating func clampCursor(viewportRows: Int) {
        let count = activeRowCount
        if count == 0 {
            cursor = 0
            scrollOffset = 0
            return
        }
        cursor = max(0, min(cursor, count - 1))
        let rows = max(1, viewportRows)
        if cursor < scrollOffset {
            scrollOffset = cursor
        } else if cursor >= scrollOffset + rows {
            scrollOffset = cursor - rows + 1
        }
        let maxOffset = max(0, count - rows)
        scrollOffset = max(0, min(scrollOffset, maxOffset))
    }

    public mutating func cycleInterfaceFilter() {
        let activeNames = (snapshot?.interfaces ?? [])
            .filter { !$0.interface.isLoopback && $0.interface.isUp }
            .map(\.id)
        var modes: [NetworkInterfaceFilterMode] = [.allExternal]
        modes.append(contentsOf: activeNames.map { .specific($0) })
        modes.append(.allIncludingLoopback)

        if let idx = modes.firstIndex(of: interfaceFilter) {
            interfaceFilter = modes[(idx + 1) % modes.count]
        } else {
            interfaceFilter = .allExternal
        }
        cursor = 0
        scrollOffset = 0
        statusMessage = "Interface scope: \(interfaceFilter.label)"
    }

    public mutating func handleKey(_ key: KeyEvent, viewportRows: Int) -> NetworkMonitorAction {
        if isFiltering {
            switch key {
            case .escape, .enter:
                isFiltering = false
                statusMessage = filterQuery.isEmpty ? nil : "Filter: \(filterQuery)"
            case .backspace:
                if !filterQuery.isEmpty {
                    filterQuery.removeLast()
                    cursor = 0
                    scrollOffset = 0
                }
            case .ctrlC:
                isFiltering = false
                filterQuery = ""
            case .char(let ch) where !ch.isNewline:
                filterQuery.append(ch)
                cursor = 0
                scrollOffset = 0
            default:
                break
            }
            clampCursor(viewportRows: viewportRows)
            return .none
        }

        switch key {
        case .ctrlC, .ctrlD, .escape:
            return .quit
        case .char("q"), .char("Q"):
            return .quit
        case .tab:
            activeTab = activeTab.next
            cursor = 0
            scrollOffset = 0
            statusMessage = "View: \(activeTab.title)"
        case .char("1"):
            activeTab = .connections
            cursor = 0; scrollOffset = 0
        case .char("2"):
            activeTab = .processes
            cursor = 0; scrollOffset = 0
        case .char("3"):
            activeTab = .interfaces
            cursor = 0; scrollOffset = 0
        case .char("4"):
            activeTab = .wifiAndHealth
            cursor = 0; scrollOffset = 0
        case .up, .char("k"):
            cursor -= 1
        case .down, .char("j"):
            cursor += 1
        case .pageUp:
            cursor -= max(1, viewportRows - 1)
        case .pageDown:
            cursor += max(1, viewportRows - 1)
        case .home:
            cursor = 0
        case .end:
            cursor = max(0, activeRowCount - 1)
        case .char("/"), .ctrlF:
            isFiltering = true
            statusMessage = nil
        case .char("s"), .char("S"):
            sortOrder = sortOrder.next
            statusMessage = "Sort: \(sortOrder.rawValue)"
        case .char("i"), .char("I"):
            cycleInterfaceFilter()
        case .char("d"), .char("D"):
            resolveHostnames.toggle()
            statusMessage = resolveHostnames ? "Reverse DNS enabled." : "Reverse DNS disabled."
            return .refreshNow
        case .space:
            isPaused.toggle()
            statusMessage = isPaused ? "Paused (Space to resume)." : "Resumed live updates."
        case .char("r"), .char("R"):
            statusMessage = "Refreshing..."
            return .refreshNow
        case .char("p"), .char("P"):
            statusMessage = "Running active diagnostics (gateway / DNS / internet / Wi-Fi)..."
            return .runDiagnostics
        default:
            break
        }

        clampCursor(viewportRows: viewportRows)
        return .none
    }

    private static func stateRank(_ state: NetworkConnection.ConnectionState) -> Int {
        switch state {
        case .established: return 0
        case .synSent, .synReceived: return 1
        case .closeWait: return 2
        case .timeWait, .finWait1, .finWait2, .closing, .lastAck: return 3
        case .listen: return 4
        case .none: return 5
        case .closed: return 6
        case .unknown: return 7
        }
    }
}
