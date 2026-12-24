//
//  NetworkMonitorTUI.swift
//  LimenCLICore
//
//  Full-screen flicker-free interactive live network monitor TUI for `limen nm` / `limen net monitor`.
//

import Foundation
import LimenCore

public final class NetworkMonitorTUI {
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

    public func run(
        initialState: NetworkMonitorState,
        interval: TimeInterval = 1.5,
        runInitialDiagnostics: Bool = false
    ) async throws {
        var state = initialState
        let refreshInterval = max(0.3, interval)

        try terminal.enterRawModeAndAlternateScreen()
        defer { terminal.restore() }

        if state.snapshot == nil {
            if let first = try? await core.networkAnalyzer.sampleSnapshot(resolveHostnames: state.resolveHostnames) {
                state.snapshot = first
            }
        }
        if runInitialDiagnostics {
            state.isRunningDiagnostics = true
            if let report = try? await core.networkAnalyzer.analyzeNetwork(includeWiFiScan: true) {
                state.diagnosticReport = report
                state.wifiReport = report.wifiReport
                state.statusMessage = "Diagnostics complete: \(report.status) (\(report.healthScore)/100)."
            }
            state.isRunningDiagnostics = false
        } else if state.wifiReport == nil {
            if await core.wifi.isWiFiAvailable() {
                state.wifiReport = await core.wifi.analyzeWiFi(interfaceName: nil, performScan: false)
            }
        }

        var lastSize: TerminalSize?
        var lastFrame: String?
        var lastRefresh = Date()

        while true {
            let size = TerminalController.windowSize()
            // Reserve: header (2), sparklines (3), tab bar + filter (3), table header (2),
            // inspector box (6), status + controls (2) = 18 lines.
            let viewportRows = max(4, size.rows - 18)
            state.clampCursor(viewportRows: viewportRows)

            let resized = (lastSize != size)
            let frame = renderFrame(state: state, size: size, viewportRows: viewportRows, clearAll: resized)
            if frame != lastFrame || resized {
                terminal.writeRaw(frame)
                lastFrame = frame
                lastSize = size
            }

            if let key = terminal.readKey(timeoutMs: 100) {
                if key == .resize {
                    continue
                }
                let action = state.handleKey(key, viewportRows: viewportRows)
                switch action {
                case .none:
                    continue
                case .quit:
                    return
                case .refreshNow:
                    await refreshSnapshot(&state)
                    lastRefresh = Date()
                case .runDiagnostics:
                    state.isRunningDiagnostics = true
                    terminal.writeRaw(renderFrame(state: state, size: size, viewportRows: viewportRows, clearAll: false))
                    do {
                        let report = try await core.networkAnalyzer.analyzeNetwork(includeWiFiScan: true)
                        state.diagnosticReport = report
                        state.wifiReport = report.wifiReport
                        state.statusMessage = "Diagnostics complete: \(report.status) (\(report.healthScore)/100)."
                    } catch {
                        state.statusMessage = "Diagnostics failed: \(error.localizedDescription)"
                    }
                    state.isRunningDiagnostics = false
                    lastRefresh = Date()
                }
                continue
            }

            if !state.isPaused && !state.isFiltering && Date().timeIntervalSince(lastRefresh) >= refreshInterval {
                await refreshSnapshot(&state)
                lastRefresh = Date()
            }
        }
    }

    private func refreshSnapshot(_ state: inout NetworkMonitorState) async {
        do {
            let snap = try await core.networkAnalyzer.sampleSnapshot(resolveHostnames: state.resolveHostnames)
            state.snapshot = snap
        } catch {
            state.statusMessage = "Refresh failed: \(error.localizedDescription)"
        }
    }

    // MARK: - Frame Renderer

    public func renderFrame(state: NetworkMonitorState, size: TerminalSize, viewportRows: Int, clearAll: Bool = false) -> String {
        let cols = size.columns
        var lines: [String] = []
        lines.reserveCapacity(size.rows + 2)

        let snap = state.snapshot
        let route = snap?.route
        let defaultIfaceName = route?.defaultInterface ?? "-"
        let defaultIP = snap?.interfaces.first(where: { $0.id == defaultIfaceName })?.interface.ipv4Addresses.first ?? "-"
        let gateway = route?.defaultGateway ?? "-"

        // 1. Header bar
        let statusBadge = state.isRunningDiagnostics
            ? style.bgYellow(" PROBING... ")
            : (state.isPaused ? style.bgYellow(" PAUSED ") : style.bgGreen(" LIVE "))

        let wifiPill: String
        if let wifi = snap?.wifi, wifi.isAssociated {
            let rssiText = wifi.rssi.map { "\($0) dBm" } ?? "?"
            let bandText = wifi.channel.map { " Ch\($0.number)" } ?? ""
            wifiPill = style.cyan("Wi-Fi \(rssiText)\(bandText)")
        } else if let defaultIface = snap?.interfaces.first(where: { $0.id == defaultIfaceName }), defaultIface.interface.isWireless {
            wifiPill = style.yellow("Wi-Fi (down)")
        } else {
            wifiPill = style.dim("Wired")
        }

        let headerLeft = "\(style.bold(style.cyan("LIMEN NM")))  •  \(defaultIfaceName) (\(defaultIP))  •  GW \(gateway)  •  \(wifiPill)"
        let headerGap = max(1, cols - ANSIStyle.visibleLength(headerLeft) - ANSIStyle.visibleLength(statusBadge))
        let headerLine = headerLeft + String(repeating: " ", count: headerGap) + statusBadge
        lines.append(ANSIStyle.visibleLength(headerLine) > cols ? ANSIStyle.truncate(headerLeft, to: max(1, cols - ANSIStyle.visibleLength(statusBadge) - 1)) + " " + statusBadge : headerLine)
        lines.append(style.dim(String(repeating: "─", count: cols)))

        // 2. Live RX/TX sparkline strip
        let sparkWidth = max(10, min(40, cols - 48))
        let rxHist = snap?.rxHistory ?? []
        let txHist = snap?.txHistory ?? []
        let rxPeak = max(state.activeRxRate, rxHist.max() ?? 0)
        let txPeak = max(state.activeTxRate, txHist.max() ?? 0)
        let rxSpark = style.green(SparklineFormatter.render(rxHist, width: sparkWidth))
        let txSpark = style.cyan(SparklineFormatter.render(txHist, width: sparkWidth))
        let rxRateStr = ANSIStyle.padLeft(LimenCore.formatBytesPerSecond(state.activeRxRate), to: 10)
        let txRateStr = ANSIStyle.padLeft(LimenCore.formatBytesPerSecond(state.activeTxRate), to: 10)
        let rxTotalStr = LimenCore.formatBytes(snap?.totalBytesIn ?? 0)
        let txTotalStr = LimenCore.formatBytes(snap?.totalBytesOut ?? 0)
        let scopeTag = state.interfaceFilter.label

        lines.append("RX \(rxRateStr)  \(rxSpark)  peak \(LimenCore.formatBytesPerSecond(rxPeak))  •  total \(rxTotalStr)")
        lines.append("TX \(txRateStr)  \(txSpark)  peak \(LimenCore.formatBytesPerSecond(txPeak))  •  total \(txTotalStr)")
        lines.append(style.dim(ANSIStyle.truncate("Scope: \(scopeTag)  •  Active sockets: \(snap?.analytics.totalConnections ?? 0)  •  DNS: \(route?.dnsServers.joined(separator: ", ") ?? "-")  •  rDNS: \(state.resolveHostnames ? "ON" : "OFF")", to: cols)))

        // 3. Tab bar & filter line
        let tabParts = NetworkMonitorTab.allCases.map { tab -> String in
            let label = " \(tab.rawValue + 1) \(tab.title) "
            return tab == state.activeTab ? style.bgBlue(label) : style.dim("[\(label.trimmingCharacters(in: .whitespaces))]")
        }
        lines.append(tabParts.joined(separator: "  "))

        let filterPrefix = state.isFiltering ? style.cyan("Filter / ") : style.dim("Filter [/]: ")
        let filterCursor = state.isFiltering ? style.inverse(" ") : ""
        let filterText = state.filterQuery.isEmpty && !state.isFiltering
            ? style.dim("search process, IP, port, state, interface…")
            : state.filterQuery
        lines.append("\(filterPrefix)\(filterText)\(filterCursor)")
        lines.append(style.dim(String(repeating: "─", count: cols)))

        // 4. Main tab content + table header (2 lines header + viewportRows body)
        switch state.activeTab {
        case .connections:
            appendConnectionsTab(state: state, cols: cols, viewportRows: viewportRows, into: &lines)
        case .processes:
            appendProcessesTab(state: state, cols: cols, viewportRows: viewportRows, into: &lines)
        case .interfaces:
            appendInterfacesTab(state: state, cols: cols, viewportRows: viewportRows, into: &lines)
        case .wifiAndHealth:
            appendWiFiAndHealthTab(state: state, cols: cols, viewportRows: viewportRows, into: &lines)
        }

        // 5. Contextual bottom inspector box (4 content lines + 2 borders = 6 lines)
        let innerWidth = max(20, cols - 4)
        lines.append(style.dim("┌─ Inspector " + String(repeating: "─", count: max(0, cols - 14)) + "┐"))
        let inspectorLines = buildInspectorLines(state: state)
        for idx in 0..<4 {
            let content = idx < inspectorLines.count ? inspectorLines[idx] : ""
            let padded = ANSIStyle.padRight(ANSIStyle.truncate(content, to: innerWidth), to: innerWidth)
            lines.append(style.dim("│ ") + padded + style.dim(" │"))
        }
        lines.append(style.dim("└" + String(repeating: "─", count: max(0, cols - 2)) + "┘"))

        // 6. Status & Controls footer (2 lines)
        if let msg = state.statusMessage {
            lines.append(style.yellow(ANSIStyle.truncate(msg, to: cols)))
        } else {
            lines.append("")
        }
        let controls = "1-4/Tab View • ↑↓/jk Move • / Filter • s Sort • i Scope • d rDNS • p Probe • Space Pause • r Refresh • q Quit"
        lines.append(style.dim(ANSIStyle.truncate(controls, to: cols)))

        let prefix = clearAll ? "\u{1B}[H\u{1B}[2J" : "\u{1B}[H"
        return prefix + lines.map { $0 + "\u{1B}[K" }.joined(separator: "\r\n") + "\u{1B}[J"
    }

    // MARK: - Tab Renderers

    private func appendConnectionsTab(state: NetworkMonitorState, cols: Int, viewportRows: Int, into lines: inout [String]) {
        let items = state.visibleConnections
        let header = [
            ANSIStyle.padRight("PROTO", to: 5),
            ANSIStyle.padRight("STATE", to: 11),
            ANSIStyle.padRight("LOCAL", to: 22),
            ANSIStyle.padRight("REMOTE", to: 26),
            ANSIStyle.padLeft("PID", to: 7),
            "PROCESS",
        ].joined(separator: " ")
        lines.append(style.bold(ANSIStyle.truncate(header, to: cols)))
        lines.append(style.dim(String(repeating: "─", count: cols)))

        if items.isEmpty {
            lines.append(style.dim("  No matching connections."))
            padEmptyRows(viewportRows - 1, into: &lines)
            return
        }

        let endIdx = min(items.count, state.scrollOffset + viewportRows)
        for idx in state.scrollOffset..<endIdx {
            let conn = items[idx]
            let isHighlighted = idx == state.cursor
            let remoteStr = conn.remotePort > 0 ? "\(conn.remoteAddress):\(conn.remotePort)" : "-"
            let row = [
                ANSIStyle.padRight(conn.protocol.rawValue, to: 5),
                ANSIStyle.padRight(style.stateLabel(conn.state), to: 11),
                ANSIStyle.padRight(ANSIStyle.truncate(conn.localEndpoint, to: 22), to: 22),
                ANSIStyle.padRight(ANSIStyle.truncate(remoteStr, to: 26), to: 26),
                ANSIStyle.padLeft(conn.pid.map(String.init) ?? "-", to: 7),
                ANSIStyle.truncate(conn.processName ?? "(restricted)", to: max(0, cols - 76)),
            ].joined(separator: " ")
            lines.append(isHighlighted ? style.bgBlue(ANSIStyle.padRight(row, to: cols)) : row)
        }
        padEmptyRows(viewportRows - (endIdx - state.scrollOffset), into: &lines)
    }

    private func appendProcessesTab(state: NetworkMonitorState, cols: Int, viewportRows: Int, into lines: inout [String]) {
        let items = state.visibleProcesses
        let header = [
            ANSIStyle.padLeft("PID", to: 7),
            ANSIStyle.padRight("PROCESS", to: 20),
            ANSIStyle.padLeft("TOTAL", to: 5),
            ANSIStyle.padLeft("ESTAB", to: 5),
            ANSIStyle.padLeft("LISTEN", to: 6),
            ANSIStyle.padLeft("CLWAIT", to: 6),
            ANSIStyle.padLeft("REMOTES", to: 7),
            "SAMPLE PEERS",
        ].joined(separator: " ")
        lines.append(style.bold(ANSIStyle.truncate(header, to: cols)))
        lines.append(style.dim(String(repeating: "─", count: cols)))

        if items.isEmpty {
            lines.append(style.dim("  No processes with active sockets."))
            padEmptyRows(viewportRows - 1, into: &lines)
            return
        }

        let endIdx = min(items.count, state.scrollOffset + viewportRows)
        for idx in state.scrollOffset..<endIdx {
            let p = items[idx]
            let isHighlighted = idx == state.cursor
            let cwStr = p.closeWaitCount > 0 ? style.yellow(ANSIStyle.padLeft("\(p.closeWaitCount)", to: 6)) : ANSIStyle.padLeft("0", to: 6)
            let row = [
                ANSIStyle.padLeft(p.pid.map(String.init) ?? "-", to: 7),
                ANSIStyle.padRight(ANSIStyle.truncate(p.processName, to: 20), to: 20),
                ANSIStyle.padLeft("\(p.totalConnections)", to: 5),
                ANSIStyle.padLeft("\(p.establishedCount)", to: 5),
                ANSIStyle.padLeft("\(p.listeningCount)", to: 6),
                cwStr,
                ANSIStyle.padLeft("\(p.uniqueRemoteHosts)", to: 7),
                ANSIStyle.truncate(p.sampleRemoteAddresses.joined(separator: ", "), to: max(0, cols - 64)),
            ].joined(separator: " ")
            lines.append(isHighlighted ? style.bgBlue(ANSIStyle.padRight(row, to: cols)) : row)
        }
        padEmptyRows(viewportRows - (endIdx - state.scrollOffset), into: &lines)
    }

    private func appendInterfacesTab(state: NetworkMonitorState, cols: Int, viewportRows: Int, into lines: inout [String]) {
        let items = state.visibleInterfaces
        let header = [
            ANSIStyle.padRight("IFACE", to: 10),
            ANSIStyle.padRight("TYPE", to: 15),
            ANSIStyle.padRight("UP", to: 4),
            ANSIStyle.padLeft("RX/s", to: 10),
            ANSIStyle.padLeft("TX/s", to: 10),
            ANSIStyle.padLeft("ERR", to: 6),
            ANSIStyle.padLeft("DROP", to: 6),
            ANSIStyle.padLeft("MTU", to: 5),
            "IPv4",
        ].joined(separator: " ")
        lines.append(style.bold(ANSIStyle.truncate(header, to: cols)))
        lines.append(style.dim(String(repeating: "─", count: cols)))

        if items.isEmpty {
            lines.append(style.dim("  No matching interfaces."))
            padEmptyRows(viewportRows - 1, into: &lines)
            return
        }

        let endIdx = min(items.count, state.scrollOffset + viewportRows)
        for idx in state.scrollOffset..<endIdx {
            let item = items[idx]
            let iface = item.interface
            let isHighlighted = idx == state.cursor
            let errs = iface.errorsIn + iface.errorsOut
            let drops = iface.dropsIn + iface.dropsOut
            let row = [
                ANSIStyle.padRight(ANSIStyle.truncate(iface.name, to: 10), to: 10),
                ANSIStyle.padRight(ANSIStyle.truncate(iface.displayName, to: 15), to: 15),
                iface.isUp ? style.green("UP  ") : style.dim("DOWN"),
                ANSIStyle.padLeft(LimenCore.formatBytesPerSecond(item.rxBytesPerSecond), to: 10),
                ANSIStyle.padLeft(LimenCore.formatBytesPerSecond(item.txBytesPerSecond), to: 10),
                errs > 0 ? style.yellow(ANSIStyle.padLeft("\(errs)", to: 6)) : ANSIStyle.padLeft("0", to: 6),
                drops > 0 ? style.yellow(ANSIStyle.padLeft("\(drops)", to: 6)) : ANSIStyle.padLeft("0", to: 6),
                ANSIStyle.padLeft(iface.mtu > 0 ? "\(iface.mtu)" : "-", to: 5),
                ANSIStyle.truncate(iface.ipv4Addresses.joined(separator: ", "), to: max(0, cols - 75)),
            ].joined(separator: " ")
            lines.append(isHighlighted ? style.bgBlue(ANSIStyle.padRight(row, to: cols)) : row)
        }
        padEmptyRows(viewportRows - (endIdx - state.scrollOffset), into: &lines)
    }

    private func appendWiFiAndHealthTab(state: NetworkMonitorState, cols: Int, viewportRows: Int, into lines: inout [String]) {
        lines.append(style.bold(ANSIStyle.truncate("HEALTH & WI-FI DIAGNOSTICS  (press 'p' to run active probes & Wi-Fi scan)", to: cols)))
        lines.append(style.dim(String(repeating: "─", count: cols)))

        var content: [String] = []
        if let report = state.diagnosticReport {
            let scoreColor = report.healthScore >= 80 ? style.green("\(report.healthScore)/100 (\(report.status))") : (report.healthScore >= 50 ? style.yellow("\(report.healthScore)/100 (\(report.status))") : style.red("\(report.healthScore)/100 (\(report.status))"))
            content.append("Overall Health : \(scoreColor)")
            if let gw = report.gatewayProbe {
                content.append("Gateway Probe  : \(gw.target) [\(gw.method.rawValue)]  avg \(SparklineFormatter.formatMs(gw.avgMs))  jitter \(SparklineFormatter.formatMs(gw.jitterMs))  loss \(String(format: "%.0f%%", gw.packetLossPercent))")
            }
            if let dnsMs = report.dnsLookupMs {
                content.append("DNS Lookup     : \(report.dnsLookupHost) → \(report.dnsResolvedAddress ?? "?") in \(SparklineFormatter.formatMs(dnsMs))")
            }
            if let wan = report.internetProbe {
                content.append("Internet Probe : \(wan.target)\(wan.port.map { ":\($0)" } ?? "") [\(wan.method.rawValue)]  avg \(SparklineFormatter.formatMs(wan.avgMs))  p95 \(SparklineFormatter.formatMs(wan.p95Ms))  loss \(String(format: "%.0f%%", wan.packetLossPercent))")
            }
        } else {
            content.append(style.dim("Active probes not run yet — press 'p' to probe gateway, DNS, internet, and Wi-Fi channels."))
        }

        if let wifi = state.snapshot?.wifi {
            let bar = SparklineFormatter.signalBar(percent: wifi.signalQualityPercent, width: 12, style: style)
            let chStr = wifi.channel?.displayString ?? "-"
            let txStr = wifi.txRateMbps.map { String(format: "%.0f Mbps", $0) } ?? "-"
            content.append("Wi-Fi Link     : \(wifi.displaySSID)  \(bar) \(wifi.rssi.map { "\($0) dBm" } ?? "-")  \(chStr)  Tx \(txStr)")
        } else {
            content.append(style.dim("Wi-Fi          : No wireless interface detected on this host."))
        }

        content.append("")
        let findings = state.diagnosticReport?.findings ?? state.wifiReport?.findings ?? []
        if findings.isEmpty {
            content.append(style.dim("No diagnostic findings recorded yet."))
        } else {
            for (idx, f) in findings.enumerated() {
                let isHighlighted = idx == state.cursor
                let line = "[\(SparklineFormatter.diagnosticSeverityLabel(f.severity, style: style))] \(f.title) — \(f.detail)"
                let truncated = ANSIStyle.truncate(line, to: cols)
                content.append(isHighlighted ? style.bgBlue(ANSIStyle.padRight(truncated, to: cols)) : truncated)
            }
        }

        let visible = content.prefix(viewportRows)
        for line in visible {
            lines.append(ANSIStyle.visibleLength(line) > cols ? ANSIStyle.truncate(line, to: cols) : line)
        }
        padEmptyRows(viewportRows - visible.count, into: &lines)
    }

    private func buildInspectorLines(state: NetworkMonitorState) -> [String] {
        switch state.activeTab {
        case .connections:
            let items = state.visibleConnections
            guard state.cursor >= 0 && state.cursor < items.count else {
                return ["Select a connection to inspect endpoint and owning process details."]
            }
            let c = items[state.cursor]
            return [
                "Socket  : \(c.protocol.rawValue) [\(c.state.rawValue)]  Local \(c.localEndpoint)  →  Remote \(c.remotePort > 0 ? c.remoteEndpoint : "-")",
                "Process : \(c.processName ?? "(restricted)")  •  PID: \(c.pid.map(String.init) ?? "-")",
                "Traffic : In \(LimenCore.formatBytes(c.bytesIn))  •  Out \(LimenCore.formatBytes(c.bytesOut))",
                "Sort    : \(state.sortOrder.rawValue) (press 's' to cycle, '/' to filter, 'd' to toggle reverse DNS)",
            ]
        case .processes:
            let items = state.visibleProcesses
            guard state.cursor >= 0 && state.cursor < items.count else {
                return ["Select a process to inspect its connection breakdown and peer hosts."]
            }
            let p = items[state.cursor]
            return [
                "Process : \(p.processName)  •  PID: \(p.pid.map(String.init) ?? "-")",
                "Sockets : \(p.totalConnections) total  •  \(p.establishedCount) established  •  \(p.listeningCount) listening  •  \(p.closeWaitCount) CLOSE_WAIT",
                "Peers   : \(p.uniqueRemoteHosts) unique remote IP(s)",
                "Sample  : \(p.sampleRemoteAddresses.isEmpty ? "-" : p.sampleRemoteAddresses.joined(separator: ", "))",
            ]
        case .interfaces:
            let items = state.visibleInterfaces
            guard state.cursor >= 0 && state.cursor < items.count else {
                return ["Select an interface to inspect MAC, MTU, packets, errors, and drops."]
            }
            let item = items[state.cursor]
            let iface = item.interface
            return [
                "Iface   : \(iface.name) (\(iface.displayName))  •  MAC: \(iface.macAddress ?? "-")  •  MTU: \(iface.mtu)  •  Wireless: \(iface.isWireless ? "Yes" : "No")",
                "IPv4    : \(iface.ipv4Addresses.isEmpty ? "-" : iface.ipv4Addresses.joined(separator: ", "))",
                "IPv6    : \(iface.ipv6Addresses.isEmpty ? "-" : iface.ipv6Addresses.joined(separator: ", "))",
                "Counters: RX \(LimenCore.formatBytes(iface.bytesIn)) (\(iface.packetsIn) pkts, \(iface.errorsIn) err, \(iface.dropsIn) drop)  •  TX \(LimenCore.formatBytes(iface.bytesOut)) (\(iface.packetsOut) pkts, \(iface.errorsOut) err, \(iface.dropsOut) drop)",
            ]
        case .wifiAndHealth:
            let findings = state.diagnosticReport?.findings ?? state.wifiReport?.findings ?? []
            if state.cursor >= 0 && state.cursor < findings.count {
                let f = findings[state.cursor]
                return [
                    "Finding : [\(f.severity.rawValue)] \(f.title) (\(f.domain.rawValue))",
                    "Detail  : \(f.detail)",
                    "Action  : \(f.recommendation ?? "No action needed.")",
                    "Tip     : Run `limen net analyze` or `limen wifi analyze` for full printable report / JSON.",
                ]
            }
            return [
                "Diagnostics: Press 'p' to run gateway, DNS, internet, and Wi-Fi channel probes.",
                "CLI Tools  : `limen wifi analyze`, `limen net analyze`, `limen net ping <host>`.",
            ]
        }
    }

    private func padEmptyRows(_ count: Int, into lines: inout [String]) {
        guard count > 0 else { return }
        for _ in 0..<count {
            lines.append("")
        }
    }
}
