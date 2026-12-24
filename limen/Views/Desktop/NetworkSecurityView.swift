//
//  NetworkSecurityView.swift
//  limen
//
//  Live connections with reverse DNS, interface counters, Network Doctor, and latency prober.
//

import SwiftUI

struct NetworkSecurityView: View {
    @ObservedObject var store: LimenDesktopStore
    @State private var subTab: SubTab = .connections
    @State private var searchText = ""
    @State private var stateFilter: StateFilter = .all
    @State private var resolveDNS = false
    @State private var selectedConnectionID: String?
    @State private var inspectedTrust: BinaryTrustInfo?
    @State private var actionFeedback: String?
    @State private var probeHost = "1.1.1.1"
    @State private var probePortText = "443"
    @State private var probeCount = 5

    enum SubTab: String, CaseIterable {
        case connections = "Connections"
        case interfaces = "Interfaces"
        case diagnostics = "Diagnostics & Ping"
    }

    enum StateFilter: String, CaseIterable {
        case all = "All"
        case established = "Established"
        case listen = "Listening"
    }

    private var filteredConnections: [DesktopConnectionRow] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.connectionRows.filter { conn in
            switch stateFilter {
            case .all: break
            case .established: if conn.state != .established { return false }
            case .listen: if conn.state != .listen { return false }
            }
            guard !q.isEmpty else { return true }
            return conn.localAddress.lowercased().contains(q)
                || conn.remoteAddress.lowercased().contains(q)
                || (conn.processName?.lowercased().contains(q) ?? false)
                || "\(conn.localPort)".contains(q)
                || "\(conn.remotePort)".contains(q)
                || (store.resolvedHostnames[conn.remoteAddress]?.lowercased().contains(q) ?? false)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Picker("", selection: $subTab) {
                    ForEach(SubTab.allCases, id: \.self) { t in
                        Text(t.rawValue).tag(t)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 340)

                Spacer()

                if subTab == .connections {
                    Picker("State", selection: $stateFilter) {
                        ForEach(StateFilter.allCases, id: \.self) { sf in
                            Text(sf.rawValue).tag(sf)
                        }
                    }
                    .frame(width: 120)

                    Toggle("Reverse DNS", isOn: $resolveDNS)
                        .toggleStyle(.checkbox)
                        .onChange(of: resolveDNS) { _, enabled in
                            if enabled { store.resolveHostnames(for: filteredConnections) }
                        }

                    TextField("Filter IP, port, process…", text: $searchText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 200)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.bar)

            Divider()

            switch subTab {
            case .connections:
                connectionsTable
            case .interfaces:
                interfacesList
            case .diagnostics:
                diagnosticsView
            }
        }
        .onChange(of: store.connectionRows.count) { _, _ in
            if resolveDNS { store.resolveHostnames(for: filteredConnections) }
        }
    }

    private var connectionsTable: some View {
        VStack(spacing: 0) {
            if let actionFeedback {
                HStack {
                    Image(systemName: "info.circle")
                    Text(actionFeedback).font(.caption)
                    Spacer()
                    Button("Dismiss") { self.actionFeedback = nil }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                .background(Color.accentColor.opacity(0.1))
            }

            HSplitView {
                Table(filteredConnections, selection: $selectedConnectionID) {
                    TableColumn("Proto") { conn in
                        Text(conn.proto.rawValue)
                            .font(.system(.caption, design: .monospaced))
                    }
                    .width(min: 44, ideal: 52, max: 60)

                    TableColumn("Local Endpoint") { conn in
                        Text(verbatim: "\(conn.localAddress):\(conn.localPort)")
                            .font(.system(.caption, design: .monospaced))
                    }
                    .width(min: 130, ideal: 165)

                    TableColumn("Remote Endpoint") { conn in
                        let host = resolveDNS ? store.resolvedHostnames[conn.remoteAddress] : nil
                        VStack(alignment: .leading, spacing: 1) {
                            Text(verbatim: conn.remotePort > 0 ? "\(conn.remoteAddress):\(conn.remotePort)" : conn.remoteAddress)
                                .font(.system(.caption, design: .monospaced))
                            if let host {
                                Text(host)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .width(min: 150, ideal: 205)

                    TableColumn("State") { conn in
                        StatusPill(
                            text: conn.state.rawValue,
                            color: conn.state == .established ? .green : (conn.state == .listen ? .blue : .secondary)
                        )
                    }
                    .width(min: 86, ideal: 96, max: 115)

                    TableColumn("PID") { conn in
                        Text(conn.pid.map(String.init) ?? "-")
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .width(min: 52, ideal: 62, max: 76)

                    TableColumn("Process") { conn in
                        HStack(spacing: 4) {
                            Text(conn.processName ?? "-")
                                .font(.caption)
                                .lineLimit(1)
                            if store.threatIntelHits.contains(where: { $0.relatedAddress == conn.remoteAddress }) {
                                StatusPill(text: "INTEL HIT", color: .red)
                            } else if store.networkThreats.contains(where: { $0.kind == .c2Beaconing && $0.relatedAddress == conn.remoteAddress }) {
                                StatusPill(text: "BEACONING", color: .orange)
                            }
                        }
                    }
                }
                .frame(minWidth: 480)

                Group {
                    if let row = filteredConnections.first(where: { $0.id == selectedConnectionID }) ?? filteredConnections.first {
                        connectionInspector(row)
                    } else {
                        ContentUnavailableView("No Connections", systemImage: "network", description: Text("No sockets match the current filter."))
                    }
                }
                .frame(minWidth: 260, maxWidth: 340)
            }
        }
    }

    @ViewBuilder
    private func connectionInspector(_ row: DesktopConnectionRow) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    StatusPill(text: row.proto.rawValue, color: .indigo)
                    StatusPill(
                        text: row.state.rawValue,
                        color: row.state == .established ? .green : (row.state == .listen ? .blue : .secondary)
                    )
                    if store.threatIntelHits.contains(where: { $0.relatedAddress == row.remoteAddress }) {
                        StatusPill(text: "INTEL HIT", color: .red)
                    } else if store.networkThreats.contains(where: { $0.kind == .c2Beaconing && $0.relatedAddress == row.remoteAddress }) {
                        StatusPill(text: "BEACONING", color: .orange)
                    }
                    Spacer()
                }

                Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 6) {
                    GridRow {
                        Text("Local").foregroundStyle(.secondary)
                        Text(verbatim: "\(row.localAddress):\(row.localPort)")
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    GridRow {
                        Text("Remote").foregroundStyle(.secondary)
                        Text(verbatim: row.remotePort > 0 ? "\(row.remoteAddress):\(row.remotePort)" : row.remoteAddress)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    if let host = store.resolvedHostnames[row.remoteAddress] {
                        GridRow {
                            Text("Hostname").foregroundStyle(.secondary)
                            Text(host).font(.caption).textSelection(.enabled)
                        }
                    }
                    GridRow {
                        Text("Process").foregroundStyle(.secondary)
                        Text(row.processName ?? "-").fontWeight(.medium)
                    }
                    GridRow {
                        Text("PID").foregroundStyle(.secondary)
                        Text(row.pid.map(String.init) ?? "-").font(.system(.caption, design: .monospaced))
                    }
                }
                .font(.caption)

                if let pid = row.pid {
                    let isExternal = !row.remoteAddress.isEmpty && row.remoteAddress != "*" && row.remoteAddress != "0.0.0.0" && row.remoteAddress != "::" && row.remoteAddress != "127.0.0.1" && row.remoteAddress != "::1"
                    if isExternal {
                        Divider()
                        Menu {
                            ForEach(FirewallRuleDuration.allCases, id: \.self) { dur in
                                Button("Block for \(dur.rawValue)") {
                                    store.requestBlockIP(row.remoteAddress, duration: dur, reason: "Blocked from connection inspector (\(row.processName ?? "PID \(pid)"))")
                                    actionFeedback = "Prepared PF block for \(row.remoteAddress) (\(dur.rawValue))."
                                }
                            }
                        } label: {
                            Label("Block Remote IP (PF)", systemImage: "flame.fill")
                        }
                        .controlSize(.small)
                    }

                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Binary Trust")
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(.secondary)
                        if let trust = inspectedTrust {
                            HStack(spacing: 6) {
                                StatusPill(text: trust.status.rawValue, color: trust.status.swiftUIColor)
                                if trust.isHardenedRuntime {
                                    StatusPill(text: "HARDENED", color: .green)
                                }
                            }
                            if let signingId = trust.signingIdentifier {
                                Text(signingId)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                                    .lineLimit(2)
                            }
                        } else {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.mini)
                                Text("Verifying code signature…")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    let uid = store.processes.first(where: { $0.id == pid })?.userId ?? getuid()
                    let safety = ProcessSafety.classify(name: row.processName ?? "", pid: pid, userId: uid)
                    Divider()
                    HStack(spacing: 8) {
                        Button {
                            store.navigateToProcess(pid: pid)
                        } label: {
                            Label("Inspect Process", systemImage: "cpu")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        if safety != .critical {
                            Button(role: .destructive) {
                                Task {
                                    actionFeedback = await store.terminateProcess(pid: pid, forceQuit: false, escalate: true)
                                }
                            } label: {
                                Label {
                                    Text(verbatim: "Terminate PID \(pid)")
                                } icon: {
                                    Image(systemName: "xmark.octagon")
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .controlSize(.small)
                        }
                    }
                    if safety == .critical {
                        Label("Critical system process — termination locked.", systemImage: "lock.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            }
            .padding(16)
        }
        .task(id: row.pid) {
            inspectedTrust = nil
            guard let pid = row.pid else { return }
            let startTime = store.processes.first(where: { $0.id == pid })?.startTime
            let info = await Task.detached(priority: .utility) {
                CodeSignatureInspector.inspect(pid: pid, startTime: startTime)
            }.value
            if !Task.isCancelled {
                inspectedTrust = info
            }
        }
    }

    private var interfacesList: some View {
        Table(store.interfaces) {
            TableColumn("Name") { iface in
                Text(iface.name)
                    .font(.system(.caption, design: .monospaced))
                    .fontWeight(.semibold)
            }
            .width(min: 70, ideal: 80, max: 100)

            TableColumn("Type") { iface in
                Text(iface.displayName)
                    .font(.caption)
            }
            .width(min: 100, ideal: 130)

            TableColumn("Status") { iface in
                StatusPill(text: iface.isUp ? "UP" : "DOWN", color: iface.isUp ? .green : .secondary)
            }
            .width(min: 55, ideal: 65, max: 80)

            TableColumn("IPv4") { iface in
                Text(iface.ipv4Addresses.joined(separator: ", "))
                    .font(.system(.caption, design: .monospaced))
            }
            .width(min: 110, ideal: 140)

            TableColumn("MTU") { iface in
                Text("\(iface.mtu)")
                    .font(.system(.caption, design: .monospaced))
            }
            .width(min: 50, ideal: 60, max: 70)

            TableColumn("RX/s") { iface in
                let rx = store.interfaceRates[iface.name]?.rx ?? 0
                Text(LimenCore.formatBytesPerSecond(rx))
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(rx > 0 ? .cyan : .secondary)
            }
            .width(min: 75, ideal: 90)

            TableColumn("TX/s") { iface in
                let tx = store.interfaceRates[iface.name]?.tx ?? 0
                Text(LimenCore.formatBytesPerSecond(tx))
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(tx > 0 ? .indigo : .secondary)
            }
            .width(min: 75, ideal: 90)

            TableColumn("RX") { iface in
                Text(LimenCore.formatBytes(iface.bytesIn))
                    .font(.system(.caption, design: .monospaced))
            }
            .width(min: 75, ideal: 90)

            TableColumn("TX") { iface in
                Text(LimenCore.formatBytes(iface.bytesOut))
                    .font(.system(.caption, design: .monospaced))
            }
            .width(min: 75, ideal: 90)

            TableColumn("Err / Drop") { iface in
                let errs = iface.errorsIn + iface.errorsOut
                let drops = iface.dropsIn + iface.dropsOut
                Text("\(errs) / \(drops)")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle((errs + drops) > 0 ? .orange : .secondary)
            }
            .width(min: 70, ideal: 85)
        }
    }

    private var diagnosticsView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Network Doctor card
                SectionCard(
                    title: "Network Doctor",
                    subtitle: "Route, DNS, Gateway RTT, WAN RTT/Jitter/Loss & Socket Health"
                ) {
                    HStack {
                        Button {
                            Task { await store.runNetworkDiagnostics() }
                        } label: {
                            Label(
                                store.isRunningNetworkDiag ? "Running Diagnostics…" : "Run Full Analysis",
                                systemImage: "stethoscope"
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.isRunningNetworkDiag)

                        if store.isRunningNetworkDiag {
                            ProgressView().controlSize(.small)
                        }

                        Spacer()

                        if let report = store.networkReport {
                            StatusPill(
                                text: "HEALTH \(report.healthScore)/100",
                                color: report.healthScore >= 85 ? .green : (report.healthScore >= 60 ? .orange : .red)
                            )
                        }
                    }

                    if let report = store.networkReport {
                        Divider()
                        Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 8) {
                            GridRow {
                                Text("Default Route").foregroundStyle(.secondary)
                                Text("\(report.route.defaultInterface ?? "-") via \(report.route.defaultGateway ?? "-")")
                                    .font(.system(.caption, design: .monospaced))
                            }
                            GridRow {
                                Text("DNS Servers").foregroundStyle(.secondary)
                                Text(report.route.dnsServers.isEmpty ? "-" : report.route.dnsServers.joined(separator: ", "))
                                    .font(.system(.caption, design: .monospaced))
                            }
                            if let gw = report.gatewayProbe {
                                GridRow {
                                    Text("Gateway Probe").foregroundStyle(.secondary)
                                    Text(formatProbeSummary(gw))
                                        .font(.system(.caption, design: .monospaced))
                                }
                            }
                            if let wan = report.internetProbe {
                                GridRow {
                                    Text("WAN Probe").foregroundStyle(.secondary)
                                    Text(formatProbeSummary(wan))
                                        .font(.system(.caption, design: .monospaced))
                                }
                            }
                        }
                        .font(.caption)

                        if !report.findings.isEmpty {
                            Divider()
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(Array(report.findings.enumerated()), id: \.offset) { _, f in
                                    HStack(alignment: .top, spacing: 8) {
                                        StatusPill(
                                            text: f.severity.rawValue.uppercased(),
                                            color: f.severity == .critical ? .red : (f.severity == .warning ? .orange : (f.severity == .ok ? .green : .blue))
                                        )
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(f.title).font(.caption).fontWeight(.medium)
                                            Text(f.detail).font(.caption2).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Active Host Prober (ICMP / TCP)
                SectionCard(title: "Latency & Reachability Probe", subtitle: "ICMP ping or non-blocking TCP connect RTT") {
                    HStack(spacing: 10) {
                        TextField("Host or IP", text: $probeHost)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 180)
                        TextField("TCP Port (blank = ICMP)", text: $probePortText)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 150)
                        Stepper("Samples: \(probeCount)", value: $probeCount, in: 1...20)
                            .frame(width: 130)
                        Button {
                            let port = UInt16(probePortText.trimmingCharacters(in: .whitespaces))
                            Task { await store.runProbe(host: probeHost, port: port, count: probeCount) }
                        } label: {
                            Label(store.isRunningProbe ? "Probing…" : "Probe", systemImage: "dot.radiowaves.left.and.right")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.isRunningProbe)
                    }

                    if let res = store.probeResult {
                        Divider()
                        HStack(spacing: 20) {
                            probeStat("Target", "\(res.target)\(res.port.map { ":\($0)" } ?? "") (\(res.method.rawValue.uppercased()))")
                            probeStat("Loss", String(format: "%.1f%% (%d/%d)", res.packetLossPercent, res.received, res.transmitted))
                            probeStat("Avg / Min", "\(fmtMs(res.avgMs)) / \(fmtMs(res.minMs))")
                            probeStat("p95 / Max", "\(fmtMs(res.p95Ms)) / \(fmtMs(res.maxMs))")
                            probeStat("Jitter", fmtMs(res.jitterMs))
                        }
                    }
                }
            }
            .padding(20)
        }
    }

    private func probeStat(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            Text(value).font(.system(.caption, design: .monospaced)).fontWeight(.medium)
        }
    }

    private func fmtMs(_ v: Double?) -> String {
        guard let v else { return "-" }
        return String(format: "%.1f ms", v)
    }

    private func formatProbeSummary(_ p: LatencyProbeResult) -> String {
        "avg \(fmtMs(p.avgMs)) • p95 \(fmtMs(p.p95Ms)) • jitter \(fmtMs(p.jitterMs)) • loss \(String(format: "%.0f%%", p.packetLossPercent))"
    }
}
