//
//  SurfaceControlView.swift
//  limen
//
//  Attack surface management: exposed ports and running processes with safety guards.
//

import SwiftUI

struct SurfaceControlView: View {
    @ObservedObject var store: LimenDesktopStore
    @State private var mode: Mode = .ports
    @State private var listeningOnly = true
    @State private var searchText = ""
    @State private var procSort: ProcSort = .cpu
    @State private var showAllProcesses = false
    @State private var selectedPortID: String?
    @State private var selectedProcID: Int32?
    @State private var inspectedTrust: BinaryTrustInfo?
    @State private var inspectedSHA256: String?
    @State private var inspectedPortTrust: BinaryTrustInfo?
    @State private var inspectedScanReport: BinaryIOCScanReport?
    @State private var isScanningSelected = false
    @State private var feedback: String?
    @State private var pendingConfirmTitle: String?
    @State private var pendingConfirmMessage: String?
    @State private var pendingConfirmAction: (() async -> Void)?

    enum Mode: String, CaseIterable {
        case ports = "Ports"
        case processes = "Processes"
    }

    enum ProcSort: String, CaseIterable {
        case cpu = "CPU%"
        case memory = "Memory"
        case name = "Name"
        case pid = "PID"
    }

    private var filteredPorts: [DetailedPort] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.detailedPorts.filter { dp in
            if listeningOnly && dp.state != .listening { return false }
            guard !q.isEmpty else { return true }
            return "\(dp.number)".contains(q)
                || (dp.processName?.lowercased().contains(q) ?? false)
                || dp.address.lowercased().contains(q)
                || (dp.serviceName?.lowercased().contains(q) ?? false)
        }
    }

    private var filteredProcesses: [Process] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base = store.processes.filter { p in
            guard !q.isEmpty else { return true }
            return p.name.lowercased().contains(q)
                || "\(p.id)".contains(q)
                || (p.command?.lowercased().contains(q) ?? false)
                || p.user.lowercased().contains(q)
        }
        let sorted: [Process]
        switch procSort {
        case .cpu: sorted = base.sorted { $0.cpuUsage > $1.cpuUsage }
        case .memory: sorted = base.sorted { $0.memoryBytes > $1.memoryBytes }
        case .name: sorted = base.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        case .pid: sorted = base.sorted { $0.id < $1.id }
        }
        if !showAllProcesses && q.isEmpty && sorted.count > 120 {
            return Array(sorted.prefix(120))
        }
        return sorted
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Picker("", selection: $mode) {
                    ForEach(Mode.allCases, id: \.self) { m in
                        Text(m.rawValue).tag(m)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 200)

                if mode == .ports {
                    Toggle("Listening only", isOn: $listeningOnly)
                        .toggleStyle(.checkbox)

                    Spacer()

                    Button(role: .destructive) {
                        pendingConfirmTitle = "Close Non-Critical Ports?"
                        pendingConfirmMessage = "This will safely terminate processes owning non-critical, non-system listening ports."
                        pendingConfirmAction = {
                            feedback = await store.closeAllNonCriticalPorts()
                        }
                    } label: {
                        Label("Close Non-Critical", systemImage: "lock.slash")
                    }
                    .controlSize(.small)
                } else {
                    Picker("Sort", selection: $procSort) {
                        ForEach(ProcSort.allCases, id: \.self) { s in
                            Text(s.rawValue).tag(s)
                        }
                    }
                    .frame(width: 120)

                    Toggle("Show all (\(store.processes.count))", isOn: $showAllProcesses)
                        .toggleStyle(.checkbox)

                    Spacer()
                }

                TextField(mode == .ports ? "Filter port, service, process…" : "Filter name, PID, command…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 220)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.bar)

            Divider()

            if let feedback {
                HStack {
                    Image(systemName: "checkmark.circle")
                    Text(feedback).font(.caption)
                    Spacer()
                    Button("Dismiss") { self.feedback = nil }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                .background(Color.accentColor.opacity(0.1))
            }

            if mode == .ports {
                portsSplitView
            } else {
                processesSplitView
            }
        }
        .onAppear {
            handlePendingNavigation()
        }
        .onChange(of: store.pendingSelectedPid) { _, _ in
            handlePendingNavigation()
        }
        .onChange(of: store.pendingSelectedPort) { _, _ in
            handlePendingNavigation()
        }
        .alert(pendingConfirmTitle ?? "Confirm Action", isPresented: Binding(
            get: { pendingConfirmAction != nil },
            set: { if !$0 { pendingConfirmAction = nil } }
        )) {
            Button("Cancel", role: .cancel) { pendingConfirmAction = nil }
            Button("Proceed", role: .destructive) {
                if let action = pendingConfirmAction {
                    pendingConfirmAction = nil
                    Task { await action() }
                }
            }
        } message: {
            Text(pendingConfirmMessage ?? "")
        }
    }

    private var portsSplitView: some View {
        HSplitView {
            Table(filteredPorts, selection: $selectedPortID) {
                TableColumn("Port") { dp in
                    Text(verbatim: ":\(dp.number)")
                        .font(.system(.caption, design: .monospaced))
                        .fontWeight(.semibold)
                }
                .width(min: 58, ideal: 68, max: 80)

                TableColumn("Proto") { dp in
                    Text(dp.proto.rawValue)
                        .font(.system(.caption, design: .monospaced))
                }
                .width(min: 44, ideal: 50, max: 60)

                TableColumn("Address") { dp in
                    Text(dp.address)
                        .font(.system(.caption, design: .monospaced))
                }
                .width(min: 80, ideal: 110)

                TableColumn("Scope") { dp in
                    if dp.state == .listening {
                        if dp.isLANExposed {
                            StatusPill(text: "LAN", color: .orange)
                        } else if dp.isLoopbackOnly {
                            StatusPill(text: "LOCAL", color: .secondary)
                        } else {
                            StatusPill(text: "BOUND", color: .blue)
                        }
                    } else {
                        Text("-")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .width(min: 56, ideal: 64, max: 76)

                TableColumn("Process") { dp in
                    Text(dp.processName ?? "-")
                        .font(.caption)
                }
                .width(min: 110, ideal: 150)

                TableColumn("PID") { dp in
                    Text(dp.pid.map(String.init) ?? "-")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                .width(min: 52, ideal: 62, max: 75)

                TableColumn("Safety") { dp in
                    StatusPill(text: dp.safetyLevel.label, color: dp.safetyLevel.swiftUIColor)
                }
                .width(min: 92, ideal: 102, max: 118)
            }
            .frame(minWidth: 420)

            Group {
                if let dp = filteredPorts.first(where: { $0.id == selectedPortID }) ?? filteredPorts.first {
                    portInspector(dp)
                } else {
                    ContentUnavailableView("No Ports", systemImage: "lock.shield", description: Text("No matching ports found."))
                }
            }
            .frame(minWidth: 280, maxWidth: 380)
        }
    }

    @ViewBuilder
    private func portInspector(_ dp: DetailedPort) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text(verbatim: ":\(dp.number)")
                        .font(.system(.title2, design: .monospaced))
                        .fontWeight(.bold)
                    StatusPill(text: dp.proto.rawValue, color: .blue)
                    if dp.state == .listening {
                        if dp.isLANExposed {
                            StatusPill(text: "LAN", color: .orange)
                        } else if dp.isLoopbackOnly {
                            StatusPill(text: "LOCAL", color: .secondary)
                        }
                    }
                    StatusPill(text: dp.safetyLevel.label, color: dp.safetyLevel.swiftUIColor)
                    if let trust = inspectedPortTrust, trust.status != .unknown {
                        StatusPill(text: trust.status.rawValue, color: trust.status.swiftUIColor)
                    }
                    Spacer()
                }

                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 6) {
                    GridRow { Text("Address").foregroundStyle(.secondary); Text(dp.address).font(.system(.caption, design: .monospaced)) }
                    GridRow { Text("State").foregroundStyle(.secondary); Text(dp.state.rawValue) }
                    if let svc = dp.serviceName {
                        GridRow { Text("Service").foregroundStyle(.secondary); Text(svc) }
                    }
                    GridRow { Text("Process").foregroundStyle(.secondary); Text(dp.processName ?? "-") }
                    GridRow { Text("PID").foregroundStyle(.secondary); Text(dp.pid.map(String.init) ?? "-").font(.system(.caption, design: .monospaced)) }
                    GridRow { Text("Active Conns").foregroundStyle(.secondary); Text("\(dp.connectionCount)").monospacedDigit() }
                    if !dp.siblingPorts.isEmpty {
                        GridRow {
                            Text("Sibling Ports").foregroundStyle(.secondary)
                            Text(dp.siblingPorts.map { ":\($0)" }.joined(separator: ", "))
                                .font(.system(.caption, design: .monospaced))
                        }
                    }
                    if let cmd = dp.process?.command {
                        GridRow {
                            Text("Command").foregroundStyle(.secondary)
                            Text(cmd).font(.system(.caption2, design: .monospaced)).lineLimit(4)
                        }
                    }
                }
                .font(.caption)

                Divider()

                if dp.state == .listening {
                    Menu {
                        ForEach(FirewallRuleDuration.allCases, id: \.self) { dur in
                            Button("Shield on LAN for \(dur.rawValue)") {
                                store.requestShieldPort(dp.number, proto: dp.proto.rawValue, duration: dur, reason: "Shielded from Ports inspector")
                                feedback = "Prepared LAN shield on :\(dp.number)/\(dp.proto.rawValue)."
                            }
                        }
                    } label: {
                        Label("Shield on LAN (PF)", systemImage: "flame.fill")
                    }
                    .controlSize(.small)
                }

                if dp.safetyLevel == .critical {
                    Label("Critical system port — closing is locked for safety.", systemImage: "lock.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                } else {
                    HStack(spacing: 8) {
                        Button(role: .destructive) {
                            pendingConfirmTitle = "Close Port :\(dp.number)?"
                            pendingConfirmMessage = "Terminate \(dp.processName ?? "process") (PID \(dp.pid ?? 0)) with SIGTERM → SIGKILL escalation?"
                            pendingConfirmAction = {
                                feedback = await store.closePort(dp, forceQuit: false, escalate: true)
                            }
                        } label: {
                            Label("Close Port", systemImage: "xmark.circle")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.small)
                    }
                }
            }
            .padding(16)
        }
        .task(id: dp.id) {
            inspectedPortTrust = nil
            guard let pid = dp.pid, pid > 0 else { return }
            let startTime = dp.process?.startTime
            let info = await Task.detached(priority: .utility) {
                CodeSignatureInspector.inspect(pid: pid, startTime: startTime)
            }.value
            if !Task.isCancelled {
                inspectedPortTrust = info
            }
        }
    }

    private var processesSplitView: some View {
        HSplitView {
            Table(filteredProcesses, selection: $selectedProcID) {
                TableColumn("PID") { p in
                    Text(verbatim: "\(p.id)")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                .width(min: 52, ideal: 62, max: 75)

                TableColumn("Process") { p in
                    Text(p.name).font(.caption).fontWeight(.medium)
                }
                .width(min: 140, ideal: 190)

                TableColumn("User") { p in
                    Text(p.user).font(.caption).foregroundStyle(.secondary)
                }
                .width(min: 60, ideal: 80, max: 100)

                TableColumn("CPU%") { p in
                    Text(LimenCore.formatPercent(p.cpuUsage))
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(p.cpuUsage > 50 ? .orange : .primary)
                }
                .width(min: 58, ideal: 68, max: 80)

                TableColumn("Memory") { p in
                    Text(LimenCore.formatBytes(p.memoryBytes))
                        .font(.system(.caption, design: .monospaced))
                }
                .width(min: 72, ideal: 86, max: 100)

                TableColumn("Safety") { p in
                    let level = ProcessSafety.classify(name: p.name, pid: p.id, userId: p.userId)
                    StatusPill(text: level.label, color: level.swiftUIColor)
                }
                .width(min: 90, ideal: 100, max: 115)
            }
            .frame(minWidth: 440)

            Group {
                if let proc = filteredProcesses.first(where: { $0.id == selectedProcID }) ?? filteredProcesses.first {
                    processInspector(proc)
                } else {
                    ContentUnavailableView("No Processes", systemImage: "cpu", description: Text("No matching processes found."))
                }
            }
            .frame(minWidth: 280, maxWidth: 380)
        }
    }

    @ViewBuilder
    private func processInspector(_ proc: Process) -> some View {
        let safety = ProcessSafety.classify(name: proc.name, pid: proc.id, userId: proc.userId)
        let ancestry = HostSecurityAuditor.processAncestry(for: proc.id, in: store.processes)
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text(proc.name).font(.title3).fontWeight(.semibold).lineLimit(1)
                    Spacer()
                    StatusPill(text: safety.label, color: safety.swiftUIColor)
                }

                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 6) {
                    GridRow { Text("PID / PPID").foregroundStyle(.secondary); Text(verbatim: "\(proc.id) / \(proc.parentId)").font(.system(.caption, design: .monospaced)) }
                    GridRow { Text("User").foregroundStyle(.secondary); Text("\(proc.user) (uid \(proc.userId))") }
                    GridRow { Text("CPU / Threads").foregroundStyle(.secondary); Text("\(LimenCore.formatPercent(proc.cpuUsage)) • \(proc.threadCount) threads").monospacedDigit() }
                    GridRow { Text("Memory").foregroundStyle(.secondary); Text("\(LimenCore.formatBytes(proc.memoryBytes)) (\(LimenCore.formatPercent(proc.memoryPercent)))").monospacedDigit() }
                    GridRow { Text("Uptime").foregroundStyle(.secondary); Text(LimenCore.formatUptime(from: proc.startTime)) }
                    if let path = proc.path {
                        GridRow { Text("Path").foregroundStyle(.secondary); Text(path).font(.system(.caption2, design: .monospaced)).lineLimit(3) }
                    }
                    if let cmd = proc.command {
                        GridRow { Text("Command").foregroundStyle(.secondary); Text(cmd).font(.system(.caption2, design: .monospaced)).lineLimit(5) }
                    }
                }
                .font(.caption)

                Divider()

                if !ancestry.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Process Ancestry")
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(.secondary)

                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 4) {
                                ForEach(Array(ancestry.enumerated()), id: \.element.id) { idx, node in
                                    if idx > 0 {
                                        Text("→")
                                            .font(.caption2)
                                            .foregroundStyle(.tertiary)
                                    }
                                    Button {
                                        if !filteredProcesses.contains(where: { $0.id == node.pid }) {
                                            showAllProcesses = true
                                        }
                                        selectedProcID = node.pid
                                    } label: {
                                        Text(verbatim: "\(node.name) (\(node.pid))")
                                            .font(.system(size: 10, weight: node.pid == proc.id ? .bold : .regular, design: .monospaced))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(
                                                RoundedRectangle(cornerRadius: 4)
                                                    .fill(node.pid == proc.id ? Color.accentColor.opacity(0.2) : Color.primary.opacity(0.06))
                                            )
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }

                    Divider()
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Code Signature & Trust")
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.secondary)

                    if let trust = inspectedTrust {
                        HStack(spacing: 6) {
                            StatusPill(text: trust.status.rawValue, color: trust.status.swiftUIColor)
                            if trust.isHardenedRuntime {
                                StatusPill(text: "HARDENED RUNTIME", color: .green)
                            } else if trust.status != .unknown && trust.status != .unsigned {
                                StatusPill(text: "NO HARDENED RT", color: .orange)
                            }
                        }

                        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                            if let signingId = trust.signingIdentifier {
                                GridRow {
                                    Text("Signing ID").foregroundStyle(.secondary)
                                    Text(signingId)
                                        .font(.system(.caption2, design: .monospaced))
                                        .textSelection(.enabled)
                                        .lineLimit(2)
                                }
                            }
                            if let teamId = trust.teamIdentifier {
                                GridRow {
                                    Text("Team ID").foregroundStyle(.secondary)
                                    Text(teamId)
                                        .font(.system(.caption2, design: .monospaced))
                                        .textSelection(.enabled)
                                }
                            }
                            if let sha = inspectedSHA256 {
                                GridRow {
                                    Text("SHA-256").foregroundStyle(.secondary)
                                    HStack(spacing: 6) {
                                        Text(sha.prefix(16) + "…")
                                            .font(.system(.caption2, design: .monospaced))
                                            .textSelection(.enabled)
                                            .help(sha)
                                        Button("Copy") {
                                            NSPasteboard.general.clearContents()
                                            NSPasteboard.general.setString(sha, forType: .string)
                                        }
                                        .buttonStyle(.borderless)
                                        .font(.caption2)
                                    }
                                }
                            }
                        }
                        .font(.caption)

                        if !trust.riskyEntitlements.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(trust.riskyEntitlements, id: \.self) { risk in
                                    StatusPill(text: risk, color: .orange)
                                }
                            }
                            .padding(.top, 2)
                        }

                        if !trust.entitlements.isEmpty {
                            DisclosureGroup("Entitlements (\(trust.entitlements.count))") {
                                VStack(alignment: .leading, spacing: 2) {
                                    ForEach(trust.entitlements.keys.sorted(), id: \.self) { key in
                                        Text(verbatim: "\(key) = \(trust.entitlements[key] ?? "")")
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .textSelection(.enabled)
                                    }
                                }
                                .padding(.top, 4)
                            }
                            .font(.caption2)
                        }
                    } else {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.mini)
                            Text("Inspecting code signature…")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Divider()

                let isSuspended = store.suspendedProcesses.contains(where: { $0.pid == proc.id })
                if let scan = inspectedScanReport, scan.pid == proc.id {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            StatusPill(text: "IOC RISK \(scan.riskScore)/100", color: scan.riskScore >= 50 ? .red : (scan.riskScore >= 25 ? .orange : .green))
                            Text(String(format: "%.2f ms", scan.scanDurationMs))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        if !scan.matchedSignatures.isEmpty {
                            Text("Matched: \(scan.matchedSignatures.joined(separator: ", "))")
                                .font(.caption2)
                        } else {
                            Text("No suspicious NEON signatures found.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
                }

                if safety == .critical {
                    Label("Critical system process — termination locked.", systemImage: "lock.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                } else {
                    HStack(spacing: 8) {
                        Button {
                            if isSuspended {
                                feedback = store.resumeProcess(pid: proc.id)
                            } else {
                                feedback = store.suspendProcess(pid: proc.id)
                            }
                        } label: {
                            Label(isSuspended ? "Resume" : "Suspend", systemImage: isSuspended ? "play.circle" : "pause.circle")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button {
                            isScanningSelected = true
                            Task {
                                inspectedScanReport = await store.scanProcessBinary(pid: proc.id)
                                isScanningSelected = false
                            }
                        } label: {
                            Label(isScanningSelected ? "Scanning…" : "Scan IOCs", systemImage: "doc.viewfinder")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(isScanningSelected || proc.path == nil)
                    }

                    HStack(spacing: 8) {
                        Button(role: .destructive) {
                            pendingConfirmTitle = "Terminate \(proc.name)?"
                            pendingConfirmMessage = "Send SIGTERM (with automatic SIGKILL escalation if unresponsive) to PID \(proc.id)?"
                            pendingConfirmAction = {
                                feedback = await store.terminateProcess(pid: proc.id, forceQuit: false, escalate: true)
                            }
                        } label: {
                            Label("Terminate", systemImage: "stop.circle")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.small)

                        Button(role: .destructive) {
                            pendingConfirmTitle = "Force Kill \(proc.name)?"
                            pendingConfirmMessage = "Immediately send SIGKILL (-9) to PID \(proc.id)?"
                            pendingConfirmAction = {
                                feedback = await store.terminateProcess(pid: proc.id, forceQuit: true, escalate: false)
                            }
                        } label: {
                            Label("Force Kill", systemImage: "bolt.slash")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .padding(16)
        }
        .task(id: proc.id) {
            inspectedTrust = nil
            inspectedSHA256 = nil
            inspectedScanReport = nil
            let pid = proc.id
            let startTime = proc.startTime
            let execPath = proc.path
            let (info, digest) = await Task.detached(priority: .utility) {
                let trust = CodeSignatureInspector.inspect(pid: pid, startTime: startTime)
                let sha = execPath.flatMap { HostSecurityAuditor.sha256Hex(forFileAtPath: $0) }
                return (trust, sha)
            }.value
            if !Task.isCancelled {
                inspectedTrust = info
                inspectedSHA256 = digest
            }
        }
    }

    private func handlePendingNavigation() {
        if let pid = store.pendingSelectedPid {
            mode = .processes
            searchText = ""
            if !filteredProcesses.contains(where: { $0.id == pid }) {
                showAllProcesses = true
            }
            selectedProcID = pid
            store.pendingSelectedPid = nil
        }
        if let portNum = store.pendingSelectedPort {
            mode = .ports
            searchText = ""
            let match = store.detailedPorts.first(where: { $0.number == portNum && $0.state == .listening })
                ?? store.detailedPorts.first(where: { $0.number == portNum })
            if let match, match.state != .listening {
                listeningOnly = false
            }
            selectedPortID = match?.id
            store.pendingSelectedPort = nil
        }
    }
}
