//
//  AgentSandboxesView.swift
//  limen
//
//  Native Apple Container (https://github.com/apple/container) workbench (⌘0)
//  for creating, configuring, inspecting, exec-tracing, and PF-quarantining
//  isolated AI agent sandboxes.
//

import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct AgentSandboxesView: View {
    @ObservedObject var store: LimenDesktopStore
    @ObservedObject var packetStore: PacketAnalyzerStore

    @State private var subTab: SubTab = .fleet
    @State private var searchText = ""
    @State private var selectedSandboxID: String?
    @State private var execCommand = "uname -a && id"
    @State private var execResult: SandboxExecResult?
    @State private var execError: String?
    @State private var logsText = ""
    @State private var showBootLog = false
    @State private var actionFeedback: String?

    // Creator Form State
    @State private var draftPreset: SandboxSecurityPreset = .workspaceRO
    @State private var draftName: String = AgentSandboxesView.generateName()
    @State private var draftImage: String = "alpine:latest"
    @State private var draftAgentId: String = "agent"
    @State private var draftSessionId: String = ""
    @State private var draftPurpose: String = ""
    @State private var draftCPUs: Int = 2
    @State private var draftMemoryMB: Int = 2048
    @State private var draftReadOnlyRootFS: Bool = true
    @State private var draftTmpfsEnabled: Bool = true
    @State private var draftNetworkMode: SandboxNetworkMode = .internalOnly
    @State private var draftCustomNetwork: String = ""
    @State private var draftDisableDNS: Bool = true
    @State private var draftDNSServer: String = "1.1.1.1"
    @State private var draftDropAllCaps: Bool = true
    @State private var draftDropRiskyCaps: Bool = true
    @State private var draftInitProcess: Bool = true
    @State private var draftRosetta: Bool = false
    @State private var draftForwardSSH: Bool = false
    @State private var draftAutoRemove: Bool = false
    @State private var draftWorkdir: String = "/workspace"
    @State private var draftMounts: [SandboxMount] = []
    @State private var draftHostPort: String = ""
    @State private var draftContainerPort: String = ""
    @State private var draftEnvLines: String = ""
    @State private var draftError: String?

    // Trace Ledger Filter State
    @State private var traceSearch = ""
    @State private var traceTypeFilter: SandboxTraceEventType? = nil

    enum SubTab: String, CaseIterable {
        case fleet = "Fleet & Inspector"
        case create = "Create Sandbox"
        case traces = "Trace Ledger"
    }

    private static let quickImages = ["alpine:latest", "ubuntu:24.04", "python:3.12-slim", "node:22-slim"]
    private static let memoryChoices = [512, 1024, 2048, 4096, 8192, 16384]

    private static func generateName() -> String {
        let suffix = Int(Date().timeIntervalSince1970) % 100_000
        return "agent-sbx-\(suffix)"
    }

    private var filteredSandboxes: [AgentSandboxInstance] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return store.sandboxes }
        return store.sandboxes.filter { s in
            s.id.lowercased().contains(q)
                || s.image.lowercased().contains(q)
                || (s.agentId?.lowercased().contains(q) ?? false)
                || (s.preset?.lowercased().contains(q) ?? false)
                || (s.ipAddress?.lowercased().contains(q) ?? false)
        }
    }

    private var selectedSandbox: AgentSandboxInstance? {
        if let id = selectedSandboxID, let match = store.sandboxes.first(where: { $0.id == id }) {
            return match
        }
        return filteredSandboxes.first
    }

    private var filteredTraces: [SandboxTraceEvent] {
        let q = traceSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.sandboxTraces.filter { ev in
            if let traceTypeFilter, ev.eventType != traceTypeFilter { return false }
            guard !q.isEmpty else { return true }
            return ev.sandboxName.lowercased().contains(q)
                || ev.summary.lowercased().contains(q)
                || (ev.agentId?.lowercased().contains(q) ?? false)
                || (ev.command?.lowercased().contains(q) ?? false)
        }
    }

    private var draftConfig: AgentSandboxConfig {
        var cfg = AgentSandboxConfig(
            name: draftName.trimmingCharacters(in: .whitespacesAndNewlines),
            image: draftImage.trimmingCharacters(in: .whitespacesAndNewlines),
            preset: draftPreset,
            agentId: draftAgentId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "agent" : draftAgentId.trimmingCharacters(in: .whitespacesAndNewlines),
            sessionId: draftSessionId.trimmingCharacters(in: .whitespacesAndNewlines),
            purpose: draftPurpose.trimmingCharacters(in: .whitespacesAndNewlines),
            cpus: draftCPUs,
            memoryMB: draftMemoryMB,
            readOnlyRootFS: draftReadOnlyRootFS,
            tmpfsPaths: draftTmpfsEnabled ? (draftReadOnlyRootFS ? ["/tmp", "/run"] : ["/tmp"]) : [],
            mounts: draftMounts,
            networkMode: draftNetworkMode,
            customNetworkName: draftCustomNetwork,
            disableDNS: draftDisableDNS,
            dnsServers: (!draftDisableDNS && !draftDNSServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                ? [draftDNSServer.trimmingCharacters(in: .whitespacesAndNewlines)]
                : [],
            publishedPorts: parsedDraftPorts(),
            dropCapabilities: draftDropAllCaps ? ["ALL"] : (draftDropRiskyCaps ? ["CAP_NET_RAW", "CAP_SYS_ADMIN"] : []),
            environment: parsedDraftEnv(),
            workdir: draftWorkdir,
            initProcess: draftInitProcess,
            rosetta: draftRosetta,
            forwardSSHAgent: draftForwardSSH,
            autoRemove: draftAutoRemove
        )
        if cfg.workdir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            cfg.workdir = draftMounts.first?.containerPath ?? "/"
        }
        return cfg
    }

    private func parsedDraftPorts() -> [SandboxPortPublish] {
        guard let hp = UInt16(draftHostPort.trimmingCharacters(in: .whitespaces)),
              let cp = UInt16(draftContainerPort.trimmingCharacters(in: .whitespaces)),
              hp > 0, cp > 0 else {
            return []
        }
        return [SandboxPortPublish(hostAddress: "127.0.0.1", hostPort: hp, containerPort: cp, proto: "tcp")]
    }

    private func parsedDraftEnv() -> [String: String] {
        var map: [String: String] = [:]
        for line in draftEnvLines.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#"), let eq = trimmed.firstIndex(of: "=") else { continue }
            let key = String(trimmed[..<eq]).trimmingCharacters(in: .whitespaces)
            let val = String(trimmed[trimmed.index(after: eq)...])
            if !key.isEmpty { map[key] = val }
        }
        return map
    }

    private var draftValidationError: String? {
        switch AppleContainerService.validateConfig(draftConfig) {
        case .success: return nil
        case .failure(let err): return err.localizedDescription
        }
    }

    private var draftPreviewCommand: String {
        guard let args = try? AppleContainerService.buildContainerArguments(for: draftConfig, startImmediately: true) else {
            return "# Fix policy validation errors above to preview the generated `container run` command."
        }
        return AppleContainerService.renderShellPreview(
            binaryPath: store.containerRuntimeState.binaryPath ?? "container",
            arguments: args
        )
    }

    private var runtimeTint: Color {
        switch store.containerRuntimeState.status {
        case .ready: return .green
        case .serviceStopped: return .orange
        case .notInstalled: return .red
        case .unsupportedPlatform: return .secondary
        }
    }

    private var runtimeLabel: String {
        switch store.containerRuntimeState.status {
        case .ready: return "READY"
        case .serviceStopped: return "STOPPED"
        case .notInstalled: return "MISSING"
        case .unsupportedPlatform: return "UNSUPPORTED"
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            topBar
            Divider()
            kpiStrip
            Divider()

            if let actionFeedback {
                HStack(spacing: 8) {
                    Image(systemName: "info.circle.fill").foregroundStyle(Color.accentColor)
                    Text(actionFeedback).font(.caption)
                    Spacer()
                    Button("Dismiss") { self.actionFeedback = nil }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                .background(Color.accentColor.opacity(0.08))
            }

            if !store.containerRuntimeState.isReady && subTab == .fleet {
                runtimeBanner
                Divider()
            }

            Group {
                switch subTab {
                case .fleet:
                    fleetTab
                case .create:
                    createTab
                case .traces:
                    tracesTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .task {
            await store.refreshSandboxes()
            applyPreset(.workspaceRO)
        }
    }

    // MARK: - Top Bar & KPI Strip

    private var topBar: some View {
        HStack(spacing: 12) {
            Picker("View", selection: $subTab) {
                ForEach(SubTab.allCases, id: \.self) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 390)

            StatusPill(text: runtimeLabel, color: runtimeTint)

            Spacer()

            if store.containerRuntimeState.status == .serviceStopped {
                Button {
                    Task { actionFeedback = await store.startContainerService() }
                } label: {
                    Label("Start Service", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(store.isPerformingSandboxAction)
            } else if store.containerRuntimeState.status == .ready {
                Button {
                    Task { actionFeedback = await store.stopContainerService() }
                } label: {
                    Label("Stop Service", systemImage: "stop.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isPerformingSandboxAction)
            }

            Button {
                exportAuditJSON()
            } label: {
                Label("Export Audit", systemImage: "square.and.arrow.up")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button {
                Task { await store.refreshSandboxes() }
            } label: {
                if store.isRefreshingSandboxes {
                    ProgressView().controlSize(.mini)
                } else {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(store.isRefreshingSandboxes)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var kpiStrip: some View {
        HStack(spacing: 12) {
            MetricCard(
                title: "Runtime",
                value: runtimeLabel,
                subtitle: store.containerRuntimeState.version ?? "apple/container",
                systemImage: "cube.transparent",
                tint: runtimeTint
            )
            MetricCard(
                title: "Active Sandboxes",
                value: "\(store.runningSandboxCount)",
                subtitle: "\(store.sandboxes.count) total VM(s)",
                systemImage: "play.circle.fill",
                tint: store.runningSandboxCount > 0 ? .green : .secondary
            )
            MetricCard(
                title: "Managed Agent VMs",
                value: "\(store.sandboxes.filter(\.isLimenManaged).count)",
                subtitle: "Policy-labeled & hashed",
                systemImage: "checkmark.shield",
                tint: .blue
            )
            MetricCard(
                title: "Traced Actions",
                value: "\(store.sandboxTraces.count)",
                subtitle: "NDJSON audit ledger",
                systemImage: "list.bullet.rectangle.portrait",
                tint: .purple
            )
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private var runtimeBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: store.containerRuntimeState.status == .notInstalled ? "exclamationmark.triangle.fill" : "bolt.slash.circle")
                .foregroundStyle(runtimeTint)
            VStack(alignment: .leading, spacing: 2) {
                Text(store.containerRuntimeState.detail)
                    .font(.caption)
                    .fontWeight(.medium)
                if let hint = store.containerRuntimeState.installHint {
                    Text(hint)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            Spacer()
            Button("New Sandbox Config") { subTab = .create }
                .buttonStyle(.bordered)
                .controlSize(.small)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(runtimeTint.opacity(0.08))
    }

    // MARK: - Sub-tab 1: Fleet & Inspector

    private var fleetTab: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack {
                    TextField("Search sandboxes…", text: $searchText)
                        .textFieldStyle(.roundedBorder)
                }
                .padding(10)
                Divider()

                if filteredSandboxes.isEmpty {
                    ContentUnavailableView(
                        "No Sandboxes",
                        systemImage: "cube.transparent",
                        description: Text(store.containerRuntimeState.isReady
                                          ? "Create a policy-validated agent sandbox VM to run untrusted code or tools safely."
                                          : "Start the Apple Container service to list or launch sandbox VMs.")
                    )
                } else {
                    List(filteredSandboxes, selection: $selectedSandboxID) { s in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(s.isRunning ? Color.green : Color.secondary)
                                    .frame(width: 7, height: 7)
                                Text(s.id)
                                    .font(.subheadline)
                                    .fontWeight(.semibold)
                                    .lineLimit(1)
                                Spacer()
                                if s.isLimenManaged {
                                    StatusPill(text: "MANAGED", color: .blue)
                                }
                            }
                            HStack(spacing: 6) {
                                Text(s.image)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                Spacer()
                                if let ip = s.ipAddress {
                                    Text(ip)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .padding(.vertical, 3)
                        .tag(s.id)
                    }
                    .listStyle(.inset)
                }
            }
            .frame(minWidth: 260, idealWidth: 300, maxWidth: 360)

            ScrollView {
                if let s = selectedSandbox {
                    sandboxInspector(s)
                        .padding(16)
                } else {
                    ContentUnavailableView(
                        "Select a Sandbox",
                        systemImage: "sidebar.right",
                        description: Text("Inspect VM resources, run traced commands, view logs, or quarantine traffic with PF.")
                    )
                    .padding(40)
                }
            }
            .frame(minWidth: 500)
        }
    }

    private func sandboxInspector(_ s: AgentSandboxInstance) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            SectionCard(title: s.id, subtitle: s.image) {
                HStack(spacing: 6) {
                    StatusPill(text: s.status.uppercased(), color: s.isRunning ? .green : .secondary)
                    if let preset = s.preset { StatusPill(text: preset.uppercased(), color: .blue) }
                    if s.readOnlyRootFS { StatusPill(text: "RO ROOTFS", color: .purple) }
                    if let net = s.networkName {
                        StatusPill(text: net.uppercased(), color: net == AppleContainerService.internalNetworkName ? .green : .orange)
                    }
                    Spacer()
                }

                Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 6) {
                    GridRow {
                        Text("Agent / Session").font(.caption).foregroundStyle(.secondary)
                        Text("\(s.agentId ?? "-") / \(s.sessionId.flatMap { $0.isEmpty ? nil : $0 } ?? "-")").font(.caption)
                    }
                    GridRow {
                        Text("Resources").font(.caption).foregroundStyle(.secondary)
                        Text("\(s.cpus) vCPU • \(s.memoryBytes > 0 ? LimenCore.formatBytes(s.memoryBytes) : "-") limit" +
                             (s.memoryUsageBytes.map { " • \(LimenCore.formatBytes($0)) used" } ?? ""))
                            .font(.caption)
                            .monospacedDigit()
                    }
                    GridRow {
                        Text("Network / IP").font(.caption).foregroundStyle(.secondary)
                        Text("\(s.ipAddress ?? "-")  (gw: \(s.gateway ?? "-"))")
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    GridRow {
                        Text("Traffic").font(.caption).foregroundStyle(.secondary)
                        Text("RX \(s.networkRxBytes.map { LimenCore.formatBytes($0) } ?? "-") • TX \(s.networkTxBytes.map { LimenCore.formatBytes($0) } ?? "-") • Procs \(s.numProcesses.map(String.init) ?? "-")")
                            .font(.caption)
                            .monospacedDigit()
                    }
                    if let sha = s.configSHA256 {
                        GridRow {
                            Text("Policy Hash").font(.caption).foregroundStyle(.secondary)
                            Text("sha256:\(sha.prefix(24))…")
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                }

                HStack(spacing: 8) {
                    if s.isRunning {
                        Button {
                            Task { actionFeedback = await store.stopAgentSandbox(name: s.id) }
                        } label: {
                            Label("Stop", systemImage: "stop.circle")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    Button(role: .destructive) {
                        Task { actionFeedback = await store.deleteAgentSandbox(name: s.id, force: s.isRunning) }
                    } label: {
                        Label("Delete", systemImage: "trash")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    if let ip = s.ipAddress {
                        Button {
                            store.quarantineAgentSandbox(instance: s)
                        } label: {
                            Label("Quarantine IP (PF)", systemImage: "flame.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.small)

                        Button {
                            packetStore.displayFilterText = "ip.addr == \(ip)"
                            packetStore.applyDisplayFilter()
                            store.selectedSection = .packets
                        } label: {
                            Label("Inspect Traffic (⌘6)", systemImage: "magnifyingglass.circle")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }

            if !s.mounts.isEmpty || !s.publishedPorts.isEmpty {
                SectionCard(title: "Mounts & Ports") {
                    ForEach(s.mounts, id: \.self) { m in
                        Text(m).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    }
                    ForEach(s.publishedPorts, id: \.self) { p in
                        Text(p).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    }
                }
            }

            SectionCard(title: "Traced Exec Console", subtitle: "Every command is logged to sandbox-traces.jsonl") {
                HStack(spacing: 8) {
                    TextField("Command (runs via /bin/sh -c)", text: $execCommand)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    Button {
                        Task {
                            execError = nil
                            let res = await store.execInAgentSandbox(name: s.id, commandLine: execCommand)
                            switch res {
                            case .success(let r): execResult = r
                            case .failure(let err): execError = err.localizedDescription
                            }
                        }
                    } label: {
                        Label("Run Traced", systemImage: "terminal")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!s.isRunning || store.isPerformingSandboxAction)
                }

                if let execError {
                    Text(execError).font(.caption).foregroundStyle(.red)
                }
                if let r = execResult, r.sandboxName == s.id {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            StatusPill(text: "EXIT \(r.exitCode)", color: r.exitCode == 0 ? .green : .red)
                            Text(String(format: "%.1f ms", r.durationMs))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                            Spacer()
                            Text("trace:\(r.traceId.prefix(8))")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        if !r.stdout.isEmpty {
                            Text(r.stdout)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
                        }
                        if !r.stderr.isEmpty {
                            Text(r.stderr)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.orange)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }
            }

            SectionCard(title: "Logs") {
                HStack(spacing: 8) {
                    Toggle("Boot Log", isOn: $showBootLog)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                    Spacer()
                    Button("Fetch Logs") {
                        Task { logsText = await store.fetchAgentSandboxLogs(name: s.id, bootLog: showBootLog) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                if !logsText.isEmpty {
                    ScrollView {
                        Text(logsText)
                            .font(.system(size: 11, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                    }
                    .frame(maxHeight: 200)
                    .padding(8)
                    .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    // MARK: - Sub-tab 2: Create Sandbox

    private var createTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                SectionCard(title: "1. Security Preset", subtitle: "One-click isolation profiles tailored for agent workloads") {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 210), spacing: 10)], spacing: 10) {
                        ForEach(SandboxSecurityPreset.allCases) { preset in
                            Button {
                                applyPreset(preset)
                            } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Text(preset.title)
                                            .font(.subheadline)
                                            .fontWeight(.semibold)
                                        Spacer()
                                        if draftPreset == preset {
                                            Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.accentColor)
                                        }
                                    }
                                    Text(preset.summary)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .multilineTextAlignment(.leading)
                                }
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    draftPreset == preset ? Color.accentColor.opacity(0.12) : Color.primary.opacity(0.04),
                                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .strokeBorder(draftPreset == preset ? Color.accentColor.opacity(0.5) : Color.clear, lineWidth: 1)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                SectionCard(title: "2. Identity, Provenance & Resources") {
                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 10) {
                        GridRow {
                            Text("Sandbox Name").font(.caption).foregroundStyle(.secondary)
                            HStack {
                                TextField("agent-sbx-...", text: $draftName).textFieldStyle(.roundedBorder)
                                Button("Auto") { draftName = Self.generateName() }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                            }
                        }
                        GridRow {
                            Text("Image").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 6) {
                                TextField("alpine:latest", text: $draftImage).textFieldStyle(.roundedBorder)
                                HStack(spacing: 6) {
                                    ForEach(Self.quickImages, id: \.self) { img in
                                        Button(img) { draftImage = img }
                                            .buttonStyle(.bordered)
                                            .controlSize(.mini)
                                    }
                                }
                            }
                        }
                        GridRow {
                            Text("Agent / Session").font(.caption).foregroundStyle(.secondary)
                            HStack {
                                TextField("Agent ID", text: $draftAgentId).textFieldStyle(.roundedBorder)
                                TextField("Session ID (optional)", text: $draftSessionId).textFieldStyle(.roundedBorder)
                            }
                        }
                        GridRow {
                            Text("Purpose").font(.caption).foregroundStyle(.secondary)
                            TextField("e.g. Run untrusted test suite or parse PDF", text: $draftPurpose).textFieldStyle(.roundedBorder)
                        }
                        GridRow {
                            Text("vCPUs / Memory").font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 16) {
                                Stepper("\(draftCPUs) vCPU", value: $draftCPUs, in: 1...32)
                                Picker("RAM", selection: $draftMemoryMB) {
                                    ForEach(Self.memoryChoices, id: \.self) { mb in
                                        Text(mb >= 1024 ? "\(mb / 1024) GB" : "\(mb) MB").tag(mb)
                                    }
                                }
                                .frame(width: 140)
                            }
                        }
                    }
                    HStack(spacing: 18) {
                        Toggle("PID 1 --init", isOn: $draftInitProcess)
                        Toggle("Rosetta (x86_64)", isOn: $draftRosetta)
                        Toggle("Auto-remove (--rm)", isOn: $draftAutoRemove)
                    }
                    .controlSize(.small)
                }

                SectionCard(title: "3. Filesystem & Mount Guardrails", subtitle: "Blocks /, /etc, ~, ~/.ssh, Keychains, ~/.aws, ~/.gnupg, ~/.kube & Limen data") {
                    HStack(spacing: 18) {
                        Toggle("Read-Only RootFS", isOn: $draftReadOnlyRootFS)
                        Toggle("Writable /tmp tmpfs", isOn: $draftTmpfsEnabled)
                        Spacer()
                        Button {
                            chooseWorkspaceFolder()
                        } label: {
                            Label("Add Workspace Folder…", systemImage: "folder.badge.plus")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .controlSize(.small)

                    ForEach($draftMounts) { $mount in
                        HStack(spacing: 8) {
                            Text(mount.hostPath)
                                .font(.system(.caption, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text("→").foregroundStyle(.secondary)
                            TextField("/workspace", text: $mount.containerPath)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 140)
                            Toggle("RO", isOn: $mount.readOnly).controlSize(.small)
                            Button {
                                draftMounts.removeAll { $0.id == mount.id }
                            } label: {
                                Image(systemName: "trash").foregroundStyle(.red)
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }

                SectionCard(title: "4. Network, DNS & Capabilities") {
                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 10) {
                        GridRow {
                            Text("Network").font(.caption).foregroundStyle(.secondary)
                            HStack {
                                Picker("", selection: $draftNetworkMode) {
                                    ForEach(SandboxNetworkMode.allCases) { mode in
                                        Text(mode.title).tag(mode)
                                    }
                                }
                                .labelsHidden()
                                .frame(width: 260)
                                if draftNetworkMode == .custom {
                                    TextField("Network name", text: $draftCustomNetwork).textFieldStyle(.roundedBorder)
                                }
                            }
                        }
                        GridRow {
                            Text("DNS").font(.caption).foregroundStyle(.secondary)
                            HStack {
                                Toggle("Disable DNS (--no-dns)", isOn: $draftDisableDNS).controlSize(.small)
                                if !draftDisableDNS {
                                    TextField("DNS IP", text: $draftDNSServer)
                                        .textFieldStyle(.roundedBorder)
                                        .frame(width: 160)
                                }
                            }
                        }
                        GridRow {
                            Text("Publish (127.0.0.1)").font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 6) {
                                TextField("Host port", text: $draftHostPort)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(width: 90)
                                Text(":")
                                TextField("Container port", text: $draftContainerPort)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(width: 110)
                            }
                        }
                        GridRow {
                            Text("Capabilities").font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 16) {
                                Toggle("Drop ALL", isOn: $draftDropAllCaps)
                                if !draftDropAllCaps {
                                    Toggle("Drop NET_RAW & SYS_ADMIN", isOn: $draftDropRiskyCaps)
                                }
                                Toggle("Forward SSH Agent", isOn: $draftForwardSSH)
                            }
                            .controlSize(.small)
                        }
                        GridRow {
                            Text("Env (KEY=VAL)").font(.caption).foregroundStyle(.secondary)
                            TextEditor(text: $draftEnvLines)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(height: 54)
                                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Color.primary.opacity(0.12)))
                        }
                    }
                }

                SectionCard(title: "5. Policy Digest & Launch Preview", subtitle: "sha256:\(draftConfig.configSHA256().prefix(20))…") {
                    if let err = draftValidationError {
                        Label(err, systemImage: "xmark.shield.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    } else {
                        Label("Configuration passes Limen sandbox guardrails.", systemImage: "checkmark.shield.fill")
                            .font(.caption)
                            .foregroundStyle(.green)
                    }

                    Text(draftPreviewCommand)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))

                    if let draftError {
                        Text(draftError).font(.caption).foregroundStyle(.red)
                    }

                    HStack(spacing: 10) {
                        Button("Copy Command") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(draftPreviewCommand, forType: .string)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Spacer()

                        Button {
                            launchDraft(startImmediately: false)
                        } label: {
                            Text("Create Only")
                        }
                        .buttonStyle(.bordered)
                        .disabled(draftValidationError != nil || !store.containerRuntimeState.isReady || store.isPerformingSandboxAction)

                        Button {
                            launchDraft(startImmediately: true)
                        } label: {
                            if store.isPerformingSandboxAction {
                                ProgressView().controlSize(.small)
                            } else {
                                Label("Create & Start Sandbox", systemImage: "play.circle.fill")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(draftValidationError != nil || !store.containerRuntimeState.isReady || store.isPerformingSandboxAction)
                    }
                }
            }
            .padding(16)
        }
    }

    // MARK: - Sub-tab 3: Trace Ledger

    private var tracesTab: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Picker("Event", selection: $traceTypeFilter) {
                    Text("All Events").tag(SandboxTraceEventType?.none)
                    ForEach(SandboxTraceEventType.allCases, id: \.self) { t in
                        Text(t.rawValue.uppercased()).tag(SandboxTraceEventType?.some(t))
                    }
                }
                .frame(width: 170)

                TextField("Filter sandbox, agent, or command…", text: $traceSearch)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 260)

                Spacer()

                Button("Clear Ledger", role: .destructive) {
                    store.clearAgentSandboxTraces()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)

            Divider()

            if filteredTraces.isEmpty {
                ContentUnavailableView(
                    "Trace Ledger Empty",
                    systemImage: "list.bullet.rectangle",
                    description: Text("Sandbox launches, policy blocks, exec calls, stops, deletions, and PF quarantines appear here.")
                )
            } else {
                List(filteredTraces) { ev in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            StatusPill(text: ev.eventType.rawValue.uppercased(), color: color(for: ev.eventType))
                            Text(ev.sandboxName).font(.subheadline).fontWeight(.semibold)
                            if let agent = ev.agentId {
                                StatusPill(text: agent, color: .secondary)
                            }
                            if let code = ev.exitCode {
                                StatusPill(text: "EXIT \(code)", color: code == 0 ? .green : .red)
                            }
                            if let dur = ev.durationMs {
                                Text(String(format: "%.0f ms", dur))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                            }
                            Spacer()
                            Text(ev.timestamp.formatted(date: .abbreviated, time: .standard))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        }
                        Text(ev.summary).font(.caption)
                        if let cmd = ev.command {
                            Text(cmd)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                                .lineLimit(2)
                        }
                        if let out = ev.stdoutPreview, !out.isEmpty {
                            Text(out)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.primary.opacity(0.8))
                                .lineLimit(3)
                        }
                    }
                    .padding(.vertical, 3)
                }
                .listStyle(.inset)
            }
        }
    }

    // MARK: - Actions

    private func applyPreset(_ preset: SandboxSecurityPreset) {
        draftPreset = preset
        let cfg = AgentSandboxConfig.fromPreset(preset, name: draftName, image: draftImage, agentId: draftAgentId)
        draftCPUs = cfg.cpus
        draftMemoryMB = cfg.memoryMB
        draftReadOnlyRootFS = cfg.readOnlyRootFS
        draftTmpfsEnabled = !cfg.tmpfsPaths.isEmpty
        draftNetworkMode = cfg.networkMode
        draftDisableDNS = cfg.disableDNS
        draftDropAllCaps = cfg.dropCapabilities.contains("ALL")
        draftDropRiskyCaps = !cfg.dropCapabilities.isEmpty
        draftInitProcess = cfg.initProcess
        draftForwardSSH = cfg.forwardSSHAgent
        if preset == .airgapped {
            draftMounts = []
        }
    }

    private func chooseWorkspaceFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Mount Folder"
        if panel.runModal() == .OK, let url = panel.url {
            let readOnly = (draftPreset != .workspaceRW)
            draftMounts.append(SandboxMount(hostPath: url.path, containerPath: "/workspace", readOnly: readOnly))
        }
    }

    private func launchDraft(startImmediately: Bool) {
        draftError = nil
        let cfg = draftConfig
        Task {
            let res = await store.createAgentSandbox(config: cfg, startImmediately: startImmediately)
            switch res {
            case .success(let launch):
                selectedSandboxID = launch.name
                actionFeedback = "\(startImmediately ? "Started" : "Created") sandbox '\(launch.name)' (sha256:\(launch.configSHA256.prefix(12)))."
                draftName = Self.generateName()
                subTab = .fleet
            case .failure(let err):
                draftError = err.localizedDescription
            }
        }
    }

    private func exportAuditJSON() {
        guard let data = store.exportSandboxAuditJSON() else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "limen-sandbox-audit.json"
        if panel.runModal() == .OK, let url = panel.url {
            try? data.write(to: url, options: .atomic)
            actionFeedback = "Exported sandbox audit ledger to \(url.lastPathComponent)."
        }
    }

    private func color(for type: SandboxTraceEventType) -> Color {
        switch type {
        case .created, .started: return .green
        case .exec: return .blue
        case .stopped: return .secondary
        case .deleted: return .orange
        case .pfQuarantined, .policyBlocked: return .red
        case .pfReleased: return .teal
        case .systemAction: return .purple
        }
    }
}
