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
    @State private var actionFeedback: String?
    @State private var draftError: String?
    @State private var newSocketHostPath: String = ""
    @State private var newSocketContainerPath: String = ""
    @State private var saveProfileName: String = ""

    // Trace Ledger Filter State
    @State private var traceSearch = ""
    @State private var traceTypeFilter: SandboxTraceEventType? = nil

    enum SubTab: String, CaseIterable {
        case fleet = "Fleet & Inspector"
        case create = "Create Sandbox"
        case tasksAndImages = "Tasks & Images"
        case networks = "Networks & PF"
        case traces = "Trace Ledger"
    }

    private static let quickImages = ["alpine:latest", "ubuntu:24.04", "python:3.12-slim", "node:22-slim"]
    private static let memoryChoices = [512, 1024, 2048, 4096, 8192, 16384]
    private static let ttlChoicesMinutes: [(label: String, minutes: Int)] = [
        ("No Expiration", 0),
        ("15 min", 15),
        ("30 min", 30),
        ("1 hour", 60),
        ("4 hours", 240),
        ("12 hours", 720),
    ]
    private static let quickPortPresets: [(label: String, host: UInt16, container: UInt16)] = [
        ("8080→80", 8080, 80),
        ("3000→3000", 3000, 3000),
        ("8000→8000", 8000, 8000),
        ("5173→5173", 5173, 5173),
    ]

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

    private var draft: SandboxCreatorDraft { store.sandboxDraft }

    private var draftConfig: AgentSandboxConfig {
        let d = store.sandboxDraft
        var cfg = AgentSandboxConfig(
            name: d.name.trimmingCharacters(in: .whitespacesAndNewlines),
            image: d.image.trimmingCharacters(in: .whitespacesAndNewlines),
            preset: d.preset,
            agentId: d.agentId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "agent" : d.agentId.trimmingCharacters(in: .whitespacesAndNewlines),
            sessionId: d.sessionId.trimmingCharacters(in: .whitespacesAndNewlines),
            purpose: d.purpose.trimmingCharacters(in: .whitespacesAndNewlines),
            cpus: d.cpus,
            memoryMB: d.memoryMB,
            readOnlyRootFS: d.readOnlyRootFS,
            tmpfsPaths: d.tmpfsEnabled ? (d.readOnlyRootFS ? ["/tmp", "/run"] : ["/tmp"]) : [],
            mounts: d.mounts,
            networkMode: d.networkMode,
            customNetworkName: d.customNetwork,
            disableDNS: d.disableDNS,
            dnsServers: d.disableDNS ? [] : parsedCSVTokens(d.dnsServersText),
            dnsDomain: d.disableDNS ? "" : d.dnsDomain.trimmingCharacters(in: .whitespacesAndNewlines),
            dnsSearchDomains: d.disableDNS ? [] : parsedCSVTokens(d.dnsSearchText),
            publishedPorts: d.ports,
            publishedSockets: d.sockets,
            dropCapabilities: d.dropAllCaps ? ["ALL"] : (d.dropRiskyCaps ? ["CAP_NET_RAW", "CAP_SYS_ADMIN"] : []),
            environment: parsedDraftEnv(),
            workdir: d.workdir,
            initProcess: d.initProcess,
            rosetta: d.rosetta,
            forwardSSHAgent: d.forwardSSH,
            autoRemove: d.autoRemove,
            ttlSeconds: d.ttlMinutes > 0 ? d.ttlMinutes * 60 : nil
        )
        let trimmedWorkdir = cfg.workdir.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasWorkspaceMount = d.mounts.contains(where: {
            $0.containerPath == "/workspace" || $0.containerPath.hasPrefix("/workspace/")
        })
        if trimmedWorkdir.isEmpty || (trimmedWorkdir == "/workspace" && !hasWorkspaceMount && d.readOnlyRootFS) {
            cfg.workdir = d.mounts.first?.containerPath ?? "/"
        }
        return cfg
    }

    private var canLaunchSandboxFromRuntime: Bool {
        switch store.containerRuntimeState.status {
        case .ready, .serviceStopped:
            return true
        case .notInstalled, .unsupportedPlatform:
            return false
        }
    }

    private var draftInitialPolicy: SandboxNetworkPolicy? {
        let d = store.sandboxDraft
        let pol = SandboxNetworkPolicy(
            sandboxName: d.name.trimmingCharacters(in: .whitespacesAndNewlines),
            egressMode: d.initialEgressMode,
            blockPrivateLAN: d.initialBlockLAN,
            allowDNS: !d.disableDNS,
            rules: d.initialRules
        )
        return pol.hasActiveRestrictions ? pol : nil
    }

    private func parsedCSVTokens(_ raw: String) -> [String] {
        raw.split(whereSeparator: { $0 == "," || $0.isWhitespace })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private func parsedDraftEnv() -> [String: String] {
        var map: [String: String] = [:]
        for line in store.sandboxDraft.envLines.split(whereSeparator: \.isNewline) {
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
                case .tasksAndImages:
                    SandboxTasksAndImagesTab(
                        store: store,
                        actionFeedback: $actionFeedback,
                        onUseImageInCreator: { imageRef in
                            store.sandboxDraft.image = imageRef
                            subTab = .create
                            actionFeedback = "Selected image '\(imageRef)' in Create Sandbox."
                        }
                    )
                case .networks:
                    SandboxNetworksAndRulesTab(
                        store: store,
                        actionFeedback: $actionFeedback,
                        onSelectSandbox: { name in
                            selectedSandboxID = name
                            subTab = .fleet
                        }
                    )
                case .traces:
                    tracesTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .sheet(isPresented: Binding(
            get: { packetStore.captureController.showPasswordSheet },
            set: { packetStore.captureController.showPasswordSheet = $0 }
        )) {
            SandboxCapturePasswordSheet(
                captureController: packetStore.captureController,
                packetStore: packetStore
            )
        }
        .task {
            await store.refreshSandboxes()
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
            .labelsHidden()
            .pickerStyle(.segmented)
            .fixedSize()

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
                launchFromSpecFilePanel()
            } label: {
                Label("Launch Spec…", systemImage: "doc.badge.gearshape")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(!store.containerRuntimeState.isReady || store.isPerformingSandboxAction)

            if store.sandboxes.contains(where: { $0.expiresAtEpoch != nil }) {
                Button {
                    Task { actionFeedback = await store.reapExpiredAgentSandboxes() }
                } label: {
                    Label("Reap Expired", systemImage: "hourglass.bottomhalf.filled")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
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
                                if let rem = s.remainingTTLSeconds() {
                                    StatusPill(
                                        text: rem <= 0 ? "TTL EXPIRED" : "TTL \(AppleContainerService.formatTTLDuration(rem))",
                                        color: rem <= 0 ? .red : .orange
                                    )
                                }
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
                    if let pol = store.sandboxPolicies[s.id], pol.hasActiveRestrictions {
                        StatusPill(
                            text: "PF: \(pol.egressMode.title.uppercased())",
                            color: pol.egressMode == .quarantined ? .red : .teal
                        )
                    }
                    if let rem = s.remainingTTLSeconds() {
                        StatusPill(
                            text: rem <= 0 ? "TTL EXPIRED" : "TTL \(AppleContainerService.formatTTLDuration(rem)) LEFT",
                            color: rem <= 0 ? .red : .orange
                        )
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
                        .disabled(store.isPerformingSandboxAction)
                    } else {
                        Button {
                            Task { actionFeedback = await store.startAgentSandbox(name: s.id) }
                        } label: {
                            Label("Start", systemImage: "play.circle.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.isPerformingSandboxAction)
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

                    Spacer()

                    Button {
                        cloneSandboxToCreator(s)
                    } label: {
                        Label("Clone Config", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            if !s.mounts.isEmpty || !s.publishedPorts.isEmpty {
                SectionCard(title: "Published Ports & Mounts") {
                    if !s.publishedPorts.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(s.publishedPorts, id: \.self) { p in
                                let isLocal = p.hasPrefix("127.0.0.1:") || p.hasPrefix("::1:")
                                HStack(spacing: 8) {
                                    StatusPill(
                                        text: isLocal ? "LOCALHOST" : "LAN EXPOSED",
                                        color: isLocal ? .green : .orange
                                    )
                                    Text(p)
                                        .font(.system(.caption, design: .monospaced))
                                        .textSelection(.enabled)
                                    Spacer()
                                    if let url = publishedPortHTTPURL(p) {
                                        Button("Open") {
                                            NSWorkspace.shared.open(url)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                        Button("Copy URL") {
                                            NSPasteboard.general.clearContents()
                                            NSPasteboard.general.setString(url.absoluteString, forType: .string)
                                            actionFeedback = "Copied \(url.absoluteString)"
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }
                            }
                        }
                    }
                    if !s.mounts.isEmpty {
                        if !s.publishedPorts.isEmpty { Divider() }
                        ForEach(s.mounts, id: \.self) { m in
                            Text(m).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        }
                    }
                }
            }

            SandboxNetworkPolicyEditorCard(
                store: store,
                sandbox: s,
                actionFeedback: $actionFeedback
            )

            SandboxGlassBoxTrafficCard(
                store: store,
                packetStore: packetStore,
                sandbox: s,
                actionFeedback: $actionFeedback
            )

            SandboxStagingAndSnapshotCard(
                store: store,
                sandbox: s,
                actionFeedback: $actionFeedback
            )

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

            SandboxLiveLogsCard(
                store: store,
                sandbox: s,
                actionFeedback: $actionFeedback
            )
        }
    }

    // MARK: - Sub-tab 2: Create Sandbox

    private var createTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                SectionCard(title: "1. Security Preset & Saved Profiles", subtitle: "Choose a built-in isolation profile or load/save a custom reusable profile") {
                    if !store.savedSandboxProfiles.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Saved Custom Profiles (right-click to delete)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(store.savedSandboxProfiles) { prof in
                                        Button {
                                            store.applySavedProfileToDraft(prof)
                                            actionFeedback = "Loaded profile '\(prof.name)'."
                                        } label: {
                                            Label(prof.name, systemImage: "bookmark.fill")
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                        .help("\(prof.config.image) • \(prof.config.cpus) vCPU • \(prof.summary)")
                                        .contextMenu {
                                            Button("Delete Profile '\(prof.name)'", role: .destructive) {
                                                actionFeedback = store.deleteSavedSandboxProfile(name: prof.name)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Divider()
                    }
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
                                        if draft.preset == preset {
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
                                    draft.preset == preset ? Color.accentColor.opacity(0.12) : Color.primary.opacity(0.04),
                                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .strokeBorder(draft.preset == preset ? Color.accentColor.opacity(0.5) : Color.clear, lineWidth: 1)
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
                                TextField("agent-sbx-...", text: $store.sandboxDraft.name).textFieldStyle(.roundedBorder)
                                Button("Auto") { store.sandboxDraft.name = SandboxCreatorDraft.generateName() }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                            }
                        }
                        GridRow {
                            Text("Image").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 6) {
                                TextField("alpine:latest", text: $store.sandboxDraft.image).textFieldStyle(.roundedBorder)
                                HStack(spacing: 6) {
                                    ForEach(Self.quickImages, id: \.self) { img in
                                        Button(img) { store.sandboxDraft.image = img }
                                            .buttonStyle(.bordered)
                                            .controlSize(.mini)
                                    }
                                }
                            }
                        }
                        GridRow {
                            Text("Agent / Session").font(.caption).foregroundStyle(.secondary)
                            HStack {
                                TextField("Agent ID", text: $store.sandboxDraft.agentId).textFieldStyle(.roundedBorder)
                                TextField("Session ID (optional)", text: $store.sandboxDraft.sessionId).textFieldStyle(.roundedBorder)
                            }
                        }
                        GridRow {
                            Text("Purpose").font(.caption).foregroundStyle(.secondary)
                            TextField("e.g. Run untrusted test suite or parse PDF", text: $store.sandboxDraft.purpose).textFieldStyle(.roundedBorder)
                        }
                        GridRow {
                            Text("vCPUs / Memory").font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 16) {
                                Stepper("\(store.sandboxDraft.cpus) vCPU", value: $store.sandboxDraft.cpus, in: 1...32)
                                Picker("RAM", selection: $store.sandboxDraft.memoryMB) {
                                    ForEach(Self.memoryChoices, id: \.self) { mb in
                                        Text(mb >= 1024 ? "\(mb / 1024) GB" : "\(mb) MB").tag(mb)
                                    }
                                }
                                .frame(width: 140)
                                Picker("Auto-TTL", selection: $store.sandboxDraft.ttlMinutes) {
                                    ForEach(Self.ttlChoicesMinutes, id: \.minutes) { opt in
                                        Text(opt.label).tag(opt.minutes)
                                    }
                                }
                                .frame(width: 175)
                            }
                        }
                    }
                    HStack(spacing: 18) {
                        Toggle("PID 1 --init", isOn: $store.sandboxDraft.initProcess)
                        Toggle("Rosetta (x86_64)", isOn: $store.sandboxDraft.rosetta)
                        Toggle("Auto-remove (--rm)", isOn: $store.sandboxDraft.autoRemove)
                    }
                    .controlSize(.small)
                }

                SectionCard(title: "3. Filesystem & Mount Guardrails", subtitle: "Blocks /, /etc, ~, ~/.ssh, Keychains, ~/.aws, ~/.gnupg, ~/.kube & Limen data") {
                    HStack(spacing: 18) {
                        Toggle("Read-Only RootFS", isOn: $store.sandboxDraft.readOnlyRootFS)
                        Toggle("Writable /tmp tmpfs", isOn: $store.sandboxDraft.tmpfsEnabled)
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

                    ForEach($store.sandboxDraft.mounts) { $mount in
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
                                store.sandboxDraft.mounts.removeAll { $0.id == mount.id }
                            } label: {
                                Image(systemName: "trash").foregroundStyle(.red)
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }

                SectionCard(title: "4. Network, Ports, DNS & Egress Rules") {
                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 10) {
                        GridRow {
                            Text("Network").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Picker("", selection: $store.sandboxDraft.networkMode) {
                                        ForEach(SandboxNetworkMode.allCases) { mode in
                                            Text(mode.title).tag(mode)
                                        }
                                    }
                                    .labelsHidden()
                                    .frame(width: 260)
                                    if store.sandboxDraft.networkMode == .custom {
                                        TextField("Network name", text: $store.sandboxDraft.customNetwork).textFieldStyle(.roundedBorder)
                                    }
                                }
                                if store.sandboxDraft.networkMode == .custom && !store.containerNetworks.isEmpty {
                                    HStack(spacing: 6) {
                                        ForEach(store.containerNetworks) { net in
                                            Button(net.id) { store.sandboxDraft.customNetwork = net.id }
                                                .buttonStyle(.bordered)
                                                .controlSize(.mini)
                                        }
                                    }
                                }
                            }
                        }
                        GridRow {
                            Text("DNS").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 6) {
                                HStack(spacing: 8) {
                                    Toggle("Disable DNS (--no-dns)", isOn: $store.sandboxDraft.disableDNS).controlSize(.small)
                                    Spacer()
                                    Button("Cloudflare") {
                                        store.sandboxDraft.disableDNS = false
                                        store.sandboxDraft.dnsServersText = "1.1.1.1, 1.0.0.1"
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    Button("Quad9") {
                                        store.sandboxDraft.disableDNS = false
                                        store.sandboxDraft.dnsServersText = "9.9.9.9"
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    Button("System") {
                                        store.sandboxDraft.disableDNS = false
                                        store.sandboxDraft.dnsServersText = ""
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                if !store.sandboxDraft.disableDNS {
                                    HStack(spacing: 8) {
                                        TextField("DNS IPs (comma-separated)", text: $store.sandboxDraft.dnsServersText)
                                            .textFieldStyle(.roundedBorder)
                                            .font(.system(.caption, design: .monospaced))
                                        TextField("DNS domain (optional)", text: $store.sandboxDraft.dnsDomain)
                                            .textFieldStyle(.roundedBorder)
                                            .frame(width: 170)
                                        TextField("Search domains", text: $store.sandboxDraft.dnsSearchText)
                                            .textFieldStyle(.roundedBorder)
                                            .frame(width: 160)
                                    }
                                }
                            }
                        }
                        GridRow {
                            Text("Published Ports").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 6) {
                                HStack(spacing: 6) {
                                    ForEach(Self.quickPortPresets, id: \.label) { preset in
                                        Button("+ \(preset.label)") {
                                            addDraftPort(host: preset.host, container: preset.container)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                    Button {
                                        addDraftPort(host: 8080, container: 8080)
                                    } label: {
                                        Label("Add Port", systemImage: "plus")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                ForEach($store.sandboxDraft.ports) { $pub in
                                    HStack(spacing: 6) {
                                        Picker("", selection: $pub.hostAddress) {
                                            Text("127.0.0.1 (Local)").tag("127.0.0.1")
                                            Text("0.0.0.0 (LAN)").tag("0.0.0.0")
                                        }
                                        .labelsHidden()
                                        .frame(width: 130)

                                        TextField("Host", value: $pub.hostPort, format: .number)
                                            .textFieldStyle(.roundedBorder)
                                            .frame(width: 72)
                                            .font(.system(.caption, design: .monospaced))
                                        Text("→").foregroundStyle(.secondary)
                                        TextField("Container", value: $pub.containerPort, format: .number)
                                            .textFieldStyle(.roundedBorder)
                                            .frame(width: 72)
                                            .font(.system(.caption, design: .monospaced))

                                        Picker("", selection: $pub.proto) {
                                            Text("tcp").tag("tcp")
                                            Text("udp").tag("udp")
                                        }
                                        .labelsHidden()
                                        .frame(width: 64)

                                        if pub.hostAddress == "0.0.0.0" {
                                            StatusPill(text: "LAN EXPOSED", color: .orange)
                                        }

                                        Button {
                                            store.sandboxDraft.ports.removeAll { $0.id == pub.id }
                                        } label: {
                                            Image(systemName: "trash").foregroundStyle(.red)
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                }
                            }
                        }
                        GridRow {
                            Text("Unix Sockets").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 6) {
                                HStack(spacing: 6) {
                                    TextField("Host socket path (e.g. /tmp/app.sock)", text: $newSocketHostPath)
                                        .textFieldStyle(.roundedBorder)
                                        .font(.system(.caption, design: .monospaced))
                                    Text("→").foregroundStyle(.secondary)
                                    TextField("Container path (e.g. /run/app.sock)", text: $newSocketContainerPath)
                                        .textFieldStyle(.roundedBorder)
                                        .font(.system(.caption, design: .monospaced))
                                        .frame(width: 190)
                                    Button {
                                        let h = newSocketHostPath.trimmingCharacters(in: .whitespacesAndNewlines)
                                        let c = newSocketContainerPath.trimmingCharacters(in: .whitespacesAndNewlines)
                                        guard !h.isEmpty, !c.isEmpty else { return }
                                        store.sandboxDraft.sockets.append(SandboxSocketPublish(hostPath: h, containerPath: c))
                                        newSocketHostPath = ""
                                        newSocketContainerPath = ""
                                    } label: {
                                        Label("Add", systemImage: "plus")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                ForEach(store.sandboxDraft.sockets) { sock in
                                    HStack(spacing: 6) {
                                        Text("\(sock.hostPath) → \(sock.containerPath)")
                                            .font(.system(.caption, design: .monospaced))
                                        Spacer()
                                        Button {
                                            store.sandboxDraft.sockets.removeAll { $0.id == sock.id }
                                        } label: {
                                            Image(systemName: "trash").foregroundStyle(.red)
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                }
                            }
                        }
                        GridRow {
                            Text("Initial PF Policy").font(.caption).foregroundStyle(.secondary)
                            SandboxInitialPolicyEditor(
                                egressMode: $store.sandboxDraft.initialEgressMode,
                                blockPrivateLAN: $store.sandboxDraft.initialBlockLAN,
                                rules: $store.sandboxDraft.initialRules,
                                applyOnLaunch: $store.sandboxDraft.applyPFOnLaunch
                            )
                        }
                        GridRow {
                            Text("Capabilities").font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 16) {
                                Toggle("Drop ALL", isOn: $store.sandboxDraft.dropAllCaps)
                                if !store.sandboxDraft.dropAllCaps {
                                    Toggle("Drop NET_RAW & SYS_ADMIN", isOn: $store.sandboxDraft.dropRiskyCaps)
                                }
                                Toggle("Forward SSH Agent", isOn: $store.sandboxDraft.forwardSSH)
                            }
                            .controlSize(.small)
                        }
                        GridRow {
                            Text("Env (KEY=VAL)").font(.caption).foregroundStyle(.secondary)
                            TextEditor(text: $store.sandboxDraft.envLines)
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

                    if store.containerRuntimeState.status == .serviceStopped {
                        Label("Apple Container daemon is currently stopped — clicking Create & Start Sandbox will automatically start the daemon first.", systemImage: "bolt.circle.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    } else if !canLaunchSandboxFromRuntime {
                        Label(store.containerRuntimeState.detail, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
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

                        Button {
                            importSpecFilePanel()
                        } label: {
                            Label("Import Spec…", systemImage: "square.and.arrow.down")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button {
                            exportSpecFilePanel()
                        } label: {
                            Label("Export Spec…", systemImage: "doc.badge.arrow.up")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(draftValidationError != nil)

                        TextField("Profile name (e.g. python-reviewer)", text: $saveProfileName)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 200)
                            .controlSize(.small)

                        Button {
                            let pName = saveProfileName.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !pName.isEmpty else { return }
                            actionFeedback = store.saveCurrentDraftAsProfile(
                                name: pName,
                                summary: store.sandboxDraft.purpose,
                                config: draftConfig,
                                policy: draftInitialPolicy
                            )
                            saveProfileName = ""
                        } label: {
                            Label("Save Profile", systemImage: "bookmark.fill")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(saveProfileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || draftValidationError != nil)

                        Spacer()

                        Button {
                            launchDraft(startImmediately: false)
                        } label: {
                            Text("Create Only")
                        }
                        .buttonStyle(.bordered)
                        .disabled(draftValidationError != nil || !canLaunchSandboxFromRuntime || store.isPerformingSandboxAction)

                        Button {
                            launchDraft(startImmediately: true)
                        } label: {
                            if store.isPerformingSandboxAction {
                                ProgressView().controlSize(.small)
                            } else if store.containerRuntimeState.status == .serviceStopped {
                                Label("Start Service & Launch Sandbox", systemImage: "bolt.horizontal.circle.fill")
                            } else {
                                Label("Create & Start Sandbox", systemImage: "play.circle.fill")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(draftValidationError != nil || !canLaunchSandboxFromRuntime || store.isPerformingSandboxAction)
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
        store.sandboxDraft.preset = preset
        let cfg = AgentSandboxConfig.fromPreset(preset, name: store.sandboxDraft.name, image: store.sandboxDraft.image, agentId: store.sandboxDraft.agentId)
        store.sandboxDraft.cpus = cfg.cpus
        store.sandboxDraft.memoryMB = cfg.memoryMB
        store.sandboxDraft.readOnlyRootFS = cfg.readOnlyRootFS
        store.sandboxDraft.tmpfsEnabled = !cfg.tmpfsPaths.isEmpty
        store.sandboxDraft.networkMode = cfg.networkMode
        store.sandboxDraft.disableDNS = cfg.disableDNS
        store.sandboxDraft.dropAllCaps = cfg.dropCapabilities.contains("ALL")
        store.sandboxDraft.dropRiskyCaps = !cfg.dropCapabilities.isEmpty
        store.sandboxDraft.initProcess = cfg.initProcess
        store.sandboxDraft.forwardSSH = cfg.forwardSSHAgent
        if preset == .airgapped {
            store.sandboxDraft.mounts = []
        }
        store.sandboxDraft.workdir = store.sandboxDraft.mounts.first?.containerPath ?? "/"
    }

    private func chooseWorkspaceFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Mount Folder"
        if panel.runModal() == .OK, let url = panel.url {
            let readOnly = (store.sandboxDraft.preset != .workspaceRW)
            store.sandboxDraft.mounts.append(SandboxMount(hostPath: url.path, containerPath: "/workspace", readOnly: readOnly))
            if store.sandboxDraft.workdir == "/" || store.sandboxDraft.workdir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                store.sandboxDraft.workdir = "/workspace"
            }
        }
    }

    private func launchDraft(startImmediately: Bool) {
        draftError = nil
        let cfg = draftConfig
        let initialPolicy = draftInitialPolicy
        let applyPFOnLaunch = store.sandboxDraft.applyPFOnLaunch
        Task {
            let res = await store.createAgentSandbox(
                config: cfg,
                initialPolicy: initialPolicy,
                applyPFOnLaunch: applyPFOnLaunch,
                startImmediately: startImmediately
            )
            switch res {
            case .success(let launch):
                selectedSandboxID = launch.name
                actionFeedback = "\(startImmediately ? "Started" : "Created") sandbox '\(launch.name)' (sha256:\(launch.configSHA256.prefix(12)))."
                store.sandboxDraft.name = SandboxCreatorDraft.generateName()
                subTab = .fleet
            case .failure(let err):
                draftError = err.localizedDescription
            }
        }
    }

    private func addDraftPort(host: UInt16, container: UInt16) {
        var candidateHost = host
        while store.sandboxDraft.ports.contains(where: { $0.hostPort == candidateHost }) && candidateHost < 65535 {
            candidateHost += 1
        }
        store.sandboxDraft.ports.append(SandboxPortPublish(hostAddress: "127.0.0.1", hostPort: candidateHost, containerPort: container, proto: "tcp"))
    }

    private func cloneSandboxToCreator(_ s: AgentSandboxInstance) {
        store.sandboxDraft.name = SandboxCreatorDraft.generateName()
        store.sandboxDraft.image = s.image
        store.sandboxDraft.agentId = s.agentId ?? "agent"
        store.sandboxDraft.sessionId = s.sessionId ?? ""
        store.sandboxDraft.purpose = s.purpose ?? ""
        if s.cpus > 0 { store.sandboxDraft.cpus = min(32, max(1, s.cpus)) }
        if s.memoryBytes > 0 {
            let mb = Int(s.memoryBytes / (1024 * 1024))
            store.sandboxDraft.memoryMB = Self.memoryChoices.min(by: { abs($0 - mb) < abs($1 - mb) }) ?? 2048
        }
        store.sandboxDraft.readOnlyRootFS = s.readOnlyRootFS
        if let net = s.networkName {
            if net == AppleContainerService.internalNetworkName {
                store.sandboxDraft.networkMode = .internalOnly
            } else if net == "default" {
                store.sandboxDraft.networkMode = .defaultVMNet
            } else {
                store.sandboxDraft.networkMode = .custom
                store.sandboxDraft.customNetwork = net
            }
        }
        store.sandboxDraft.ports = s.publishedPorts.compactMap { parsePublishedPortDisplay($0) }
        if let pol = store.sandboxPolicies[s.id] {
            store.sandboxDraft.initialEgressMode = pol.egressMode == .quarantined ? .allowlist : pol.egressMode
            store.sandboxDraft.initialBlockLAN = pol.blockPrivateLAN
            store.sandboxDraft.initialRules = pol.rules
        }
        subTab = .create
        actionFeedback = "Cloned '\(s.id)' into Create Sandbox — adjust ports/network and launch."
    }

    private func parsePublishedPortDisplay(_ raw: String) -> SandboxPortPublish? {
        // Format: "127.0.0.1:8080->80/tcp"
        let arrowParts = raw.components(separatedBy: "->")
        guard arrowParts.count == 2 else { return nil }
        let hostPart = arrowParts[0]
        let containerPart = arrowParts[1]
        guard let lastColon = hostPart.lastIndex(of: ":") else { return nil }
        let addr = String(hostPart[..<lastColon])
        guard let hp = UInt16(String(hostPart[hostPart.index(after: lastColon)...])) else { return nil }
        let protoParts = containerPart.split(separator: "/")
        guard let cpStr = protoParts.first, let cp = UInt16(cpStr) else { return nil }
        let proto = protoParts.count > 1 ? String(protoParts[1]) : "tcp"
        return SandboxPortPublish(hostAddress: addr, hostPort: hp, containerPort: cp, proto: proto)
    }

    private func publishedPortHTTPURL(_ raw: String) -> URL? {
        guard let parsed = parsePublishedPortDisplay(raw), parsed.proto.lowercased() == "tcp" else { return nil }
        let host = (parsed.hostAddress == "0.0.0.0" || parsed.hostAddress.isEmpty) ? "127.0.0.1" : parsed.hostAddress
        return URL(string: "http://\(host):\(parsed.hostPort)")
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

    private func importSpecFilePanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.json]
        panel.prompt = "Import Spec"
        if panel.runModal() == .OK, let url = panel.url {
            actionFeedback = store.importProjectSpecToDraft(from: url.path)
        }
    }

    private func exportSpecFilePanel() {
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = SandboxProjectSpec.defaultFileName
        if panel.runModal() == .OK, let url = panel.url {
            actionFeedback = store.exportCurrentDraftAsProjectSpec(
                to: url.path,
                config: draftConfig,
                policy: draftInitialPolicy
            )
        }
    }

    private func launchFromSpecFilePanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.json]
        panel.prompt = "Launch Sandbox Spec"
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                actionFeedback = await store.launchProjectSpecFromFile(at: url.path)
            }
        }
    }

    private func color(for type: SandboxTraceEventType) -> Color {
        switch type {
        case .created, .started: return .green
        case .exec: return .blue
        case .stopped, .ttlExpired: return .secondary
        case .deleted: return .orange
        case .pfQuarantined, .policyBlocked, .stageOutBlocked: return .red
        case .pfReleased: return .teal
        case .autoQuarantined: return .red
        case .networkPolicyUpdated, .networkAction: return .indigo
        case .fileCopy, .committed, .exported, .ephemeralTask, .imageAction, .specAction: return .cyan
        case .systemAction: return .purple
        }
    }
}
