//
//  AgentSandboxAdvancedControls.swift
//  limen
//
//  UI components for:
//  1. "Glass-Box" live sandbox packet capture, DNS/SNI/JA3 destination feed & 1-click rule learning
//  2. Policy-guarded staged file copy (`cp`), filesystem snapshot (`commit`), and `.tar` export
//  3. Zero-mount ephemeral task runner with signed SHA-256 receipts & local OCI image manager
//

import AppKit
import SwiftUI
import UniformTypeIdentifiers

// MARK: - 1. Glass-Box Sandbox Traffic Capture & 1-Click Rule Learning Card

struct SandboxGlassBoxTrafficCard: View {
    @ObservedObject var store: LimenDesktopStore
    @ObservedObject var packetStore: PacketAnalyzerStore
    @ObservedObject var captureController: LiveCaptureController
    let sandbox: AgentSandboxInstance
    @Binding var actionFeedback: String?

    init(
        store: LimenDesktopStore,
        packetStore: PacketAnalyzerStore,
        sandbox: AgentSandboxInstance,
        actionFeedback: Binding<String?>
    ) {
        self.store = store
        self.packetStore = packetStore
        self.captureController = packetStore.captureController
        self.sandbox = sandbox
        self._actionFeedback = actionFeedback
    }

    private var trafficSummary: SandboxTrafficAnalysisSummary? {
        guard let ip = sandbox.ipAddress else { return nil }
        return SandboxTrafficInspector.analyze(
            packets: packetStore.allPackets,
            forVMIP: ip,
            gatewayIP: sandbox.gateway,
            resolvedHostnames: store.resolvedHostnames
        )
    }

    private var detectedBridgeInterface: String {
        SandboxTrafficInspector.detectCaptureInterface(
            gatewayIP: sandbox.gateway,
            vmIP: sandbox.ipAddress,
            availableDevices: captureController.availableDevices
        )
    }

    private var isCapturingThisSandbox: Bool {
        guard let ip = sandbox.ipAddress else { return false }
        return captureController.isCapturing && captureController.bpfFilter.contains(ip)
    }

    var body: some View {
        SectionCard(
            title: "Glass-Box Traffic & 1-Click Rule Learning",
            subtitle: sandbox.ipAddress.map { "Live DNS / TLS SNI / JA3 / HTTP destinations for VM \($0) on \(detectedBridgeInterface)" }
                ?? "Start this sandbox to assign a vmnet IP and observe live traffic"
        ) {
            VStack(alignment: .leading, spacing: 10) {
                if let ip = sandbox.ipAddress {
                    HStack(spacing: 8) {
                        if captureController.isCapturing {
                            Button {
                                captureController.stopCapture()
                            } label: {
                                Label(
                                    isCapturingThisSandbox
                                        ? "Stop Capture (\(captureController.capturedCount) pkts)"
                                        : "Stop Active Capture",
                                    systemImage: "stop.circle.fill"
                                )
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .controlSize(.small)
                        } else {
                            Button {
                                startScopedCapture(vmIP: ip)
                            } label: {
                                Label("Capture Sandbox Traffic (\(detectedBridgeInterface))", systemImage: "record.circle")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }

                        Button {
                            packetStore.displayFilterText = "ip.addr == \(ip)"
                            packetStore.applyDisplayFilter()
                            store.selectedSection = .packets
                        } label: {
                            Label("Open in Packet Analyzer (⌘6)", systemImage: "waveform.and.magnifyingglass")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Spacer()

                        if let summary = trafficSummary, summary.totalPackets > 0 {
                            StatusPill(
                                text: "\(summary.totalPackets) PKTS • \(LimenCore.formatBytes(UInt64(max(0, summary.totalBytes))))",
                                color: summary.shouldAutoQuarantine ? .red : .blue
                            )
                        }
                    }

                    if let err = captureController.errorMessage {
                        Text(err)
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }

                    if let summary = trafficSummary {
                        if summary.shouldAutoQuarantine, let reason = summary.autoQuarantineReason {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.shield.fill").foregroundStyle(.red)
                                Text("Threat Trigger: \(reason)")
                                    .font(.caption)
                                    .fontWeight(.semibold)
                                    .foregroundStyle(.red)
                                Spacer()
                                Button("Quarantine Now") {
                                    store.quarantineAgentSandbox(instance: sandbox)
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.red)
                                .controlSize(.mini)
                            }
                            .padding(8)
                            .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                        }

                        if summary.destinations.isEmpty {
                            Text(captureController.isCapturing
                                 ? "Listening on \(captureController.selectedInterface) for packets matching \(ip)… run a command in Traced Exec above to observe destinations."
                                 : "No packets captured for \(ip) yet. Click 'Capture Sandbox Traffic' to learn outbound domains & ports live.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        } else {
                            VStack(alignment: .leading, spacing: 5) {
                                Text("Observed Outbound Destinations (click + Allow or + Block to add to PF policy)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)

                                ForEach(summary.destinations.prefix(12)) { dest in
                                    HStack(spacing: 8) {
                                        StatusPill(
                                            text: dest.appProtocol,
                                            color: dest.isThreatFlagged ? .red : .teal
                                        )
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text(dest.displayEndpoint)
                                                .font(.system(.caption, design: .monospaced))
                                                .textSelection(.enabled)
                                                .lineLimit(1)
                                            HStack(spacing: 6) {
                                                Text("\(dest.packetCount) pkts • \(LimenCore.formatBytes(UInt64(max(0, dest.totalBytes))))")
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                                if let ja3 = dest.ja3 {
                                                    Text("JA3:\(ja3.prefix(10))…")
                                                        .font(.system(size: 9.5, design: .monospaced))
                                                        .foregroundStyle(.secondary)
                                                }
                                                if let reason = dest.threatReason {
                                                    Text(reason)
                                                        .font(.caption2)
                                                        .foregroundStyle(.red)
                                                }
                                            }
                                        }
                                        Spacer()
                                        Button("+ Allow") {
                                            learnRule(from: dest, action: .allow)
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(.green)
                                        .controlSize(.mini)

                                        Button("+ Block") {
                                            learnRule(from: dest, action: .block)
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(.red)
                                        .controlSize(.mini)
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 5)
                                    .background(
                                        (dest.isThreatFlagged ? Color.red : Color.primary).opacity(0.04),
                                        in: RoundedRectangle(cornerRadius: 7)
                                    )
                                }
                            }
                        }
                    }
                } else {
                    Text("Sandbox VM IP is unavailable while stopped.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .onAppear {
            if captureController.availableDevices.isEmpty {
                captureController.refreshDevices()
            }
        }
        .onChange(of: packetStore.allPackets.count) { _, _ in
            if let summary = trafficSummary, summary.shouldAutoQuarantine {
                store.evaluateAutoQuarantineIfNeeded(for: sandbox, summary: summary)
            }
        }
    }

    private func startScopedCapture(vmIP: String) {
        let iface = detectedBridgeInterface
        captureController.selectedInterface = iface
        captureController.bpfFilter = "host \(vmIP)"
        captureController.maxPackets = 0
        packetStore.displayFilterText = "ip.addr == \(vmIP)"
        captureController.startCapture(
            interface: iface,
            bpfFilter: "host \(vmIP)",
            maxPackets: 0,
            into: packetStore
        )
    }

    private func learnRule(from dest: SandboxObservedDestination, action: SandboxRuleAction) {
        var policy = store.sandboxPolicies[sandbox.id] ?? SandboxNetworkPolicy(
            sandboxName: sandbox.id,
            vmIPAddress: sandbox.ipAddress,
            gatewayIP: sandbox.gateway,
            egressMode: action == .allow ? .allowlist : .unrestricted,
            blockPrivateLAN: true,
            allowDNS: true
        )
        let proto = (dest.proto == "tcp" || dest.proto == "udp") ? dest.proto : "any"
        let newRule = SandboxNetworkRule(
            action: action,
            direction: .egress,
            target: dest.suggestedRuleTarget,
            port: dest.port,
            proto: proto,
            note: "Learned from live \(dest.appProtocol) traffic"
        )
        let exists = policy.rules.contains {
            $0.action == newRule.action
                && $0.target.lowercased() == newRule.target.lowercased()
                && $0.port == newRule.port
                && $0.proto.lowercased() == newRule.proto.lowercased()
        }
        guard !exists else {
            actionFeedback = "Rule for \(newRule.displayTarget) is already in '\(sandbox.id)' policy."
            return
        }
        policy.rules.append(newRule)
        Task {
            actionFeedback = await store.saveSandboxNetworkPolicy(policy, applyPF: false)
        }
    }
}

// MARK: - 2. Staged File Copy (`cp`) & Filesystem Snapshot (`commit` / `export`) Card

struct SandboxStagingAndSnapshotCard: View {
    @ObservedObject var store: LimenDesktopStore
    let sandbox: AgentSandboxInstance
    @Binding var actionFeedback: String?

    @State private var containerCopyTargetPath = "/tmp/"
    @State private var containerCopySourcePath = "/tmp/"
    @State private var snapshotImageTag = ""

    var body: some View {
        SectionCard(
            title: "Zero-Mount File Staging (cp) & Snapshots",
            subtitle: "Copy files in/out without live host bind mounts, or snapshot filesystem state into a reusable image"
        ) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text("Stage In →")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(width: 72, alignment: .leading)
                    TextField("Container dest (e.g. /tmp/input.txt)", text: $containerCopyTargetPath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    Button {
                        chooseHostFileToCopyIn()
                    } label: {
                        Label("Choose File/Folder & Copy In…", systemImage: "arrow.right.doc.on.clipboard")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.isPerformingSandboxAction)
                }

                HStack(spacing: 8) {
                    Text("Stage Out ←")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(width: 72, alignment: .leading)
                    TextField("Container source (e.g. /tmp/out.json)", text: $containerCopySourcePath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    Button {
                        chooseHostDestinationToCopyOut()
                    } label: {
                        Label("Copy Out to Host…", systemImage: "arrow.left.doc.on.clipboard")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.isPerformingSandboxAction)
                }

                Divider()

                HStack(spacing: 8) {
                    Text("Snapshot")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(width: 72, alignment: .leading)
                    TextField("New image tag (e.g. \(sandbox.id)-snap:v1)", text: $snapshotImageTag)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    Button {
                        let tag = snapshotImageTag.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            ? "\(sandbox.id)-snap:latest"
                            : snapshotImageTag.trimmingCharacters(in: .whitespacesAndNewlines)
                        Task {
                            actionFeedback = await store.commitAgentSandbox(name: sandbox.id, imageReference: tag)
                            snapshotImageTag = ""
                        }
                    } label: {
                        Label("Commit Image", systemImage: "shippingbox.and.arrow.backward")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.isPerformingSandboxAction)

                    Button {
                        exportFilesystemTar()
                    } label: {
                        Label("Export .tar…", systemImage: "archivebox")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.isPerformingSandboxAction)
                }
            }
        }
    }

    private func chooseHostFileToCopyIn() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Copy Into Sandbox"
        if panel.runModal() == .OK, let url = panel.url {
            var target = containerCopyTargetPath.trimmingCharacters(in: .whitespacesAndNewlines)
            if target.isEmpty || target.hasSuffix("/") {
                target = (target.isEmpty ? "/tmp/" : target) + url.lastPathComponent
            }
            Task {
                actionFeedback = await store.copySandboxFiles(
                    sandboxName: sandbox.id,
                    direction: .hostToSandbox,
                    hostPath: url.path,
                    containerPath: target
                )
            }
        }
    }

    private func chooseHostDestinationToCopyOut() {
        let src = containerCopySourcePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !src.isEmpty else { return }
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        let defaultName = (src as NSString).lastPathComponent
        panel.nameFieldStringValue = defaultName.isEmpty || defaultName == "/" ? "\(sandbox.id)-artifact" : defaultName
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                actionFeedback = await store.copySandboxFiles(
                    sandboxName: sandbox.id,
                    direction: .sandboxToHost,
                    hostPath: url.path,
                    containerPath: src
                )
            }
        }
    }

    private func exportFilesystemTar() {
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "\(sandbox.id)-rootfs.tar"
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                actionFeedback = await store.exportAgentSandbox(name: sandbox.id, outputPath: url.path)
            }
        }
    }
}

// MARK: - 3. Ephemeral Zero-Mount Task Runner & Local OCI Image Manager Sub-Tab

struct SandboxTasksAndImagesTab: View {
    @ObservedObject var store: LimenDesktopStore
    @Binding var actionFeedback: String?
    let onUseImageInCreator: (String) -> Void

    @State private var taskImage = "alpine:latest"
    @State private var taskPreset: SandboxSecurityPreset = .airgapped
    @State private var taskCommand = "uname -a && id && ls -la /tmp/work"
    @State private var taskWorkdir = "/tmp/work"
    @State private var taskTimeout: Double = 60
    @State private var stageInItems: [SandboxStageMapping] = []
    @State private var stageOutContainerPath = ""
    @State private var stageOutHostPath = ""
    @State private var stageOutItems: [SandboxStageMapping] = []
    @State private var taskError: String?

    @State private var pullImageRef = ""
    private static let quickPullRefs = ["alpine:latest", "ubuntu:24.04", "python:3.12-slim", "node:22-slim"]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                SectionCard(
                    title: "Zero-Mount Ephemeral Task Runner",
                    subtitle: "Spins up a fresh VM with zero host bind mounts, stages files via cp, executes with a timeout, destroys the VM, and emits a SHA-256 receipt"
                ) {
                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 9) {
                        GridRow {
                            Text("Image & Preset").font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 8) {
                                TextField("alpine:latest", text: $taskImage)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                                Picker("", selection: $taskPreset) {
                                    Text("Air-Gapped").tag(SandboxSecurityPreset.airgapped)
                                    Text("Default NAT").tag(SandboxSecurityPreset.workspaceRW)
                                }
                                .labelsHidden()
                                .frame(width: 140)
                                Stepper("Timeout \(Int(taskTimeout))s", value: $taskTimeout, in: 5...600, step: 15)
                                    .font(.caption)
                            }
                        }

                        GridRow {
                            Text("Stage In (cp)").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 5) {
                                Button {
                                    addStageInViaPanel()
                                } label: {
                                    Label("Add Input File/Folder…", systemImage: "plus.circle")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)

                                ForEach($stageInItems) { $item in
                                    HStack(spacing: 6) {
                                        Text(item.hostPath)
                                            .font(.system(.caption2, design: .monospaced))
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Text("→").foregroundStyle(.secondary)
                                        TextField("/tmp/work/...", text: $item.containerPath)
                                            .textFieldStyle(.roundedBorder)
                                            .font(.system(.caption2, design: .monospaced))
                                            .frame(width: 190)
                                        Button {
                                            stageInItems.removeAll { $0.id == item.id }
                                        } label: {
                                            Image(systemName: "trash").foregroundStyle(.red)
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                }
                            }
                        }

                        GridRow {
                            Text("Stage Out (cp)").font(.caption).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 5) {
                                HStack(spacing: 6) {
                                    TextField("Container artifact (e.g. /tmp/work/out.json)", text: $stageOutContainerPath)
                                        .textFieldStyle(.roundedBorder)
                                        .font(.system(.caption, design: .monospaced))
                                    Text("→").foregroundStyle(.secondary)
                                    TextField("Host path (e.g. ~/Downloads/out.json)", text: $stageOutHostPath)
                                        .textFieldStyle(.roundedBorder)
                                        .font(.system(.caption, design: .monospaced))
                                    Button("Add") {
                                        let c = stageOutContainerPath.trimmingCharacters(in: .whitespacesAndNewlines)
                                        let h = stageOutHostPath.trimmingCharacters(in: .whitespacesAndNewlines)
                                        guard !c.isEmpty, !h.isEmpty else { return }
                                        stageOutItems.append(SandboxStageMapping(hostPath: h, containerPath: c))
                                        stageOutContainerPath = ""
                                        stageOutHostPath = ""
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                ForEach(stageOutItems) { item in
                                    HStack(spacing: 6) {
                                        Text("\(item.containerPath) → \(item.hostPath)")
                                            .font(.system(.caption2, design: .monospaced))
                                        Spacer()
                                        Button {
                                            stageOutItems.removeAll { $0.id == item.id }
                                        } label: {
                                            Image(systemName: "trash").foregroundStyle(.red)
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                }
                            }
                        }

                        GridRow {
                            Text("Command").font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 8) {
                                TextField("Shell command (runs in /tmp/work)", text: $taskCommand)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                                    .onSubmit { executeEphemeralTask() }

                                Button {
                                    executeEphemeralTask()
                                } label: {
                                    if store.isPerformingSandboxAction {
                                        ProgressView().controlSize(.small)
                                    } else {
                                        Label("Run Ephemeral Task", systemImage: "bolt.shield.fill")
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(taskCommand.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                          || !store.containerRuntimeState.isReady
                                          || store.isPerformingSandboxAction)
                            }
                        }
                    }

                    if let taskError {
                        Text(taskError).font(.caption).foregroundStyle(.red)
                    }

                    if let r = store.lastTaskReceipt {
                        Divider()
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                StatusPill(text: "EXIT \(r.exitCode)", color: r.exitCode == 0 ? .green : .red)
                                StatusPill(text: r.destroyed ? "VM DESTROYED" : "CLEANUP WARN", color: r.destroyed ? .teal : .orange)
                                Text(String(format: "%.0f ms", r.durationMs))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .monospacedDigit()
                                Spacer()
                                Text("receipt sha256:\(r.receiptSHA256.prefix(16))…")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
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

                SectionCard(
                    title: "Local OCI Container Images",
                    subtitle: "Manage cached Apple Container images and committed sandbox snapshots"
                ) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            TextField("Image reference (e.g. python:3.12-slim)", text: $pullImageRef)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.caption, design: .monospaced))
                            Button {
                                let ref = pullImageRef.trimmingCharacters(in: .whitespacesAndNewlines)
                                guard !ref.isEmpty else { return }
                                Task {
                                    actionFeedback = await store.pullContainerImage(reference: ref)
                                    pullImageRef = ""
                                }
                            } label: {
                                Label("Pull Image", systemImage: "arrow.down.circle.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(pullImageRef.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                      || !store.containerRuntimeState.isReady
                                      || store.isPerformingSandboxAction)

                            Button {
                                Task { actionFeedback = await store.pruneContainerImages() }
                            } label: {
                                Label("Prune Unused", systemImage: "sparkles")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(!store.containerRuntimeState.isReady || store.isPerformingSandboxAction)
                        }

                        HStack(spacing: 6) {
                            Text("Quick Pull:").font(.caption2).foregroundStyle(.secondary)
                            ForEach(Self.quickPullRefs, id: \.self) { ref in
                                Button(ref) { pullImageRef = ref }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                            }
                        }

                        Divider()

                        if store.containerImages.isEmpty {
                            Text(store.containerRuntimeState.isReady
                                 ? "No cached OCI images yet. Pull an image above or commit a running sandbox."
                                 : "Start the Apple Container service to view or pull images.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(store.containerImages) { img in
                                HStack(spacing: 10) {
                                    Image(systemName: "shippingbox.fill").foregroundStyle(.blue)
                                    Text(img.reference)
                                        .font(.system(.subheadline, design: .monospaced))
                                        .fontWeight(.medium)
                                    if let arch = img.architecture {
                                        StatusPill(text: arch.uppercased(), color: .secondary)
                                    }
                                    if let size = img.sizeBytes {
                                        Text(LimenCore.formatBytes(size))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .monospacedDigit()
                                    }
                                    Spacer()
                                    Button("Use in Task") {
                                        taskImage = img.reference
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)

                                    Button("Use in Creator") {
                                        onUseImageInCreator(img.reference)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)

                                    Button(role: .destructive) {
                                        Task { actionFeedback = await store.deleteContainerImage(reference: img.reference) }
                                    } label: {
                                        Image(systemName: "trash")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .disabled(store.isPerformingSandboxAction)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                }
            }
            .padding(16)
        }
    }

    private func addStageInViaPanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Stage Input"
        if panel.runModal() == .OK, let url = panel.url {
            stageInItems.append(SandboxStageMapping(
                hostPath: url.path,
                containerPath: "/tmp/work/\(url.lastPathComponent)"
            ))
        }
    }

    private func executeEphemeralTask() {
        taskError = nil
        let cmd = taskCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cmd.isEmpty else { return }
        let spec = SandboxEphemeralTaskSpec(
            image: taskImage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "alpine:latest" : taskImage.trimmingCharacters(in: .whitespacesAndNewlines),
            preset: taskPreset,
            command: ["/bin/sh", "-c", cmd],
            stageIn: stageInItems,
            stageOut: stageOutItems,
            workdir: taskWorkdir,
            timeoutSeconds: taskTimeout
        )
        Task {
            let res = await store.runEphemeralAgentTask(spec)
            switch res {
            case .success(let r):
                actionFeedback = "Ephemeral task finished (exit \(r.exitCode), VM destroyed=\(r.destroyed))."
            case .failure(let err):
                taskError = err.localizedDescription
            }
        }
    }
}

// MARK: - 4. Compact Sudo Capture Sheet for Glass-Box Sandbox Capture

struct SandboxCapturePasswordSheet: View {
    @ObservedObject var captureController: LiveCaptureController
    let packetStore: PacketAnalyzerStore
    @State private var password = ""
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "waveform.and.magnifyingglass")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Packet Capture Authentication")
                        .font(.headline)
                    Text("Interface: \(captureController.selectedInterface) • Filter: \(captureController.bpfFilter)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Toggle("Grant session /dev/bpf* read access until reboot (avoids future prompts)", isOn: $captureController.grantBPFAccessOnAuth)
                .font(.caption)

            SecureField("macOS Administrator Password", text: $password)
                .textFieldStyle(.roundedBorder)
                .focused($isFocused)
                .disabled(captureController.isAuthenticating)
                .onSubmit { submit() }

            if let err = captureController.authErrorMessage {
                Text(err).font(.caption).foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    password = ""
                    captureController.cancelPasswordPrompt()
                }
                .keyboardShortcut(.cancelAction)

                Button(captureController.isAuthenticating ? "Starting…" : "Start Capture") {
                    submit()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || captureController.isAuthenticating)
            }
        }
        .padding(20)
        .frame(width: 420)
        .onAppear { isFocused = true }
    }

    private func submit() {
        let pw = password
        guard !pw.isEmpty else { return }
        password = ""
        captureController.submitSudoPassword(pw, into: packetStore)
    }
}
