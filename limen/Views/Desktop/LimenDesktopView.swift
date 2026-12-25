//
//  LimenDesktopView.swift
//  limen
//
//  Root NavigationSplitView for the Limen macOS defensive network security desktop app.
//

import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct LimenDesktopView: View {
    @ObservedObject var store: LimenDesktopStore
    @ObservedObject var packetStore: PacketAnalyzerStore
    @ObservedObject var aiAssistant: LimenAIAssistant

    var body: some View {
        Group {
            if store.isShowcaseMode {
                HStack(spacing: 0) {
                    showcaseSidebar
                        .frame(width: 222)
                        .background(Color(red: 0.11, green: 0.11, blue: 0.125))
                    Divider()
                    detailContent
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                .navigationTitle("Limen — \(store.selectedSection.rawValue)")
            } else {
                NavigationSplitView {
                    List(DesktopSection.allCases, selection: $store.selectedSection) { section in
                        sidebarRowContent(for: section)
                            .tag(section)
                    }
                    .listStyle(.sidebar)
                    .navigationSplitViewColumnWidth(min: 195, ideal: 215, max: 250)
                    .safeAreaInset(edge: .bottom) {
                        sidebarFooter
                    }
                } detail: {
                    detailContent
                        .navigationTitle("Limen — \(store.selectedSection.rawValue)")
                }
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                Menu {
                    ForEach([1.0, 2.0, 5.0, 10.0], id: \.self) { sec in
                        Button("Every \(Int(sec))s") {
                            store.refreshInterval = sec
                        }
                    }
                } label: {
                    Label("\(Int(store.refreshInterval))s", systemImage: "timer")
                }
                .help("Refresh Interval")

                Button {
                    store.toggleMonitoring()
                } label: {
                    Label(store.isMonitoring ? "Pause" : "Resume", systemImage: store.isMonitoring ? "pause.fill" : "play.fill")
                }
                .help(store.isMonitoring ? "Pause Live Monitoring" : "Resume Live Monitoring")

                Button {
                    Task { await store.refreshAll() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .keyboardShortcut("r", modifiers: .command)
                .help("Refresh Now (⌘R)")

                Button {
                    exportSecurityReport()
                } label: {
                    Label("Export Report", systemImage: "square.and.arrow.up")
                }
                .help("Export Security Posture Report (JSON)")
            }
        }
        .frame(minWidth: 960, minHeight: 620)
        .onAppear {
            if let exportDir = ScreenshotShowcaseExporter.exportDirectoryFromCommandLine() {
                Task { @MainActor in
                    await ScreenshotShowcaseExporter.run(
                        outputDirectory: exportDir,
                        store: store,
                        packetStore: packetStore,
                        aiAssistant: aiAssistant
                    )
                }
                return
            }
            store.isAppActive = NSApplication.shared.isActive
            store.startMonitoring()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            store.isAppActive = true
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            store.isAppActive = false
        }
        .sheet(isPresented: $store.showFirewallPasswordSheet) {
            FirewallPasswordSheet(store: store)
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        switch store.selectedSection {
        case .overview:
            OverviewView(store: store, packetStore: packetStore)
        case .anomalies:
            AnomaliesView(store: store)
        case .network:
            NetworkSecurityView(store: store)
        case .surface:
            SurfaceControlView(store: store)
        case .wifi:
            WiFiSecurityView(store: store)
        case .hostSecurity:
            HostSecurityView(store: store)
        case .activeDefense:
            ActiveDefenseView(store: store, packetStore: packetStore)
        case .sandboxes:
            AgentSandboxesView(store: store, packetStore: packetStore)
        case .packets:
            PacketAnalyzerView(store: packetStore, desktopStore: store)
        case .assistant:
            AIAssistantView(assistant: aiAssistant, desktopStore: store, packetStore: packetStore)
        }
    }

    private var showcaseSidebar: some View {
        VStack(alignment: .leading, spacing: 3) {
            ForEach(DesktopSection.allCases) { section in
                let isSelected = (store.selectedSection == section)
                sidebarRowContent(for: section)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                        isSelected ? Color.accentColor.opacity(0.24) : Color.clear,
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
            }
            Spacer()
            sidebarFooter
        }
        .padding(.top, 10)
        .padding(.horizontal, 8)
    }

    private func sidebarRowContent(for section: DesktopSection) -> some View {
        HStack(spacing: 8) {
            Image(systemName: section.icon)
                .frame(width: 18)
                .foregroundStyle(section == .anomalies && !store.activeAnomalies.isEmpty ? .red : .accentColor)
            Text(section.rawValue)
                .font(.system(.body, weight: store.selectedSection == section ? .semibold : .regular))
                .lineLimit(1)
            Spacer()
            if section == .anomalies && !store.activeAnomalies.isEmpty {
                Text("\(store.activeAnomalies.count)")
                    .font(.system(size: 10, weight: .bold))
                    .monospacedDigit()
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Color.red.opacity(0.18), in: Capsule())
                    .foregroundStyle(.red)
            } else if section == .hostSecurity && store.hostSecurityWarningCount > 0 {
                Text("\(store.hostSecurityWarningCount)")
                    .font(.system(size: 10, weight: .bold))
                    .monospacedDigit()
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Color.orange.opacity(0.18), in: Capsule())
                    .foregroundStyle(.orange)
            } else if section == .activeDefense && store.activeDefenseBadgeCount > 0 {
                Text("\(store.activeDefenseBadgeCount)")
                    .font(.system(size: 10, weight: .bold))
                    .monospacedDigit()
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background((store.isLockdownEnabled ? Color.red : Color.purple).opacity(0.18), in: Capsule())
                    .foregroundStyle(store.isLockdownEnabled ? .red : .purple)
            } else if section == .sandboxes && store.runningSandboxCount > 0 {
                Text("\(store.runningSandboxCount)")
                    .font(.system(size: 10, weight: .bold))
                    .monospacedDigit()
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Color.green.opacity(0.18), in: Capsule())
                    .foregroundStyle(.green)
            }
        }
        .padding(.vertical, 2)
    }

    private var sidebarFooter: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider()
            HStack(spacing: 6) {
                Circle()
                    .fill(store.isMonitoring ? Color.green : Color.secondary)
                    .frame(width: 7, height: 7)
                Text(store.isMonitoring ? "Live Monitoring" : "Paused")
                    .font(.caption2)
                    .fontWeight(.medium)
                Spacer()
                if let updated = store.lastUpdated {
                    Text(updated.formatted(date: .omitted, time: .standard))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            Text("\(store.hardwareProfile.cpuBrand) • \(store.hardwareProfile.performanceCores)P+\(store.hardwareProfile.efficiencyCores)E")
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private func exportSecurityReport() {
        guard let data = store.exportSecurityReportJSON() else {
            store.statusBanner = "Failed to encode security report."
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        let stamp = ISO8601DateFormatter().string(from: Date()).replacingOccurrences(of: ":", with: "-")
        panel.nameFieldStringValue = "limen-security-report-\(stamp).json"
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url, options: .atomic)
                store.statusBanner = "Exported security report to \(url.lastPathComponent)."
            } catch {
                store.statusBanner = "Export failed: \(error.localizedDescription)"
            }
        }
    }
}

private struct FirewallPasswordSheet: View {
    @ObservedObject var store: LimenDesktopStore
    @State private var password = ""
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "flame.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Administrator Password Required")
                        .font(.headline)
                    Text("PF Anchor: \(FirewallContainmentService.pfAnchorName)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Text(store.pendingFirewallDescription.isEmpty
                 ? "Modifying macOS PF firewall rules requires sudo authentication. Your password is used once and never stored."
                 : store.pendingFirewallDescription)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            SecureField("macOS Password", text: $password)
                .textFieldStyle(.roundedBorder)
                .focused($isFocused)
                .disabled(store.isApplyingFirewall)
                .onSubmit { submit() }

            if let err = store.firewallAuthError {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    Text(err).font(.caption).foregroundStyle(.red)
                }
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    password = ""
                    store.cancelFirewallPasswordPrompt()
                }
                .keyboardShortcut(.cancelAction)

                Button {
                    submit()
                } label: {
                    HStack(spacing: 6) {
                        if store.isApplyingFirewall {
                            ProgressView().controlSize(.small)
                        }
                        Text(store.isApplyingFirewall ? "Applying…" : "Authenticate & Apply")
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || store.isApplyingFirewall)
            }
        }
        .padding(20)
        .frame(width: 400)
        .onAppear { isFocused = true }
        .onDisappear { password = "" }
    }

    private func submit() {
        let pw = password
        guard !pw.isEmpty, !store.isApplyingFirewall else { return }
        password = ""
        store.submitFirewallSudoPassword(pw)
    }
}
