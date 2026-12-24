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
        NavigationSplitView {
            List(DesktopSection.allCases, selection: $store.selectedSection) { section in
                HStack(spacing: 8) {
                    Image(systemName: section.icon)
                        .frame(width: 18)
                        .foregroundStyle(section == .anomalies && !store.activeAnomalies.isEmpty ? .red : .accentColor)
                    Text(section.rawValue)
                        .font(.system(.body, weight: store.selectedSection == section ? .semibold : .regular))
                    Spacer()
                    if section == .anomalies && !store.activeAnomalies.isEmpty {
                        Text("\(store.activeAnomalies.count)")
                            .font(.system(size: 10, weight: .bold))
                            .monospacedDigit()
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.red.opacity(0.18), in: Capsule())
                            .foregroundStyle(.red)
                    }
                }
                .padding(.vertical, 2)
                .tag(section)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 195, ideal: 215, max: 250)
            .safeAreaInset(edge: .bottom) {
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
        } detail: {
            Group {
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
                case .packets:
                    PacketAnalyzerView(store: packetStore)
                case .assistant:
                    AIAssistantView(assistant: aiAssistant, desktopStore: store, packetStore: packetStore)
                }
            }
            .navigationTitle("Limen — \(store.selectedSection.rawValue)")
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
            store.isAppActive = NSApplication.shared.isActive
            store.startMonitoring()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            store.isAppActive = true
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            store.isAppActive = false
        }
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
