//
//  limenApp.swift
//  limen
//
//  Native macOS SwiftUI desktop app and menu bar companion for defensive network security
//  and real-time anomaly analysis.
//

import AppKit
import SwiftUI

@main
struct LimenApp: App {
    @StateObject private var desktopStore = LimenDesktopStore()
    @StateObject private var packetStore = PacketAnalyzerStore()
    @StateObject private var aiAssistant = LimenAIAssistant()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup("Limen", id: "desktop") {
            LimenDesktopView(store: desktopStore, packetStore: packetStore, aiAssistant: aiAssistant)
        }
        .defaultSize(width: 1160, height: 740)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("Security") {
                Button("Overview") { desktopStore.selectedSection = .overview }
                    .keyboardShortcut("1", modifiers: .command)
                Button("Anomaly Center") { desktopStore.selectedSection = .anomalies }
                    .keyboardShortcut("2", modifiers: .command)
                Button("Network & Diagnostics") { desktopStore.selectedSection = .network }
                    .keyboardShortcut("3", modifiers: .command)
                Button("Ports & Processes") { desktopStore.selectedSection = .surface }
                    .keyboardShortcut("4", modifiers: .command)
                Button("Wi-Fi Security") { desktopStore.selectedSection = .wifi }
                    .keyboardShortcut("5", modifiers: .command)
                Button("Packet Analyzer") { desktopStore.selectedSection = .packets }
                    .keyboardShortcut("6", modifiers: .command)
                Button("AI Assistant") { desktopStore.selectedSection = .assistant }
                    .keyboardShortcut("7", modifiers: .command)
                Button("Host Security") { desktopStore.selectedSection = .hostSecurity }
                    .keyboardShortcut("8", modifiers: .command)
                Button("Active Defense") { desktopStore.selectedSection = .activeDefense }
                    .keyboardShortcut("9", modifiers: .command)
                Button("Agent Sandboxes") { desktopStore.selectedSection = .sandboxes }
                    .keyboardShortcut("0", modifiers: .command)
                Divider()
                Button(desktopStore.isMonitoring ? "Pause Monitoring" : "Resume Monitoring") {
                    desktopStore.toggleMonitoring()
                }
                .keyboardShortcut("p", modifiers: [.command, .shift])
            }
        }

        MenuBarExtra {
            MenuBarSummaryView(store: desktopStore) {
                NSApplication.shared.activate(ignoringOtherApps: true)
                openWindow(id: "desktop")
            }
        } label: {
            Image(systemName: desktopStore.activeAnomalies.isEmpty ? "shield.lefthalf.filled" : "exclamationmark.shield.fill")
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
        }
    }
}

private struct MenuBarSummaryView: View {
    @ObservedObject var store: LimenDesktopStore
    let onOpenDesktop: () -> Void

    private var scoreColor: Color {
        switch store.defensiveScore {
        case 85...100: return .green
        case 60..<85: return .orange
        default: return .red
        }
    }

    private var topListeningPorts: [DetailedPort] {
        Array(store.detailedPorts.filter { $0.state == .listening }.prefix(5))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Header + Defensive Score
            HStack {
                Label("Limen", systemImage: "shield.lefthalf.filled")
                    .font(.headline)
                Spacer()
                StatusPill(text: "SCORE \(store.defensiveScore)/100", color: scoreColor)
            }

            // Live Throughput + Anomalies Summary
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Throughput")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text("↓ \(LimenCore.formatBytesPerSecond(store.networkStats?.bytesInPerSecond ?? 0))")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.cyan)
                    Text("↑ \(LimenCore.formatBytesPerSecond(store.networkStats?.bytesOutPerSecond ?? 0))")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.indigo)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))

                Button {
                    store.selectedSection = .anomalies
                    onOpenDesktop()
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Anomalies")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("\(store.activeAnomalies.count)")
                            .font(.system(size: 20, weight: .semibold, design: .rounded))
                            .monospacedDigit()
                            .foregroundStyle(store.activeAnomalies.isEmpty ? .green : (store.highOrCriticalAnomalyCount > 0 ? .red : .orange))
                        Text(store.activeAnomalies.isEmpty ? "All clear" : "Active alerts")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            Divider()

            // Top Listening Ports
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text("Listening Ports")
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(store.listeningPortCount) total")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }

                if topListeningPorts.isEmpty {
                    Text("No listening ports detected.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 2)
                } else {
                    ForEach(topListeningPorts) { port in
                        Button {
                            store.navigateToPort(portNumber: port.number)
                            onOpenDesktop()
                        } label: {
                            HStack(spacing: 6) {
                                Text(":\(port.number)")
                                    .font(.system(.caption, design: .monospaced))
                                    .fontWeight(.semibold)
                                    .frame(width: 50, alignment: .leading)
                                Text(port.processName ?? "unknown")
                                    .font(.caption)
                                    .lineLimit(1)
                                Spacer()
                                if port.isLANExposed {
                                    StatusPill(text: "LAN", color: .orange)
                                }
                            }
                            .padding(.vertical, 2)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            Divider()

            // Actions
            HStack(spacing: 8) {
                Button {
                    onOpenDesktop()
                } label: {
                    Label("Open Limen Desktop", systemImage: "macwindow")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Button("Quit") {
                    NSApplication.shared.terminate(nil)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(12)
        .frame(width: 280)
        .onAppear {
            store.startMonitoring()
        }
    }
}

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettingsView()
                .tabItem {
                    Label("General", systemImage: "gear")
                }

            ProcessSettingsView()
                .tabItem {
                    Label("Processes", systemImage: "cpu")
                }

            NetworkSettingsView()
                .tabItem {
                    Label("Network", systemImage: "network")
                }
        }
        .frame(width: 450, height: 300)
    }
}

struct GeneralSettingsView: View {
    @AppStorage("launchAtLogin") private var launchAtLogin = false

    var body: some View {
        Form {
            Toggle("Launch at Login", isOn: $launchAtLogin)
        }
        .padding()
    }
}

struct ProcessSettingsView: View {
    @AppStorage("refreshInterval") private var refreshInterval = 2.0

    var body: some View {
        Form {
            Slider(value: $refreshInterval, in: 1...10, step: 1) {
                Text("Refresh Interval: \(Int(refreshInterval))s")
            }
        }
        .padding()
    }
}

struct NetworkSettingsView: View {
    @AppStorage("monitorAllConnections") private var monitorAllConnections = true

    var body: some View {
        Form {
            Toggle("Monitor All Connections", isOn: $monitorAllConnections)
        }
        .padding()
    }
}
