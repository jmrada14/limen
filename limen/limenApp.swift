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

    private var menuBarSystemImage: String {
        if desktopStore.isLockdownEnabled {
            return "lock.shield.fill"
        }
        if !desktopStore.activeAnomalies.isEmpty || !desktopStore.threatIntelHits.isEmpty {
            return "exclamationmark.shield.fill"
        }
        if desktopStore.privacyState?.cameraActive == true || desktopStore.privacyState?.microphoneActive == true {
            return "eye.trianglebadge.exclamationmark"
        }
        return "shield.lefthalf.filled"
    }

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
            MenuBarHUDView(store: desktopStore) { targetSection in
                if let targetSection {
                    desktopStore.selectedSection = targetSection
                }
                NSApplication.shared.activate(ignoringOtherApps: true)
                openWindow(id: "desktop")
            }
        } label: {
            Image(systemName: menuBarSystemImage)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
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
