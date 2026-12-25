//
//  MenuBarHUDView.swift
//  limen
//
//  Modernized macOS Menu Bar Security & Agent Sandbox Command HUD.
//  Surfaces live defensive score, Mic/Camera privacy indicators, RX/TX throughput,
//  1-click PF Emergency Lockdown / Port Shield / IP Block (with inline sudo auth),
//  and live Apple Container Agent Sandbox controls (Start/Stop/Quarantine/TTL).
//

import AppKit
import SwiftUI

struct MenuBarHUDView: View {
    @ObservedObject var store: LimenDesktopStore
    let onOpenDesktop: (DesktopSection?) -> Void

    @State private var activeTab: HUDTab = .sandboxes
    @State private var sudoPassword: String = ""

    enum HUDTab: String, CaseIterable {
        case sandboxes = "Sandboxes"
        case ports = "Ports"
        case sockets = "Sockets"
    }

    private var scoreColor: Color {
        switch store.defensiveScore {
        case 85...100: return .green
        case 60..<85: return .orange
        default: return .red
        }
    }

    private var totalAlertCount: Int {
        store.activeAnomalies.count + store.threatIntelHits.count + store.networkThreats.count
    }

    private var sortedSandboxes: [AgentSandboxInstance] {
        store.sandboxes.sorted { lhs, rhs in
            if lhs.isRunning != rhs.isRunning { return lhs.isRunning && !rhs.isRunning }
            return lhs.id < rhs.id
        }
    }

    private var prioritizedPorts: [DetailedPort] {
        store.detailedPorts
            .filter { $0.state == .listening }
            .sorted { lhs, rhs in
                if lhs.isLANExposed != rhs.isLANExposed { return lhs.isLANExposed && !rhs.isLANExposed }
                return lhs.number < rhs.number
            }
    }

    private var externalConnections: [DesktopConnectionRow] {
        var seen = Set<String>()
        return store.connectionRows.filter { row in
            guard row.state == .established,
                  row.remoteAddress != "127.0.0.1",
                  row.remoteAddress != "::1",
                  row.remoteAddress != "*" else {
                return false
            }
            return seen.insert("\(row.processName ?? "-")|\(row.remoteAddress):\(row.remotePort)").inserted
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            headerSection
            telemetryAndPrivacyStrip
            containmentBar

            if store.showFirewallPasswordSheet {
                inlineFirewallAuthCard
            }

            Divider()

            Picker("HUD View", selection: $activeTab) {
                Text("Sandboxes (\(store.runningSandboxCount))").tag(HUDTab.sandboxes)
                Text("Ports (\(store.listeningPortCount))").tag(HUDTab.ports)
                Text("Sockets (\(store.externalConnectionCount))").tag(HUDTab.sockets)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)

            Group {
                switch activeTab {
                case .sandboxes:
                    sandboxesPane
                case .ports:
                    portsPane
                case .sockets:
                    socketsPane
                }
            }

            Divider()
            quickJumpStrip
            footerBar
        }
        .padding(12)
        .frame(width: 364)
        .onAppear {
            store.startMonitoring()
            Task {
                await store.refreshSandboxes()
            }
        }
    }

    // MARK: - Header & Privacy Indicators

    private var headerSection: some View {
        HStack(spacing: 6) {
            Image(systemName: store.isLockdownEnabled ? "lock.shield.fill" : "shield.lefthalf.filled")
                .foregroundStyle(store.isLockdownEnabled ? .red : scoreColor)
            Text("Limen")
                .font(.headline)
                .fontWeight(.semibold)

            if let priv = store.privacyState {
                if priv.cameraActive {
                    StatusPill(text: "CAM", color: .red)
                }
                if priv.microphoneActive {
                    StatusPill(text: "MIC", color: .orange)
                }
                if !priv.activeTunnelInterfaces.isEmpty {
                    StatusPill(text: "VPN", color: .teal)
                }
            }

            Spacer()

            StatusPill(text: "SCORE \(store.defensiveScore)", color: scoreColor)

            Button {
                store.toggleMonitoring()
            } label: {
                Image(systemName: store.isMonitoring ? "pause.circle" : "play.circle.fill")
                    .foregroundStyle(store.isMonitoring ? Color.secondary : Color.green)
            }
            .buttonStyle(.borderless)
            .help(store.isMonitoring ? "Pause live polling" : "Resume live polling")
        }
    }

    // MARK: - Throughput & Alerts Strip

    private var telemetryAndPrivacyStrip: some View {
        HStack(spacing: 8) {
            Button {
                onOpenDesktop(.network)
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Live Throughput")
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
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Button {
                onOpenDesktop(!store.threatIntelHits.isEmpty || !store.networkThreats.isEmpty ? .activeDefense : .anomalies)
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Alerts & NIDS")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    HStack(alignment: .firstTextBaseline, spacing: 5) {
                        Text("\(totalAlertCount)")
                            .font(.system(size: 18, weight: .semibold, design: .rounded))
                            .monospacedDigit()
                            .foregroundStyle(totalAlertCount == 0 ? .green : (store.highOrCriticalAnomalyCount > 0 || !store.threatIntelHits.isEmpty ? .red : .orange))
                        if !store.baselineDrifts.isEmpty {
                            StatusPill(text: "\(store.baselineDrifts.count) DRIFT", color: .orange)
                        }
                    }
                    Text(totalAlertCount == 0 ? "No active threats" : "\(store.activeAnomalies.count) anom • \(store.networkThreats.count + store.threatIntelHits.count) NIDS/IOC")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }

    // MARK: - PF Active Containment Bar

    private var containmentBar: some View {
        let activeSandboxPolicies = store.sandboxPolicies.values.filter(\.hasActiveRestrictions).count
        return HStack(spacing: 8) {
            Image(systemName: store.isLockdownEnabled ? "flame.fill" : "shield.checkered")
                .foregroundStyle(store.isLockdownEnabled ? .red : .teal)
                .font(.caption)

            VStack(alignment: .leading, spacing: 1) {
                Text(store.isLockdownEnabled ? "EMERGENCY LOCKDOWN ACTIVE" : "PF Containment (\(FirewallContainmentService.pfAnchorName))")
                    .font(.caption2)
                    .fontWeight(.semibold)
                    .foregroundStyle(store.isLockdownEnabled ? .red : .primary)
                Text("\(store.firewallRules.count) host rule(s) • \(activeSandboxPolicies) sandbox policy set(s)")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            if !store.firewallRules.isEmpty || store.isLockdownEnabled {
                Button("Flush") {
                    store.requestFlushFirewallRules()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .help("Flush host PF rules and disable lockdown")
            }

            Button {
                store.requestToggleLockdown(!store.isLockdownEnabled)
            } label: {
                Text(store.isLockdownEnabled ? "Unlock" : "Lockdown")
            }
            .buttonStyle(.borderedProminent)
            .tint(store.isLockdownEnabled ? .orange : .red)
            .controlSize(.mini)
            .disabled(store.isApplyingFirewall)
        }
        .padding(8)
        .background((store.isLockdownEnabled ? Color.red : Color.teal).opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    private var inlineFirewallAuthCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(store.pendingFirewallDescription.isEmpty ? "Administrator password required for /sbin/pfctl:" : store.pendingFirewallDescription)
                .font(.caption2)
                .fontWeight(.medium)
                .lineLimit(2)

            HStack(spacing: 6) {
                SecureField("macOS Password", text: $sudoPassword)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .onSubmit {
                        let pw = sudoPassword
                        sudoPassword = ""
                        store.submitFirewallSudoPassword(pw)
                    }

                Button("Apply") {
                    let pw = sudoPassword
                    sudoPassword = ""
                    store.submitFirewallSudoPassword(pw)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.mini)
                .disabled(sudoPassword.isEmpty || store.isApplyingFirewall)

                Button("Cancel") {
                    sudoPassword = ""
                    store.cancelFirewallPasswordPrompt()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }

            if let err = store.firewallAuthError {
                Text(err).font(.caption2).foregroundStyle(.red)
            }
        }
        .padding(8)
        .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Tab 1: Agent Sandboxes (`⌘0`)

    private var sandboxesPane: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                StatusPill(
                    text: "RUNTIME: \(store.containerRuntimeState.status.rawValue.uppercased())",
                    color: store.containerRuntimeState.isReady ? .green : .orange
                )
                Spacer()
                if store.containerRuntimeState.status == .serviceStopped {
                    Button("Start Service") {
                        Task { _ = await store.startContainerService() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                    .disabled(store.isPerformingSandboxAction)
                }
                Button("Open ⌘0") {
                    onOpenDesktop(.sandboxes)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }

            if sortedSandboxes.isEmpty {
                Text(store.containerRuntimeState.isReady
                     ? "No agent sandboxes created yet. Open ⌘0 to launch an isolated VM."
                     : store.containerRuntimeState.detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 5) {
                        ForEach(sortedSandboxes.prefix(6)) { s in
                            let pol = store.sandboxPolicies[s.id]
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(s.isRunning ? Color.green : Color.secondary)
                                    .frame(width: 7, height: 7)

                                Button {
                                    onOpenDesktop(.sandboxes)
                                } label: {
                                    VStack(alignment: .leading, spacing: 1) {
                                        HStack(spacing: 4) {
                                            Text(s.id)
                                                .font(.system(.caption, design: .monospaced))
                                                .fontWeight(.semibold)
                                                .lineLimit(1)
                                            if let pol, pol.hasActiveRestrictions {
                                                StatusPill(
                                                    text: pol.egressMode == .quarantined ? "QUARANTINED" : pol.egressMode.rawValue.uppercased(),
                                                    color: pol.egressMode == .quarantined ? .red : .teal
                                                )
                                            }
                                            if let rem = s.remainingTTLSeconds() {
                                                StatusPill(
                                                    text: rem <= 0 ? "EXP" : AppleContainerService.formatTTLDuration(rem),
                                                    color: rem <= 0 ? .red : .orange
                                                )
                                            }
                                        }
                                        Text("\(s.image) • \(s.ipAddress ?? s.status)")
                                            .font(.system(size: 10))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)

                                Spacer()

                                if s.isRunning {
                                    if s.ipAddress != nil && pol?.egressMode != .quarantined {
                                        Button {
                                            store.quarantineAgentSandbox(instance: s)
                                        } label: {
                                            Image(systemName: "flame.fill")
                                                .foregroundStyle(.red)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                        .help("Quarantine sandbox VM IP via PF")
                                    }

                                    Button {
                                        Task { _ = await store.stopAgentSandbox(name: s.id) }
                                    } label: {
                                        Image(systemName: "stop.fill")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .disabled(store.isPerformingSandboxAction)
                                    .help("Stop sandbox VM")
                                } else {
                                    Button {
                                        Task { _ = await store.startAgentSandbox(name: s.id) }
                                    } label: {
                                        Image(systemName: "play.fill")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .disabled(store.isPerformingSandboxAction)
                                    .help("Start sandbox VM")
                                }
                            }
                            .padding(.horizontal, 7)
                            .padding(.vertical, 4)
                            .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 7))
                        }
                    }
                }
                .frame(maxHeight: 165)
            }
        }
    }

    // MARK: - Tab 2: Listening Ports (`⌘4`)

    private var portsPane: some View {
        VStack(alignment: .leading, spacing: 5) {
            if prioritizedPorts.isEmpty {
                Text("No listening ports detected.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(prioritizedPorts.prefix(7)) { port in
                            HStack(spacing: 6) {
                                Button {
                                    store.navigateToPort(portNumber: port.number)
                                    onOpenDesktop(nil)
                                } label: {
                                    HStack(spacing: 6) {
                                        Text(":\(port.number)")
                                            .font(.system(.caption, design: .monospaced))
                                            .fontWeight(.semibold)
                                            .frame(width: 52, alignment: .leading)
                                        Text(port.processName ?? "unknown")
                                            .font(.caption)
                                            .lineLimit(1)
                                        Spacer()
                                        StatusPill(
                                            text: port.isLANExposed ? "LAN" : "LOCAL",
                                            color: port.isLANExposed ? .orange : .green
                                        )
                                    }
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)

                                if port.isLANExposed {
                                    Button("Shield") {
                                        store.requestShieldPort(
                                            port.number,
                                            proto: port.proto.rawValue,
                                            duration: .oneHour,
                                            reason: "Shielded from Menu Bar HUD"
                                        )
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .help("Allow lo0 only and drop LAN traffic via PF for 1h")
                                }
                            }
                            .padding(.horizontal, 6)
                            .padding(.vertical, 3)
                            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
                .frame(maxHeight: 165)
            }
        }
    }

    // MARK: - Tab 3: Active External Sockets (`⌘3`)

    private var socketsPane: some View {
        VStack(alignment: .leading, spacing: 5) {
            if externalConnections.isEmpty {
                Text("No active external established connections.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(externalConnections.prefix(7)) { row in
                            let host = store.resolvedHostnames[row.remoteAddress]
                            let isIOC = ThreatIntelService.shared.matchIP(row.remoteAddress) != nil
                                || (host.flatMap { ThreatIntelService.shared.matchDomain($0) } != nil)
                            HStack(spacing: 6) {
                                Button {
                                    onOpenDesktop(.network)
                                } label: {
                                    VStack(alignment: .leading, spacing: 1) {
                                        HStack(spacing: 4) {
                                            Text(row.processName ?? "unknown")
                                                .font(.caption)
                                                .fontWeight(.medium)
                                                .lineLimit(1)
                                            if isIOC {
                                                StatusPill(text: "IOC", color: .red)
                                            }
                                        }
                                        Text("\(host ?? row.remoteAddress):\(row.remotePort)")
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)

                                Spacer()

                                if FirewallContainmentService.validateIPOrCIDR(row.remoteAddress) != nil {
                                    Button("Block") {
                                        store.requestBlockIP(
                                            row.remoteAddress,
                                            duration: .oneHour,
                                            reason: "Blocked from Menu Bar HUD"
                                        )
                                    }
                                    .buttonStyle(.bordered)
                                    .tint(.red)
                                    .controlSize(.mini)
                                }
                            }
                            .padding(.horizontal, 6)
                            .padding(.vertical, 3)
                            .background((isIOC ? Color.red : Color.primary).opacity(0.035), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
                .frame(maxHeight: 165)
            }
        }
    }

    // MARK: - Quick Jump Strip & Footer

    private var quickJumpStrip: some View {
        HStack(spacing: 4) {
            quickJumpButton("Overview", icon: "gauge.with.dots.needle.33percent", section: .overview)
            quickJumpButton("Packets", icon: "waveform.and.magnifyingglass", section: .packets)
            quickJumpButton("AI", icon: "sparkles", section: .assistant)
            quickJumpButton("Host", icon: "checkmark.shield", section: .hostSecurity)
            quickJumpButton("Defense", icon: "flame", section: .activeDefense)
        }
    }

    private func quickJumpButton(_ title: String, icon: String, section: DesktopSection) -> some View {
        Button {
            onOpenDesktop(section)
        } label: {
            VStack(spacing: 2) {
                Image(systemName: icon)
                    .font(.caption)
                Text(title)
                    .font(.system(size: 9.5))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 4)
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
        }
        .buttonStyle(.plain)
    }

    private var footerBar: some View {
        HStack(spacing: 8) {
            Button {
                onOpenDesktop(nil)
            } label: {
                Label("Open Limen Workbench", systemImage: "macwindow")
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
}
