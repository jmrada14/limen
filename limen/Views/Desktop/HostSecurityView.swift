//
//  HostSecurityView.swift
//  limen
//
//  macOS host hardening posture, LaunchAgent/Daemon persistence auditor,
//  and known-good baseline drift monitoring view.
//

import AppKit
import SwiftUI

struct HostSecurityView: View {
    @ObservedObject var store: LimenDesktopStore
    @State private var subTab: SubTab = .hardening
    @State private var scopeFilter: PersistenceScope? = nil
    @State private var riskFilter: PersistenceRiskLevel? = nil
    @State private var searchText: String = ""
    @State private var selectedPersistenceID: String?

    enum SubTab: String, CaseIterable {
        case hardening = "Hardening"
        case persistence = "Persistence"
        case baseline = "Baseline"
    }

    private var filteredPersistence: [PersistenceItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.persistenceItems.filter { item in
            if let scopeFilter, item.scope != scopeFilter { return false }
            if let riskFilter, item.riskLevel != riskFilter { return false }
            guard !q.isEmpty else { return true }
            return item.label.lowercased().contains(q)
                || (item.executablePath?.lowercased().contains(q) ?? false)
                || item.plistPath.lowercased().contains(q)
                || (item.sha256?.lowercased().contains(q) ?? false)
        }
    }

    private var selectedPersistence: PersistenceItem? {
        filteredPersistence.first(where: { $0.id == selectedPersistenceID }) ?? filteredPersistence.first
    }

    var body: some View {
        VStack(spacing: 0) {
            topBar
            Divider()
            summaryStrip
            Divider()

            Group {
                switch subTab {
                case .hardening:
                    hardeningContent
                case .persistence:
                    persistenceContent
                case .baseline:
                    baselineContent
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .onAppear {
            if store.hardeningReport == nil && !store.isAuditingHostSecurity {
                Task { await store.refreshHostSecurity() }
            }
        }
    }

    private var topBar: some View {
        HStack(spacing: 12) {
            Picker("", selection: $subTab) {
                ForEach(SubTab.allCases, id: \.self) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .frame(width: 280)

            Spacer()

            Toggle("macOS Alerts", isOn: Binding(
                get: { store.notificationsEnabled },
                set: { store.setNotificationsEnabled($0) }
            ))
            .toggleStyle(.checkbox)
            .controlSize(.small)
            .help("Send native macOS notifications on new high/critical anomalies and baseline drift.")

            Button {
                store.saveCurrentAsBaseline()
            } label: {
                Label("Save Baseline", systemImage: "bookmark.shield")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(store.detailedPorts.isEmpty)

            Button {
                Task { await store.refreshHostSecurity() }
            } label: {
                if store.isAuditingHostSecurity {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.mini)
                        Text("Auditing…")
                    }
                } else {
                    Label("Audit Now", systemImage: "arrow.clockwise")
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(store.isAuditingHostSecurity)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private var summaryStrip: some View {
        HStack(spacing: 12) {
            let hardeningScore = store.hardeningReport?.score ?? 0
            let passingCount = store.hardeningReport?.passingCount ?? 0
            let totalChecks = store.hardeningReport?.checks.count ?? 0
            let highRiskCount = store.persistenceItems.filter { $0.riskLevel == .highRisk }.count
            let reviewCount = store.persistenceItems.filter { $0.riskLevel == .review }.count

            MetricCard(
                title: "Hardening Score",
                value: store.hardeningReport == nil ? "—" : "\(hardeningScore)/100",
                subtitle: store.hardeningReport == nil ? "Pending audit" : "\(store.hardeningReport?.failingCount ?? 0) fail • \(store.hardeningReport?.warningCount ?? 0) warn",
                systemImage: "checkmark.shield",
                tint: hardeningScore >= 85 ? .green : (hardeningScore >= 60 ? .orange : .red)
            )
            MetricCard(
                title: "Controls Passing",
                value: totalChecks == 0 ? "—" : "\(passingCount)/\(totalChecks)",
                subtitle: "macOS defensive posture",
                systemImage: "lock.shield",
                tint: .blue
            )
            MetricCard(
                title: "Persistence Items",
                value: "\(store.persistenceItems.count)",
                subtitle: highRiskCount > 0 ? "\(highRiskCount) high risk • \(reviewCount) review" : "\(reviewCount) to review",
                systemImage: "shippingbox",
                tint: highRiskCount > 0 ? .red : (reviewCount > 0 ? .orange : .green)
            )
            MetricCard(
                title: "Baseline Drift",
                value: "\(store.baselineDrifts.count)",
                subtitle: store.knownGoodBaseline == nil ? "No saved baseline" : "Active comparison",
                systemImage: "exclamationmark.triangle",
                tint: store.baselineDrifts.isEmpty ? .green : .orange
            )
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(Color.primary.opacity(0.015))
    }

    // MARK: - Hardening Tab

    private var hardeningContent: some View {
        ScrollView {
            if let report = store.hardeningReport {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 320), spacing: 12)], spacing: 12) {
                    ForEach(report.checks) { check in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                StatusPill(text: check.status.rawValue.uppercased(), color: statusColor(check.status))
                                Text(check.category)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Spacer()
                            }
                            Text(check.title)
                                .font(.headline)
                            Text(check.summary)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                            if let remediation = check.remediation {
                                HStack(alignment: .top, spacing: 6) {
                                    Image(systemName: "wrench.and.screwdriver")
                                        .font(.caption2)
                                        .foregroundStyle(.orange)
                                    Text(remediation)
                                        .font(.caption)
                                        .foregroundStyle(.primary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, minHeight: 118, alignment: .topLeading)
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
                        )
                    }
                }
                .padding(16)
            } else {
                ContentUnavailableView(
                    "Hardening Audit Pending",
                    systemImage: "checkmark.shield",
                    description: Text("Click 'Audit Now' to evaluate macOS SIP, FileVault, Gatekeeper, Application Firewall, Stealth Mode, SSH, VNC, and XProtect.")
                )
                .padding(.top, 48)
            }
        }
    }

    // MARK: - Persistence Tab

    private var persistenceContent: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Picker("Scope", selection: $scopeFilter) {
                    Text("All Scopes").tag(PersistenceScope?.none)
                    ForEach(PersistenceScope.allCases, id: \.self) { scope in
                        Text(scope.rawValue).tag(PersistenceScope?.some(scope))
                    }
                }
                .frame(width: 190)

                Picker("Risk", selection: $riskFilter) {
                    Text("All Risks").tag(PersistenceRiskLevel?.none)
                    Text("High Risk").tag(PersistenceRiskLevel?.some(.highRisk))
                    Text("Review").tag(PersistenceRiskLevel?.some(.review))
                    Text("Trusted").tag(PersistenceRiskLevel?.some(.trusted))
                }
                .frame(width: 140)

                Spacer()

                TextField("Filter label, path, SHA-256…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 240)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.primary.opacity(0.02))

            Divider()

            HSplitView {
                Group {
                    if filteredPersistence.isEmpty {
                        ContentUnavailableView(
                            "No Persistence Entries",
                            systemImage: "shippingbox",
                            description: Text("No LaunchAgents or LaunchDaemons match the current filter.")
                        )
                    } else {
                        Table(filteredPersistence, selection: $selectedPersistenceID) {
                            TableColumn("Label") { item in
                                Text(item.label)
                                    .font(.caption)
                                    .fontWeight(.medium)
                                    .lineLimit(1)
                            }
                            .width(min: 180, ideal: 240)

                            TableColumn("Scope") { item in
                                Text(shortScopeLabel(item.scope))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .width(min: 95, ideal: 115, max: 135)

                            TableColumn("Trust") { item in
                                StatusPill(text: item.trustInfo.status.rawValue, color: item.trustInfo.status.swiftUIColor)
                            }
                            .width(min: 105, ideal: 120, max: 140)

                            TableColumn("Risk") { item in
                                StatusPill(text: item.riskLevel.rawValue.uppercased(), color: riskColor(item.riskLevel))
                            }
                            .width(min: 80, ideal: 92, max: 110)

                            TableColumn("Auto-Run") { item in
                                Text(item.runAtLoad ? (item.keepAlive ? "Load + Keep" : "RunAtLoad") : (item.keepAlive ? "KeepAlive" : "On-Demand"))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .width(min: 80, ideal: 92, max: 110)
                        }
                    }
                }
                .frame(minWidth: 460)

                Group {
                    if let item = selectedPersistence {
                        persistenceInspector(item)
                    } else {
                        ContentUnavailableView(
                            "Select an Entry",
                            systemImage: "doc.text.magnifyingglass",
                            description: Text("Inspect plist paths, code signature trust, SHA-256 digests, and risk findings.")
                        )
                    }
                }
                .frame(minWidth: 300, maxWidth: 420)
            }
        }
    }

    @ViewBuilder
    private func persistenceInspector(_ item: PersistenceItem) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 6) {
                    StatusPill(text: item.riskLevel.rawValue.uppercased(), color: riskColor(item.riskLevel))
                    StatusPill(text: item.trustInfo.status.rawValue, color: item.trustInfo.status.swiftUIColor)
                    Spacer()
                }

                Text(item.label)
                    .font(.headline)
                    .textSelection(.enabled)

                if !item.riskReasons.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(item.riskReasons, id: \.self) { reason in
                            HStack(alignment: .top, spacing: 6) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.caption2)
                                    .foregroundStyle(riskColor(item.riskLevel))
                                Text(reason)
                                    .font(.caption)
                            }
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(riskColor(item.riskLevel).opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                }

                Divider()

                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 6) {
                    GridRow { Text("Scope").foregroundStyle(.secondary); Text(item.scope.rawValue) }
                    GridRow {
                        Text("Plist Path").foregroundStyle(.secondary)
                        Text(item.plistPath).font(.system(.caption2, design: .monospaced)).textSelection(.enabled)
                    }
                    GridRow {
                        Text("Executable").foregroundStyle(.secondary)
                        Text(item.executablePath ?? "None")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(item.executableExists ? Color.primary : Color.red)
                            .textSelection(.enabled)
                    }
                    GridRow { Text("Trust").foregroundStyle(.secondary); Text(item.trustInfo.summary) }
                    if let sha = item.sha256 {
                        GridRow {
                            Text("SHA-256").foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(sha)
                                    .font(.system(size: 10, design: .monospaced))
                                    .textSelection(.enabled)
                                Button("Copy Hash") {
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

                if !item.programArguments.isEmpty {
                    Divider()
                    Text("Program Arguments")
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.secondary)
                    Text(item.programArguments.joined(separator: " "))
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
                }

                Divider()

                HStack(spacing: 8) {
                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.plistPath)])
                    } label: {
                        Label("Reveal Plist in Finder", systemImage: "folder")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    if let exec = item.executablePath, item.executableExists {
                        Button {
                            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: exec)])
                        } label: {
                            Label("Reveal Binary", systemImage: "doc.viewfinder")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .padding(16)
        }
    }

    // MARK: - Baseline Tab

    private var baselineContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    if let baseline = store.knownGoodBaseline {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Saved Known-Good Baseline")
                                .font(.headline)
                            Text("Captured \(baseline.createdAt.formatted(date: .abbreviated, time: .shortened)) • \(baseline.approvedLANPorts.count) approved LAN ports • \(baseline.approvedPersistence.count) persistence entries")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            store.clearSavedBaseline()
                        } label: {
                            Label("Clear Baseline", systemImage: "trash")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        Button {
                            store.saveCurrentAsBaseline()
                        } label: {
                            Label("Update Baseline", systemImage: "arrow.triangle.2.circlepath")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    } else {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("No Saved Known-Good Baseline")
                                .font(.headline)
                            Text("Save a snapshot of your current LAN-exposed ports and LaunchAgents/Daemons to detect drift. Unsigned external sockets are always monitored.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            store.saveCurrentAsBaseline()
                        } label: {
                            Label("Save Known-Good Baseline", systemImage: "bookmark.shield.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
                .padding(16)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
                )

                Text("Drift & Untrusted Socket Alerts (\(store.baselineDrifts.count))")
                    .font(.headline)

                if store.baselineDrifts.isEmpty {
                    ContentUnavailableView(
                        "No Drift Detected",
                        systemImage: "checkmark.seal",
                        description: Text("All observed LAN ports, persistence hashes, and external sockets match expectations.")
                    )
                    .padding(.vertical, 24)
                } else {
                    VStack(spacing: 8) {
                        ForEach(store.baselineDrifts) { drift in
                            HStack(alignment: .top, spacing: 10) {
                                StatusPill(text: drift.severity.rawValue.uppercased(), color: drift.severity.swiftUIColor)
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(drift.title).font(.subheadline).fontWeight(.semibold)
                                        StatusPill(text: drift.kind.rawValue.uppercased(), color: .secondary)
                                    }
                                    Text(drift.detail)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                HStack(spacing: 6) {
                                    if let pid = drift.relatedPid {
                                        Button("Process") {
                                            store.navigateToProcess(pid: pid)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                    if let port = drift.relatedPort {
                                        Button("Port :\(port)") {
                                            store.navigateToPort(portNumber: port)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }
                            }
                            .padding(12)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(Color.primary.opacity(0.06), lineWidth: 1)
                            )
                        }
                    }
                }
            }
            .padding(16)
        }
    }

    private func statusColor(_ status: HostCheckStatus) -> Color {
        switch status {
        case .pass: return .green
        case .warn: return .orange
        case .fail: return .red
        case .unknown: return .secondary
        }
    }

    private func riskColor(_ risk: PersistenceRiskLevel) -> Color {
        switch risk {
        case .trusted: return .green
        case .review: return .orange
        case .highRisk: return .red
        }
    }

    private func shortScopeLabel(_ scope: PersistenceScope) -> String {
        switch scope {
        case .userAgent: return "User Agent"
        case .systemAgent: return "Sys Agent"
        case .systemDaemon: return "Sys Daemon"
        case .cronJob: return "Cron"
        case .shellProfile: return "Shell Profile"
        case .sshKeys: return "SSH Keys"
        case .sudoersAndHosts: return "Sudo/Hosts"
        case .systemExtension: return "Sys Ext"
        }
    }
}
