//
//  ActiveDefenseView.swift
//  limen
//
//  Unified Active Defense Center (⌘9):
//  - PF Anchor Firewall Containment & Emergency Host Lockdown + Process Freeze (SIGSTOP/SIGCONT)
//  - Threat Intelligence (offline IOC matcher) + NIDS (JA3, DGA, Beaconing, Port-Scan, ARP) + NEON Binary Scanner
//  - Real-time kqueue File Integrity Monitor (FIM) + CoreAudio/CoreMediaIO Hardware Privacy Guard
//  - Correlated Security Incident Timeline + macOS Unified Log Security Stream
//

import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct ActiveDefenseView: View {
    @ObservedObject var store: LimenDesktopStore
    @ObservedObject var packetStore: PacketAnalyzerStore

    @State private var subTab: SubTab = .containment
    @State private var blockTargetText = ""
    @State private var blockKind: FirewallRuleKind = .blockIP
    @State private var blockProto = "tcp"
    @State private var blockDuration: FirewallRuleDuration = .oneHour
    @State private var showLockdownConfirm = false

    @State private var newIOCType: IOCIndicatorType = .ip
    @State private var newIOCValue = ""
    @State private var newIOCLabel = ""
    @State private var newIOCSeverity: AnomalySeverity = .high
    @State private var showBinaryImporter = false

    @State private var timelineSourceFilter: SecurityTimelineSource? = nil
    @State private var timelineSearch = ""
    @State private var actionFeedback: String?

    enum SubTab: String, CaseIterable {
        case containment = "Firewall & Freeze"
        case threatIntel = "Threat Intel & NIDS"
        case fimPrivacy = "FIM & Privacy"
        case timeline = "Timeline & Logs"
    }

    private var combinedThreats: [NetworkThreatFinding] {
        var map = Dictionary(uniqueKeysWithValues: store.networkThreats.map { ($0.id, $0) })
        for t in packetStore.packetThreats {
            map[t.id] = t
        }
        return map.values.sorted {
            if $0.severity != $1.severity { return $0.severity > $1.severity }
            return $0.detectedAt > $1.detectedAt
        }
    }

    private var filteredTimeline: [SecurityTimelineEvent] {
        let q = timelineSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.timelineEvents.filter { ev in
            if let timelineSourceFilter, ev.source != timelineSourceFilter { return false }
            guard !q.isEmpty else { return true }
            return ev.title.lowercased().contains(q)
                || ev.detail.lowercased().contains(q)
                || ev.source.rawValue.lowercased().contains(q)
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

            Group {
                switch subTab {
                case .containment:
                    containmentTab
                case .threatIntel:
                    threatIntelTab
                case .fimPrivacy:
                    fimPrivacyTab
                case .timeline:
                    timelineTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .alert(
            store.isLockdownEnabled ? "Disable Emergency Lockdown?" : "Enable Emergency Host Lockdown?",
            isPresented: $showLockdownConfirm
        ) {
            Button("Cancel", role: .cancel) {}
            Button(store.isLockdownEnabled ? "Disable Lockdown" : "Lock Down Host", role: .destructive) {
                store.requestToggleLockdown(!store.isLockdownEnabled)
            }
        } message: {
            Text(store.isLockdownEnabled
                 ? "This removes the non-loopback drop rules from PF anchor com.apple/limen.defense."
                 : "This immediately drops all inbound and outbound traffic on non-loopback interfaces (keeping lo0 and DHCP alive) in PF anchor com.apple/limen.defense.")
        }
        .fileImporter(
            isPresented: $showBinaryImporter,
            allowedContentTypes: [.data, .unixExecutable, .item],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                let accessed = url.startAccessingSecurityScopedResource()
                Task {
                    let report = await store.scanBinaryAtPath(url.path)
                    if accessed { url.stopAccessingSecurityScopedResource() }
                    actionFeedback = "Scanned \(url.lastPathComponent) in \(String(format: "%.2f", report.scanDurationMs)) ms — risk \(report.riskScore)/100."
                }
            }
        }
    }

    private var topBar: some View {
        HStack(spacing: 10) {
            Picker("", selection: $subTab) {
                ForEach(SubTab.allCases, id: \.self) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .frame(width: 440)

            Spacer()

            Button {
                exportForensicBundle()
            } label: {
                Label("Forensic Bundle", systemImage: "archivebox")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .fixedSize()

            Button(role: store.isLockdownEnabled ? .none : .destructive) {
                showLockdownConfirm = true
            } label: {
                Label(
                    store.isLockdownEnabled ? "Lockdown ON" : "Emergency Lockdown",
                    systemImage: store.isLockdownEnabled ? "lock.fill" : "exclamationmark.shield.fill"
                )
            }
            .buttonStyle(.borderedProminent)
            .tint(store.isLockdownEnabled ? .red : .orange)
            .controlSize(.small)
            .fixedSize()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private var kpiStrip: some View {
        let micOn = store.privacyState?.microphoneActive ?? false
        let camOn = store.privacyState?.cameraActive ?? false
        let intelTotal = combinedThreats.count + store.threatIntelHits.count

        return HStack(spacing: 12) {
            MetricCard(
                title: "PF Rules Active",
                value: store.isLockdownEnabled ? "LOCKED" : "\(store.firewallRules.count)",
                subtitle: "\(store.suspendedProcesses.count) suspended process(es)",
                systemImage: "flame.fill",
                tint: store.isLockdownEnabled ? .red : (store.firewallRules.isEmpty ? .secondary : .orange)
            )
            MetricCard(
                title: "NIDS & Intel Hits",
                value: "\(intelTotal)",
                subtitle: "\(combinedThreats.count) NIDS • \(store.threatIntelHits.count) IOC match(es)",
                systemImage: "radar",
                tint: intelTotal > 0 ? .red : .green
            )
            MetricCard(
                title: "FIM & Privacy",
                value: "\(store.fimEvents.count)",
                subtitle: "Mic: \(micOn ? "ACTIVE" : "Idle") • Cam: \(camOn ? "ACTIVE" : "Idle")",
                systemImage: "eye.shield",
                tint: (micOn || camOn || !store.fimEvents.isEmpty) ? .orange : .green
            )
            MetricCard(
                title: "Timeline Events",
                value: "\(store.timelineEvents.count)",
                subtitle: "\(store.securityLogEvents.count) unified log alert(s)",
                systemImage: "clock.arrow.circlepath",
                tint: .blue
            )
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(Color.primary.opacity(0.015))
    }

    // MARK: - Tab 1: Firewall & Containment

    private var containmentTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                SectionCard(
                    title: "Add PF Containment Rule",
                    subtitle: "Isolated macOS anchor \(FirewallContainmentService.pfAnchorName) (/etc/pf.conf untouched)"
                ) {
                    HStack(spacing: 8) {
                        Picker("Kind", selection: $blockKind) {
                            Text("Block IP/CIDR").tag(FirewallRuleKind.blockIP)
                            Text("Shield LAN Port").tag(FirewallRuleKind.shieldLANPort)
                        }
                        .labelsHidden()
                        .frame(width: 145)

                        TextField(
                            blockKind == .blockIP ? "e.g. 185.220.101.4 or 198.51.100.0/24" : "Port number (e.g. 8080)",
                            text: $blockTargetText
                        )
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))

                        if blockKind == .shieldLANPort {
                            Picker("Proto", selection: $blockProto) {
                                Text("TCP").tag("tcp")
                                Text("UDP").tag("udp")
                                Text("Both").tag("any")
                            }
                            .labelsHidden()
                            .frame(width: 78)
                        }

                        Picker("Duration", selection: $blockDuration) {
                            ForEach(FirewallRuleDuration.allCases, id: \.self) { dur in
                                Text(dur.rawValue).tag(dur)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 120)

                        Button {
                            applyQuickRule()
                        } label: {
                            Label("Apply Rule", systemImage: "shield.lefthalf.filled")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .fixedSize()
                        .disabled(blockTargetText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }

                SectionCard(
                    title: "Active Firewall Rules (\(store.firewallRules.count))",
                    subtitle: store.isLockdownEnabled ? "Emergency Lockdown ACTIVE" : "Kernel packet filter rules"
                ) {
                    if store.firewallRules.isEmpty && !store.isLockdownEnabled {
                        Text("No active PF containment rules. Use the bar above, Network inspector, or Ports inspector to block an IP or shield a LAN port.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        VStack(spacing: 8) {
                            ForEach(store.firewallRules) { rule in
                                HStack(spacing: 10) {
                                    StatusPill(text: rule.kind == .blockIP ? "BLOCK IP" : "SHIELD PORT", color: .red)
                                    Text(verbatim: rule.kind == .blockIP ? rule.target : ":\(rule.target)/\(rule.proto.uppercased())")
                                        .font(.system(.caption, design: .monospaced))
                                        .fontWeight(.semibold)
                                    Text(rule.reason)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                    Spacer()
                                    if let exp = rule.expiresAt {
                                        Text("until \(exp.formatted(date: .omitted, time: .shortened))")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .monospacedDigit()
                                    } else {
                                        Text("until reboot")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Button("Unblock") {
                                        store.requestRemoveFirewallRule(id: rule.id)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                .padding(8)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                            }

                            HStack {
                                Spacer()
                                Button(role: .destructive) {
                                    store.requestFlushFirewallRules()
                                } label: {
                                    Label("Flush PF Anchor", systemImage: "trash")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }

                SectionCard(
                    title: "Suspended Processes (\(store.suspendedProcesses.count))",
                    subtitle: "Frozen in memory with SIGSTOP for forensic inspection"
                ) {
                    if store.suspendedProcesses.isEmpty {
                        Text("No suspended processes. You can freeze non-critical processes from Ports & Processes → Inspector.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        VStack(spacing: 8) {
                            ForEach(store.suspendedProcesses) { entry in
                                HStack(spacing: 10) {
                                    StatusPill(text: "FROZEN", color: .orange)
                                    Text(entry.name)
                                        .font(.subheadline)
                                        .fontWeight(.medium)
                                    Text(verbatim: "PID \(entry.pid)")
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                    Text(entry.reason)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button("Resume (SIGCONT)") {
                                        actionFeedback = store.resumeProcess(pid: entry.pid)
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.green)
                                    .controlSize(.mini)
                                    Button(role: .destructive) {
                                        Task {
                                            actionFeedback = await store.terminateProcess(pid: entry.pid, forceQuit: true, escalate: false)
                                        }
                                    } label: {
                                        Text("Terminate")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                .padding(8)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                }
            }
            .padding(16)
        }
    }

    // MARK: - Tab 2: Threat Intel & NIDS

    private var threatIntelTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                SectionCard(
                    title: "ARM64 NEON Binary / IOC Scanner",
                    subtitle: "Vectorized 50 GB/s signature scan + Mach-O entitlements + SHA-256 intel lookup"
                ) {
                    HStack(spacing: 8) {
                        Button {
                            showBinaryImporter = true
                        } label: {
                            Label("Scan File / Binary…", systemImage: "doc.viewfinder")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.isScanningBinary)

                        if store.isScanningBinary {
                            ProgressView().controlSize(.small)
                            Text("Scanning with ARM64 NEON…")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }

                    if let scan = store.lastBinaryScanReport {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                StatusPill(text: "RISK \(scan.riskScore)/100", color: scan.riskScore >= 60 ? .red : (scan.riskScore >= 25 ? .orange : .green))
                                StatusPill(text: scan.trustInfo.status.rawValue, color: scan.trustInfo.status.swiftUIColor)
                                Text(String(format: "%.2f ms • %@", scan.scanDurationMs, LimenCore.formatBytes(scan.fileSize)))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Spacer()
                            }
                            Text(scan.path)
                                .font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                            if let hit = scan.intelHit {
                                Text("INTEL HIT: \(hit.label) (\(hit.value))")
                                    .font(.caption)
                                    .fontWeight(.semibold)
                                    .foregroundStyle(.red)
                            }
                            if !scan.trustInfo.riskyEntitlements.isEmpty {
                                Text("Risky Entitlements: \(scan.trustInfo.riskyEntitlements.joined(separator: "; "))")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                            if !scan.matchedSignatures.isEmpty {
                                Text("NEON Signatures: \(scan.matchedSignatures.joined(separator: ", "))")
                                    .font(.caption)
                                    .foregroundStyle(.primary)
                            } else {
                                Text("No suspicious byte signatures matched.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                    }
                }

                SectionCard(
                    title: "Live NIDS & Threat Intel Findings (\(combinedThreats.count + store.threatIntelHits.count))",
                    subtitle: "DNS DGA/tunneling, JA3, C2 beaconing, SYN sweeps, ARP/Evil-Twin, offline IOCs"
                ) {
                    if combinedThreats.isEmpty && store.threatIntelHits.isEmpty {
                        Text("No NIDS findings or threat intelligence hits detected.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        VStack(spacing: 8) {
                            ForEach(store.threatIntelHits) { hit in
                                HStack(alignment: .top, spacing: 10) {
                                    StatusPill(text: "IOC HIT", color: .red)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(hit.indicator.label).font(.subheadline).fontWeight(.semibold)
                                        Text(hit.context).font(.caption).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if let ip = hit.relatedAddress {
                                        Button("Block IP (PF)") {
                                            store.requestBlockIP(ip, duration: .oneHour, reason: hit.indicator.label)
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .tint(.red)
                                        .controlSize(.mini)
                                    }
                                }
                                .padding(8)
                                .background(Color.red.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                            }

                            ForEach(combinedThreats) { threat in
                                HStack(alignment: .top, spacing: 10) {
                                    StatusPill(text: threat.kind.rawValue.uppercased(), color: threat.severity.swiftUIColor)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(threat.title).font(.subheadline).fontWeight(.medium)
                                        Text(threat.detail).font(.caption).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if let ip = threat.relatedAddress {
                                        Button("Block IP (PF)") {
                                            store.requestBlockIP(ip, duration: .oneHour, reason: threat.title)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }
                                .padding(8)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                }

                SectionCard(
                    title: "Custom Offline IOCs (\(store.customIOCs.count))",
                    subtitle: "Matched locally with zero cloud lookups"
                ) {
                    HStack(spacing: 8) {
                        Picker("Type", selection: $newIOCType) {
                            ForEach(IOCIndicatorType.allCases, id: \.self) { t in
                                Text(t.rawValue).tag(t)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 96)

                        TextField("Value (IP, CIDR, domain, SHA-256, JA3)", text: $newIOCValue)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.caption, design: .monospaced))

                        TextField("Label", text: $newIOCLabel)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 160)

                        Picker("Severity", selection: $newIOCSeverity) {
                            Text("Medium").tag(AnomalySeverity.medium)
                            Text("High").tag(AnomalySeverity.high)
                            Text("Critical").tag(AnomalySeverity.critical)
                        }
                        .labelsHidden()
                        .frame(width: 92)

                        Button("Add IOC") {
                            let val = newIOCValue.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !val.isEmpty else { return }
                            let lbl = newIOCLabel.trimmingCharacters(in: .whitespacesAndNewlines)
                            store.addCustomIOC(type: newIOCType, value: val, label: lbl.isEmpty ? "Custom \(newIOCType.rawValue)" : lbl, severity: newIOCSeverity)
                            newIOCValue = ""
                            newIOCLabel = ""
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }

                    if !store.customIOCs.isEmpty {
                        VStack(spacing: 6) {
                            ForEach(store.customIOCs) { ioc in
                                HStack(spacing: 8) {
                                    StatusPill(text: ioc.type.rawValue, color: .indigo)
                                    Text(ioc.value)
                                        .font(.system(.caption, design: .monospaced))
                                    Text(ioc.label)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button(role: .destructive) {
                                        store.removeCustomIOC(id: ioc.id)
                                    } label: {
                                        Image(systemName: "trash")
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
                        .padding(.top, 6)
                    }
                }
            }
            .padding(16)
        }
    }

    // MARK: - Tab 3: FIM & Privacy

    private var fimPrivacyTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    let micActive = store.privacyState?.microphoneActive ?? false
                    let camActive = store.privacyState?.cameraActive ?? false
                    let tunnels = store.privacyState?.activeTunnelInterfaces ?? []
                    let extNICs = store.privacyState?.externalNetworkInterfaces ?? []

                    MetricCard(
                        title: "Microphone (CoreAudio)",
                        value: micActive ? "ACTIVE" : "Idle",
                        subtitle: micActive ? (store.privacyState?.activeMicrophones.joined(separator: ", ") ?? "In use") : "No active input stream",
                        systemImage: micActive ? "mic.fill" : "mic.slash",
                        tint: micActive ? .orange : .green
                    )
                    MetricCard(
                        title: "Camera (CoreMediaIO)",
                        value: camActive ? "ACTIVE" : "Idle",
                        subtitle: camActive ? (store.privacyState?.activeCameras.joined(separator: ", ") ?? "In use") : "No active video device",
                        systemImage: camActive ? "video.fill" : "video.slash",
                        tint: camActive ? .red : .green
                    )
                    MetricCard(
                        title: "External NICs & VPN",
                        value: "\(extNICs.count) / \(tunnels.count)",
                        subtitle: extNICs.isEmpty ? "No external adapters" : extNICs.joined(separator: ", "),
                        systemImage: "cable.connector.horizontal",
                        tint: extNICs.isEmpty ? .blue : .orange
                    )
                }

                SectionCard(
                    title: "Real-Time File Integrity Monitor (kqueue)",
                    subtitle: "Watches LaunchAgents/Daemons, ~/.ssh, shell profiles, /etc/hosts, and /etc/sudoers.d"
                ) {
                    HStack {
                        Toggle("Live File Integrity Monitoring", isOn: Binding(
                            get: { store.isFIMActive },
                            set: { store.toggleFIM($0) }
                        ))
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        Spacer()
                        Text("\(store.fimEvents.count) event(s)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    if store.fimEvents.isEmpty {
                        Text("No file mutations observed since monitoring began.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.top, 4)
                    } else {
                        VStack(spacing: 6) {
                            ForEach(store.fimEvents.prefix(50)) { ev in
                                HStack(alignment: .top, spacing: 8) {
                                    StatusPill(text: ev.changeType.rawValue.uppercased(), color: ev.severity.swiftUIColor)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(ev.path).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                                        if let oldH = ev.previousSHA256, let newH = ev.currentSHA256 {
                                            Text("SHA-256: \(oldH.prefix(10))… → \(newH.prefix(10))…")
                                                .font(.system(size: 10, design: .monospaced))
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    Spacer()
                                    Text(ev.detectedAt.formatted(date: .omitted, time: .standard))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .monospacedDigit()
                                }
                                .padding(8)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                        .padding(.top, 6)
                    }
                }
            }
            .padding(16)
        }
    }

    // MARK: - Tab 4: Timeline & Unified Logs

    private var timelineTab: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Picker("Source", selection: $timelineSourceFilter) {
                    Text("All Sources").tag(SecurityTimelineSource?.none)
                    ForEach(SecurityTimelineSource.allCases, id: \.self) { src in
                        Text(src.rawValue).tag(SecurityTimelineSource?.some(src))
                    }
                }
                .frame(width: 155)

                TextField("Search timeline events…", text: $timelineSearch)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 240)

                Spacer()

                Button {
                    Task { await store.refreshUnifiedSecurityLogs() }
                } label: {
                    if store.isQueryingLogs {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.mini)
                            Text("Querying Logs…")
                        }
                    } else {
                        Label("Refresh Unified Logs", systemImage: "doc.text.magnifyingglass")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isQueryingLogs)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.primary.opacity(0.02))

            Divider()

            HSplitView {
                Group {
                    if filteredTimeline.isEmpty {
                        ContentUnavailableView(
                            "Timeline Empty",
                            systemImage: "clock.arrow.circlepath",
                            description: Text("Correlated anomalies, firewall blocks, NIDS findings, IOC hits, FIM changes, privacy transitions, and log alerts appear here.")
                        )
                    } else {
                        List(filteredTimeline) { ev in
                            HStack(alignment: .top, spacing: 10) {
                                StatusPill(text: ev.severity.rawValue.uppercased(), color: ev.severity.swiftUIColor)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(ev.title).font(.subheadline).fontWeight(.medium)
                                        StatusPill(text: ev.source.rawValue.uppercased(), color: .secondary)
                                        Spacer()
                                        Text(ev.timestamp.formatted(date: .omitted, time: .standard))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .monospacedDigit()
                                    }
                                    Text(ev.detail)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(2)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                        .listStyle(.inset)
                    }
                }
                .frame(minWidth: 440)

                VStack(alignment: .leading, spacing: 8) {
                    Text("Unified Log Security (\(store.securityLogEvents.count))")
                        .font(.headline)
                        .padding(.horizontal, 14)
                        .padding(.top, 12)
                    Text("sudo, sshd, authorizationhost, amfid, syspolicyd, XProtect")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 14)
                    Divider()
                    if store.securityLogEvents.isEmpty {
                        ContentUnavailableView(
                            "No Recent Auth/Policy Alerts",
                            systemImage: "checkmark.shield",
                            description: Text("No sudo/SSH failures, AMFI blocks, or XProtect detections in the last 10 minutes.")
                        )
                    } else {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(store.securityLogEvents) { logEv in
                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack {
                                            StatusPill(text: logEv.category.rawValue.uppercased(), color: logEv.severity.swiftUIColor)
                                            Text(logEv.processName)
                                                .font(.caption2)
                                                .fontWeight(.semibold)
                                            Spacer()
                                            Text(logEv.timestamp.formatted(date: .omitted, time: .standard))
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        Text(logEv.message)
                                            .font(.system(.caption2, design: .monospaced))
                                            .textSelection(.enabled)
                                    }
                                    .padding(8)
                                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                                }
                            }
                            .padding(12)
                        }
                    }
                }
                .frame(minWidth: 300, maxWidth: 400)
            }
        }
    }

    // MARK: - Helpers

    private func applyQuickRule() {
        let target = blockTargetText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }
        if blockKind == .blockIP {
            store.requestBlockIP(target, duration: blockDuration, reason: "Manual PF block")
        } else if let port = UInt16(target), port > 0 {
            store.requestShieldPort(port, proto: blockProto, duration: blockDuration, reason: "Manual LAN shield")
        } else {
            actionFeedback = "Enter a valid port number between 1 and 65535."
            return
        }
        blockTargetText = ""
    }

    private func exportForensicBundle() {
        guard let data = store.exportForensicBundleJSON() else {
            actionFeedback = "Failed to encode forensic bundle."
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        let stamp = ISO8601DateFormatter().string(from: Date()).replacingOccurrences(of: ":", with: "-")
        panel.nameFieldStringValue = "limen-forensic-bundle-\(stamp).json"
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url, options: .atomic)
                actionFeedback = "Exported forensic bundle to \(url.lastPathComponent)."
            } catch {
                actionFeedback = "Export failed: \(error.localizedDescription)"
            }
        }
    }
}
