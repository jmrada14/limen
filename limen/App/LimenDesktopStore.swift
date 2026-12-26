//
//  LimenDesktopStore.swift
//  limen
//
//  High-performance @MainActor stores for Limen Desktop:
//  - LimenDesktopStore: single-pass off-main-thread telemetry, stable row IDs, concurrent DNS
//  - PacketAnalyzerStore: isolated packet/PCAP state so 2s telemetry ticks never re-render PacketAnalyzerView
//

import Combine
import Foundation
import SwiftUI
#if canImport(UserNotifications)
import UserNotifications
#endif

enum DesktopSection: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case anomalies = "Anomalies"
    case network = "Network"
    case surface = "Ports & Processes"
    case wifi = "Wi-Fi Security"
    case hostSecurity = "Host Security"
    case activeDefense = "Active Defense"
    case sandboxes = "Agent Sandboxes"
    case packets = "Packet Analyzer"
    case assistant = "AI Assistant"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .overview: return "shield.lefthalf.filled"
        case .anomalies: return "exclamationmark.triangle"
        case .network: return "waveform.path.ecg"
        case .surface: return "lock.shield"
        case .wifi: return "wifi"
        case .hostSecurity: return "checkmark.shield"
        case .activeDefense: return "shield.checkered"
        case .sandboxes: return "cube.transparent"
        case .packets: return "magnifyingglass.circle"
        case .assistant: return "sparkles"
        }
    }
}

enum SecurityTimelineSource: String, Codable, CaseIterable, Equatable, Sendable {
    case anomaly = "Anomaly"
    case firewall = "Firewall"
    case containment = "Containment"
    case nids = "NIDS"
    case threatIntel = "Threat Intel"
    case fim = "FIM"
    case privacy = "Privacy"
    case unifiedLog = "Unified Log"
    case baseline = "Baseline"
    case sandbox = "Agent Sandbox"
}

struct SecurityTimelineEvent: Identifiable, Codable, Equatable, Sendable {
    let id: String
    let timestamp: Date
    let source: SecurityTimelineSource
    let severity: AnomalySeverity
    let title: String
    let detail: String
    let relatedPid: Int32?
    let relatedPort: UInt16?
    let relatedAddress: String?
}

struct SandboxCreatorDraft: Equatable {
    var preset: SandboxSecurityPreset = .workspaceRO
    var name: String = SandboxCreatorDraft.generateName()
    var image: String = "alpine:latest"
    var agentId: String = "agent"
    var sessionId: String = ""
    var purpose: String = ""
    var cpus: Int = 2
    var memoryMB: Int = 2048
    var readOnlyRootFS: Bool = true
    var tmpfsEnabled: Bool = true
    var networkMode: SandboxNetworkMode = .internalOnly
    var customNetwork: String = ""
    var disableDNS: Bool = true
    var dnsServersText: String = "1.1.1.1"
    var dnsDomain: String = ""
    var dnsSearchText: String = ""
    var dropAllCaps: Bool = true
    var dropRiskyCaps: Bool = true
    var initProcess: Bool = true
    var rosetta: Bool = false
    var forwardSSH: Bool = false
    var autoRemove: Bool = false
    var workdir: String = "/"
    var mounts: [SandboxMount] = []
    var ports: [SandboxPortPublish] = []
    var sockets: [SandboxSocketPublish] = []
    var initialEgressMode: SandboxEgressMode = .unrestricted
    var initialBlockLAN: Bool = true
    var initialRules: [SandboxNetworkRule] = []
    var applyPFOnLaunch: Bool = false
    var ttlMinutes: Int = 0
    var envLines: String = ""

    static func generateName() -> String {
        let suffix = Int(Date().timeIntervalSince1970) % 100_000
        return "agent-sbx-\(suffix)"
    }
}

struct TrafficSample: Identifiable {
    let id: Int
    let timestamp: Date
    let rxBytesPerSec: Double
    let txBytesPerSec: Double
}

/// Stable-ID wrapper around `NetworkConnection` so SwiftUI `Table` diffs smoothly without losing scroll or selection.
struct DesktopConnectionRow: Identifiable, Hashable, Sendable {
    let id: String
    let connection: NetworkConnection

    var proto: NetworkConnection.NetworkProtocol { connection.protocol }
    var localAddress: String { connection.localAddress }
    var localPort: UInt16 { connection.localPort }
    var remoteAddress: String { connection.remoteAddress }
    var remotePort: UInt16 { connection.remotePort }
    var state: NetworkConnection.ConnectionState { connection.state }
    var pid: Int32? { connection.pid }
    var processName: String? { connection.processName }
}

extension Anomaly {
    /// Stable identity across periodic refreshes (since `Anomaly.id` is a per-scan UUID).
    var stableKey: String {
        deduplicationKey
    }
}

private struct TelemetryBatch: Sendable {
    let processes: [Process]
    let connectionRows: [DesktopConnectionRow]
    let interfaces: [NetworkInterface]
    let interfaceRates: [String: (rx: Double, tx: Double)]
    let detailedPorts: [DetailedPort]
    let listeningPortCount: Int
    let externalConnectionCount: Int
    let networkStats: NetworkStats
    let activeAnomalies: [Anomaly]
    let anomalyHistory: [Anomaly]
    let baselineDrifts: [BaselineDriftItem]
    let networkThreats: [NetworkThreatFinding]
    let threatIntelHits: [ThreatIntelHit]
    let privacyState: HardwarePrivacyState
    let privacyAlerts: [HardwarePrivacyAlert]
    let timestamp: Date
}

private struct SecurityReportExport: Encodable {
    let timestamp: Date
    let hardwareProfile: HardwareAccelerationProfile
    let defensiveScore: Int
    let activeAnomalies: [Anomaly]
    let listeningPortCount: Int
    let listeningPorts: [DetailedPort]
    let networkReport: NetworkAnalysisReport?
    let wifiReport: WiFiAnalysisReport?
    let hardeningReport: HostHardeningReport?
    let flaggedPersistence: [PersistenceItem]
    let baselineDrifts: [BaselineDriftItem]
}

private struct ForensicBundleExport: Encodable {
    let exportedAt: Date
    let hardwareProfile: HardwareAccelerationProfile
    let defensiveScore: Int
    let lockdownEnabled: Bool
    let firewallRules: [FirewallBlockRule]
    let suspendedProcesses: [SuspendedProcessEntry]
    let timelineEvents: [SecurityTimelineEvent]
    let activeAnomalies: [Anomaly]
    let networkThreats: [NetworkThreatFinding]
    let threatIntelHits: [ThreatIntelHit]
    let fimEvents: [FIMEvent]
    let privacyState: HardwarePrivacyState?
    let privacyAlerts: [HardwarePrivacyAlert]
    let securityLogEvents: [SecurityLogEvent]
    let hardeningReport: HostHardeningReport?
    let flaggedPersistence: [PersistenceItem]
    let baselineDrifts: [BaselineDriftItem]
    let externalConnections: [NetworkConnection]
    let sandboxes: [AgentSandboxInstance]
    let sandboxTraces: [SandboxTraceEvent]
}

extension DetailedPort {
    var isLANExposed: Bool {
        address == "*" || address == "0.0.0.0" || address == "::"
    }

    var isLoopbackOnly: Bool {
        address == "127.0.0.1" || address == "::1"
    }
}

extension BinaryTrustStatus {
    var swiftUIColor: Color {
        switch self {
        case .appleSigned, .developerSigned: return .green
        case .adHoc: return .orange
        case .unsigned, .invalid: return .red
        case .unknown: return .secondary
        }
    }
}

// MARK: - Main Telemetry & Security Store

@MainActor
final class LimenDesktopStore: ObservableObject {
    // Navigation & Global
    var isShowcaseMode: Bool = CommandLine.arguments.contains("--export-screenshots")
    @Published var selectedSection: DesktopSection = .overview
    @Published var isMonitoring = false
    @Published var isAppActive: Bool = true
    @Published var refreshInterval: TimeInterval = 2.0
    @Published var lastUpdated: Date?
    @Published var statusBanner: String?

    // Cross-View Deep Linking
    @Published var pendingSelectedPid: Int32?
    @Published var pendingSelectedPort: UInt16?

    // Core Telemetry (updated in one atomic batch per tick)
    @Published var processes: [Process] = []
    @Published var connectionRows: [DesktopConnectionRow] = []
    @Published var interfaces: [NetworkInterface] = []
    @Published var interfaceRates: [String: (rx: Double, tx: Double)] = [:]
    @Published var detailedPorts: [DetailedPort] = []
    @Published var listeningPortCount: Int = 0
    @Published var externalConnectionCount: Int = 0
    @Published var networkStats: NetworkStats?
    @Published var trafficHistory: [TrafficSample] = []

    // Anomaly Detection
    @Published var activeAnomalies: [Anomaly] = []
    @Published var anomalyHistory: [Anomaly] = []
    @Published var baselineSamples: Int = 0
    @Published var mutedAnomalyRules: Set<String> = []

    // Network Diagnostics & Probing
    @Published var networkReport: NetworkAnalysisReport?
    @Published var isRunningNetworkDiag = false
    @Published var probeResult: LatencyProbeResult?
    @Published var isRunningProbe = false
    @Published var resolvedHostnames: [String: String] = [:]

    // Wi-Fi Security
    @Published var wifiReport: WiFiAnalysisReport?
    @Published var isScanningWiFi = false

    // Host Security, Persistence & Baseline Drift
    let hostSecurityAI = HostSecurityAIAssistant()
    @Published var hardeningReport: HostHardeningReport?
    @Published var persistenceItems: [PersistenceItem] = []
    @Published var isAuditingHostSecurity = false
    @Published var knownGoodBaseline: KnownGoodBaseline?
    @Published var baselineDrifts: [BaselineDriftItem] = []
    @Published var notificationsEnabled: Bool = false

    // Active Defense: PF Containment, Process Freeze, NIDS, Threat Intel, FIM, Privacy, Logs & Timeline
    @Published var firewallRules: [FirewallBlockRule] = []
    @Published var isLockdownEnabled: Bool = false
    @Published var suspendedProcesses: [SuspendedProcessEntry] = []
    @Published var showFirewallPasswordSheet: Bool = false
    @Published var firewallAuthError: String?
    @Published var isApplyingFirewall: Bool = false
    @Published var pendingFirewallDescription: String = ""

    @Published var networkThreats: [NetworkThreatFinding] = []
    @Published var threatIntelHits: [ThreatIntelHit] = []
    @Published var customIOCs: [IOCEntry] = []
    @Published var lastBinaryScanReport: BinaryIOCScanReport?
    @Published var isScanningBinary: Bool = false

    @Published var isFIMActive: Bool = false
    @Published var fimEvents: [FIMEvent] = []
    @Published var privacyState: HardwarePrivacyState?
    @Published var privacyAlerts: [HardwarePrivacyAlert] = []

    @Published var securityLogEvents: [SecurityLogEvent] = []
    @Published var isQueryingLogs: Bool = false
    @Published var timelineEvents: [SecurityTimelineEvent] = []

    // Native Apple Container Agent Sandboxes
    @Published var containerRuntimeState: AppleContainerRuntimeState = AppleContainerRuntimeState(
        status: .serviceStopped,
        detail: "Checking Apple Container runtime…"
    )
    @Published var sandboxes: [AgentSandboxInstance] = []
    @Published var containerNetworks: [AppleContainerNetwork] = []
    @Published var containerImages: [AppleContainerImage] = []
    @Published var savedSandboxProfiles: [SavedSandboxProfile] = []
    @Published var sandboxPolicies: [String: SandboxNetworkPolicy] = [:]
    @Published var pfAppliedSandboxPolicies: [String: SandboxNetworkPolicy] = [:]
    @Published var pfKernelStatus: PFKernelAnchorStatus?
    @Published var lastTaskReceipt: SandboxTaskReceipt?
    @Published var lastStageOutAudit: SandboxStageOutAuditReport?
    @Published var lastSandboxDiff: SandboxDirectoryDiffReport?
    @Published var sandboxDraft: SandboxCreatorDraft = SandboxCreatorDraft()
    @Published var sandboxTraces: [SandboxTraceEvent] = []
    private var autoQuarantinedSandboxes: Set<String> = []
    @Published var isRefreshingSandboxes: Bool = false
    @Published var isPerformingSandboxAction: Bool = false

    var runningSandboxCount: Int {
        sandboxes.filter(\.isRunning).count
    }

    private var pendingFirewallRules: [FirewallBlockRule]?
    private var pendingLockdownState: Bool?
    private var pendingSandboxPolicies: [SandboxNetworkPolicy]?
    private var pendingFirewallSuccessMessage: String?

    private let beaconingTracker = BeaconingTracker()
    private let spoofingTracker = SpoofingAndScanTracker()
    private let privacyTracker = HardwarePrivacyTracker()
    private let fimMonitor = FileIntegrityMonitor()
    private var refreshTickCounter = 0

    private static let mutedRulesDefaultsKey = "limen.anomaly.mutedRules"
    private static let notificationsDefaultsKey = "limen.security.notificationsEnabled"
    private var notifiedEventIDs: Set<String> = []

    let hardwareProfile: HardwareAccelerationProfile = PacketParallelEngine.hardwareProfile
    private let core = LimenCore.shared
    private var monitorTask: Task<Void, Never>?
    private var isRefreshing = false
    private var sampleSeq = 0
    private var prevByteTotals: (timestamp: Date, bytesIn: UInt64, bytesOut: UInt64)?
    private var prevInterfaceCounters: [String: (timestamp: Date, bytesIn: UInt64, bytesOut: UInt64)] = [:]

    init() {
        let savedMuted = Set(UserDefaults.standard.stringArray(forKey: Self.mutedRulesDefaultsKey) ?? [])
        self.mutedAnomalyRules = savedMuted
        self.core.anomalyDetection.setMutedRules(savedMuted)
        self.notificationsEnabled = UserDefaults.standard.bool(forKey: Self.notificationsDefaultsKey)
        self.knownGoodBaseline = Self.loadBaselineFromDisk()
        self.customIOCs = ThreatIntelService.shared.loadCustomIOCs()
    }

    var activeDefenseBadgeCount: Int {
        networkThreats.count + threatIntelHits.count + (isLockdownEnabled ? 1 : 0) + fimEvents.count
    }

    var hostSecurityWarningCount: Int {
        let failCount = hardeningReport?.failingCount ?? 0
        let highRiskPersistence = persistenceItems.filter { $0.riskLevel == .highRisk }.count
        return failCount + highRiskPersistence + baselineDrifts.count
    }

    var defensiveScore: Int {
        var score = 100
        for a in activeAnomalies {
            switch a.severity {
            case .critical: score -= 25
            case .high: score -= 15
            case .medium: score -= 7
            case .low: score -= 3
            }
        }
        let exposedNonLoopback = detailedPorts.filter {
            $0.state == .listening && $0.address != "127.0.0.1" && $0.address != "::1"
        }.count
        if exposedNonLoopback > 12 {
            score -= min(15, (exposedNonLoopback - 12) * 2)
        }
        if let wifi = wifiReport, wifi.healthScore < 70 {
            score -= (70 - wifi.healthScore) / 3
        }
        if let hardening = hardeningReport {
            score -= min(24, hardening.failingCount * 8)
        }
        let highRiskPersist = persistenceItems.filter { $0.riskLevel == .highRisk }.count
        if highRiskPersist > 0 {
            score -= min(20, highRiskPersist * 10)
        }
        return max(0, min(100, score))
    }

    var highOrCriticalAnomalyCount: Int {
        activeAnomalies.filter { $0.severity >= .high }.count
    }

    // MARK: - Monitoring Lifecycle

    func startMonitoring() {
        guard !isShowcaseMode else { return }
        guard !isMonitoring else { return }
        isMonitoring = true
        monitorTask?.cancel()
        monitorTask = Task { [weak self] in
            guard let self else { return }
            self.startFIMIfNeeded()
            await self.refreshAll()
            await self.refreshWiFi(performScan: false)
            await self.refreshHostSecurity()
            await self.refreshUnifiedSecurityLogs()
            await self.refreshSandboxes()
            while !Task.isCancelled && self.isMonitoring {
                let effectiveInterval = self.isAppActive
                    ? max(0.5, self.refreshInterval)
                    : max(10.0, self.refreshInterval)
                let ns = UInt64(effectiveInterval * 1_000_000_000)
                try? await Task.sleep(nanoseconds: ns)
                guard !Task.isCancelled && self.isMonitoring else { break }
                await self.refreshAll()
            }
        }
    }

    func stopMonitoring() {
        isMonitoring = false
        monitorTask?.cancel()
        monitorTask = nil
    }

    func toggleMonitoring() {
        if isMonitoring {
            stopMonitoring()
        } else {
            startMonitoring()
        }
    }

    // MARK: - Cross-View Deep Linking & Reporting

    func navigateToProcess(pid: Int32) {
        pendingSelectedPid = pid
        selectedSection = .surface
    }

    func navigateToPort(portNumber: UInt16) {
        pendingSelectedPort = portNumber
        selectedSection = .surface
    }

    func exportSecurityReportJSON() -> Data? {
        let listening = detailedPorts.filter { $0.state == .listening }
        let report = SecurityReportExport(
            timestamp: Date(),
            hardwareProfile: hardwareProfile,
            defensiveScore: defensiveScore,
            activeAnomalies: activeAnomalies,
            listeningPortCount: listening.count,
            listeningPorts: listening,
            networkReport: networkReport,
            wifiReport: wifiReport,
            hardeningReport: hardeningReport,
            flaggedPersistence: persistenceItems.filter { $0.riskLevel != .trusted },
            baselineDrifts: baselineDrifts
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(report)
    }

    /// Single-pass off-main-thread system snapshot (1 process scan, 1 socket scan, 1 interface scan).
    func refreshAll() async {
        guard !isShowcaseMode else { return }
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }

        let prevTotals = self.prevByteTotals
        let prevIfaces = self.prevInterfaceCounters
        let coreRef = self.core
        let currentBaseline = self.knownGoodBaseline
        let cachedPersistence = self.persistenceItems
        let cachedHostnames = self.resolvedHostnames
        let currentWiFi = self.wifiReport
        let beaconRef = self.beaconingTracker
        let spoofRef = self.spoofingTracker
        let privacyRef = self.privacyTracker

        do {
            let batch: TelemetryBatch = try await Task.detached(priority: .userInitiated) {
                async let procsTask = coreRef.processes.listProcesses()
                async let snapTask = SocketSnapshotService.shared.snapshotAsync()
                async let ifacesTask = coreRef.network.listInterfaces()

                let (procs, snap, ifaces) = try await (procsTask, snapTask, ifacesTask)
                let now = Date()

                // Build NetworkStats and per-interface RX/TX rates from the single interface + socket snapshot
                var totalIn: UInt64 = 0
                var totalOut: UInt64 = 0
                var totalPktsIn: UInt64 = 0
                var totalPktsOut: UInt64 = 0
                var ifaceRates: [String: (rx: Double, tx: Double)] = [:]
                ifaceRates.reserveCapacity(ifaces.count)

                for iface in ifaces {
                    if let prev = prevIfaces[iface.name] {
                        let dt = now.timeIntervalSince(prev.timestamp)
                        if dt > 0.05 {
                            let rx = iface.bytesIn >= prev.bytesIn ? Double(iface.bytesIn - prev.bytesIn) / dt : 0
                            let tx = iface.bytesOut >= prev.bytesOut ? Double(iface.bytesOut - prev.bytesOut) / dt : 0
                            ifaceRates[iface.name] = (rx: rx, tx: tx)
                        } else {
                            ifaceRates[iface.name] = (rx: 0, tx: 0)
                        }
                    } else {
                        ifaceRates[iface.name] = (rx: 0, tx: 0)
                    }

                    if !iface.isLoopback {
                        totalIn &+= iface.bytesIn
                        totalOut &+= iface.bytesOut
                        totalPktsIn &+= iface.packetsIn
                        totalPktsOut &+= iface.packetsOut
                    }
                }
                var rxRate: Double = 0
                var txRate: Double = 0
                if let prev = prevTotals {
                    let dt = now.timeIntervalSince(prev.timestamp)
                    if dt > 0.05 {
                        rxRate = totalIn >= prev.bytesIn ? Double(totalIn - prev.bytesIn) / dt : 0
                        txRate = totalOut >= prev.bytesOut ? Double(totalOut - prev.bytesOut) / dt : 0
                    }
                }
                let establishedCount = snap.connections.filter { $0.state == .established }.count
                let listeningCount = snap.listeningPorts.count
                let stats = NetworkStats(
                    timestamp: now,
                    totalBytesIn: totalIn,
                    totalBytesOut: totalOut,
                    totalPacketsIn: totalPktsIn,
                    totalPacketsOut: totalPktsOut,
                    activeConnections: establishedCount,
                    bytesInPerSecond: rxRate,
                    bytesOutPerSecond: txRate
                )

                // Build DetailedPorts directly from the already-fetched processes & ports (no duplicate scan!)
                let procByPid = Dictionary(uniqueKeysWithValues: procs.map { ($0.id, $0) })
                var portsByPid: [Int32: Set<UInt16>] = [:]
                for port in snap.allPorts {
                    if let pid = port.pid {
                        portsByPid[pid, default: []].insert(port.number)
                    }
                }
                let dPorts = snap.allPorts.map { port -> DetailedPort in
                    let proc = port.pid.flatMap { procByPid[$0] }
                    let siblings: [UInt16]
                    if let pid = port.pid, let set = portsByPid[pid] {
                        siblings = set.filter { $0 != port.number }.sorted()
                    } else {
                        siblings = []
                    }
                    return DetailedPort(port: port, process: proc, siblingPorts: siblings)
                }

                // Stable deterministic IDs for SwiftUI Table diffing
                var seenConnKeys: [String: Int] = [:]
                seenConnKeys.reserveCapacity(snap.connections.count)
                var connRows: [DesktopConnectionRow] = []
                connRows.reserveCapacity(snap.connections.count)
                var externalCount = 0

                for conn in snap.connections {
                    if conn.state == .established &&
                        conn.remoteAddress != "127.0.0.1" &&
                        conn.remoteAddress != "::1" &&
                        conn.remoteAddress != "*" {
                        externalCount += 1
                    }
                    let baseKey = "\(conn.protocol.rawValue)|\(conn.localAddress):\(conn.localPort)|\(conn.remoteAddress):\(conn.remotePort)|\(conn.pid ?? -1)"
                    let dupIdx = seenConnKeys[baseKey, default: 0]
                    seenConnKeys[baseKey] = dupIdx + 1
                    let stableId = dupIdx == 0 ? baseKey : "\(baseKey)#\(dupIdx)"
                    connRows.append(DesktopConnectionRow(id: stableId, connection: conn))
                }

                // Run anomaly detection off the main thread
                let detected = coreRef.anomalyDetection.analyze(
                    processes: procs,
                    connections: snap.connections,
                    ports: snap.allPorts,
                    networkStats: stats
                )
                let history = coreRef.anomalyDetection.getAnomalyHistory()
                let drifts = HostSecurityAuditor.evaluateDrift(
                    baseline: currentBaseline,
                    detailedPorts: dPorts,
                    connections: snap.connections,
                    processes: procs,
                    persistenceItems: cachedPersistence
                )
                let beaconFindings = beaconRef.recordSnapshot(connections: snap.connections, at: now)
                let wifiFindings = spoofRef.checkWiFiIntegrity(report: currentWiFi)
                let allThreats = beaconFindings + wifiFindings
                let intelHits = ThreatIntelService.shared.evaluateTelemetry(
                    connections: snap.connections,
                    resolvedHostnames: cachedHostnames
                )
                let hwState = HardwarePrivacyGuard.sampleState(interfaces: ifaces)
                let hwAlerts = privacyRef.evaluate(state: hwState)

                return TelemetryBatch(
                    processes: procs,
                    connectionRows: connRows,
                    interfaces: ifaces,
                    interfaceRates: ifaceRates,
                    detailedPorts: dPorts,
                    listeningPortCount: listeningCount,
                    externalConnectionCount: externalCount,
                    networkStats: stats,
                    activeAnomalies: detected,
                    anomalyHistory: history,
                    baselineDrifts: drifts,
                    networkThreats: allThreats,
                    threatIntelHits: intelHits,
                    privacyState: hwState,
                    privacyAlerts: hwAlerts,
                    timestamp: now
                )
            }.value

            self.prevByteTotals = (batch.timestamp, batch.networkStats.totalBytesIn, batch.networkStats.totalBytesOut)
            self.prevInterfaceCounters = Dictionary(
                uniqueKeysWithValues: batch.interfaces.map {
                    ($0.name, (batch.timestamp, $0.bytesIn, $0.bytesOut))
                }
            )
            self.processes = batch.processes
            self.connectionRows = batch.connectionRows
            self.interfaces = batch.interfaces
            self.interfaceRates = batch.interfaceRates
            self.detailedPorts = batch.detailedPorts
            self.listeningPortCount = batch.listeningPortCount
            self.externalConnectionCount = batch.externalConnectionCount
            self.networkStats = batch.networkStats
            self.activeAnomalies = batch.activeAnomalies
            self.anomalyHistory = batch.anomalyHistory
            self.baselineDrifts = batch.baselineDrifts
            self.privacyState = batch.privacyState
            self.mergeNetworkThreats(batch.networkThreats)
            self.threatIntelHits = batch.threatIntelHits
            if !batch.privacyAlerts.isEmpty {
                self.privacyAlerts = Array((batch.privacyAlerts + self.privacyAlerts).prefix(100))
            }
            self.recordTelemetryIntoTimeline(
                anomalies: batch.activeAnomalies,
                drifts: batch.baselineDrifts,
                threats: batch.networkThreats,
                intelHits: batch.threatIntelHits,
                privacyAlerts: batch.privacyAlerts
            )
            self.expireFirewallRulesIfNeeded()
            self.lastUpdated = batch.timestamp
            self.baselineSamples += 1
            self.refreshTickCounter += 1
            if self.refreshTickCounter % 15 == 0 {
                Task { [weak self] in
                    await self?.refreshUnifiedSecurityLogs()
                    await self?.reapExpiredAgentSandboxesIfNeeded()
                }
            }
            if self.refreshTickCounter % 30 == 0 && !self.sandboxPolicies.isEmpty {
                Task { [weak self] in
                    await self?.refreshSandboxDynamicDNS(applyToKernel: true)
                }
            }
            if self.selectedSection == .sandboxes && self.refreshTickCounter % 5 == 0 {
                Task { [weak self] in
                    await self?.refreshSandboxes()
                }
            }
            self.dispatchNotificationsIfNeeded(anomalies: batch.activeAnomalies, drifts: batch.baselineDrifts)

            self.sampleSeq += 1
            self.trafficHistory.append(TrafficSample(
                id: self.sampleSeq,
                timestamp: batch.timestamp,
                rxBytesPerSec: batch.networkStats.bytesInPerSecond,
                txBytesPerSec: batch.networkStats.bytesOutPerSecond
            ))
            if self.trafficHistory.count > 60 {
                self.trafficHistory.removeFirst(self.trafficHistory.count - 60)
            }
        } catch {
            self.statusBanner = "Refresh error: \(error.localizedDescription)"
        }
    }

    func clearAnomalyHistory() {
        core.anomalyDetection.clearHistory()
        anomalyHistory = []
    }

    func muteAnomaly(_ anomaly: Anomaly) {
        let key = anomaly.ruleMuteKey
        mutedAnomalyRules.insert(key)
        UserDefaults.standard.set(Array(mutedAnomalyRules).sorted(), forKey: Self.mutedRulesDefaultsKey)
        core.anomalyDetection.muteRule(key)
        activeAnomalies.removeAll { $0.ruleMuteKey == key }
    }

    func unmuteAnomalyRule(_ key: String) {
        mutedAnomalyRules.remove(key)
        UserDefaults.standard.set(Array(mutedAnomalyRules).sorted(), forKey: Self.mutedRulesDefaultsKey)
        core.anomalyDetection.unmuteRule(key)
    }

    func clearMutedAnomalyRules() {
        mutedAnomalyRules.removeAll()
        UserDefaults.standard.removeObject(forKey: Self.mutedRulesDefaultsKey)
        core.anomalyDetection.clearMutedRules()
    }

    // MARK: - Host Security, Baseline & macOS Notifications

    func refreshHostSecurity() async {
        guard !isShowcaseMode else { return }
        guard !isAuditingHostSecurity else { return }
        isAuditingHostSecurity = true
        defer { isAuditingHostSecurity = false }

        let listeningPorts = detailedPorts.map(\.port)
        let currentPorts = detailedPorts
        let currentConns = connectionRows.map(\.connection)
        let currentProcs = processes
        let currentBaseline = knownGoodBaseline

        let (hardening, persistence, drifts) = await Task.detached(priority: .utility) {
            let report = HostSecurityAuditor.auditHardening(listeningPorts: listeningPorts)
            let items = HostSecurityAuditor.auditPersistence()
            let driftItems = HostSecurityAuditor.evaluateDrift(
                baseline: currentBaseline,
                detailedPorts: currentPorts,
                connections: currentConns,
                processes: currentProcs,
                persistenceItems: items
            )
            return (report, items, driftItems)
        }.value

        self.hardeningReport = hardening
        self.persistenceItems = persistence
        self.baselineDrifts = drifts
    }

    func saveCurrentAsBaseline() {
        let ports = detailedPorts
        let persistence = persistenceItems
        let baseline = HostSecurityAuditor.buildBaseline(
            detailedPorts: ports,
            persistenceItems: persistence
        )
        knownGoodBaseline = baseline
        Self.saveBaselineToDisk(baseline)
        baselineDrifts = HostSecurityAuditor.evaluateDrift(
            baseline: baseline,
            detailedPorts: ports,
            connections: connectionRows.map(\.connection),
            processes: processes,
            persistenceItems: persistence
        )
        statusBanner = "Saved known-good baseline (\(baseline.approvedLANPorts.count) LAN ports, \(baseline.approvedPersistence.count) persistence entries)."
    }

    func clearSavedBaseline() {
        knownGoodBaseline = nil
        if let url = Self.baselineFileURL() {
            try? FileManager.default.removeItem(at: url)
        }
        baselineDrifts = HostSecurityAuditor.evaluateDrift(
            baseline: nil,
            detailedPorts: detailedPorts,
            connections: connectionRows.map(\.connection),
            processes: processes,
            persistenceItems: persistenceItems
        )
        statusBanner = "Cleared saved known-good baseline."
    }

    func setNotificationsEnabled(_ enabled: Bool) {
        notificationsEnabled = enabled
        UserDefaults.standard.set(enabled, forKey: Self.notificationsDefaultsKey)
        #if canImport(UserNotifications)
        if enabled && Bundle.main.bundleIdentifier != nil {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
        #endif
    }

    private func dispatchNotificationsIfNeeded(anomalies: [Anomaly], drifts: [BaselineDriftItem]) {
        guard notificationsEnabled else { return }
        #if canImport(UserNotifications)
        guard Bundle.main.bundleIdentifier != nil else { return }
        let center = UNUserNotificationCenter.current()

        for drift in drifts {
            let key = "drift|\(drift.id)"
            guard notifiedEventIDs.insert(key).inserted else { continue }
            let content = UNMutableNotificationContent()
            content.title = "Limen — \(drift.kind.rawValue)"
            content.body = drift.detail
            content.sound = .default
            center.add(UNNotificationRequest(identifier: key, content: content, trigger: nil))
        }

        for anomaly in anomalies where anomaly.severity >= .high {
            let key = "anomaly|\(anomaly.deduplicationKey)"
            guard notifiedEventIDs.insert(key).inserted else { continue }
            let content = UNMutableNotificationContent()
            content.title = "Limen [\(anomaly.severity.rawValue)] — \(anomaly.title)"
            content.body = anomaly.description
            content.sound = .default
            center.add(UNNotificationRequest(identifier: key, content: content, trigger: nil))
        }

        if notifiedEventIDs.count > 512 {
            notifiedEventIDs.removeAll(keepingCapacity: true)
        }
        #endif
    }

    private static func baselineFileURL() -> URL? {
        guard let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        return appSupport
            .appendingPathComponent("Limen", isDirectory: true)
            .appendingPathComponent("known-good-baseline.json")
    }

    private static func loadBaselineFromDisk() -> KnownGoodBaseline? {
        guard let url = baselineFileURL(),
              let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(KnownGoodBaseline.self, from: data)
    }

    private static func saveBaselineToDisk(_ baseline: KnownGoodBaseline) {
        guard let url = baselineFileURL() else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(baseline) {
            try? data.write(to: url, options: .atomic)
        }
    }

    // MARK: - Active Defense: PF Firewall, Process Freeze, IOC Scanner, FIM, Logs & Timeline

    func startFIMIfNeeded() {
        guard !isFIMActive else { return }
        isFIMActive = true
        fimMonitor.startWatching { [weak self] events in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.fimEvents = Array((events + self.fimEvents).prefix(200))
                for ev in events {
                    self.appendTimelineEvent(SecurityTimelineEvent(
                        id: "tl-fim-\(ev.id)",
                        timestamp: ev.detectedAt,
                        source: .fim,
                        severity: ev.severity,
                        title: "File \(ev.changeType.rawValue): \((ev.path as NSString).lastPathComponent)",
                        detail: ev.path,
                        relatedPid: nil,
                        relatedPort: nil,
                        relatedAddress: nil
                    ))
                }
            }
        }
    }

    func toggleFIM(_ enabled: Bool) {
        if enabled {
            startFIMIfNeeded()
        } else {
            fimMonitor.stopWatching()
            isFIMActive = false
        }
    }

    func refreshUnifiedSecurityLogs() async {
        guard !isQueryingLogs else { return }
        isQueryingLogs = true
        defer { isQueryingLogs = false }
        let events = await Task.detached(priority: .utility) {
            UnifiedLogSecurityMonitor.queryRecentSecurityLogs(lastMinutes: 10)
        }.value
        self.securityLogEvents = events
        for ev in events where ev.severity >= .high {
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-log-\(ev.id)",
                timestamp: ev.timestamp,
                source: .unifiedLog,
                severity: ev.severity,
                title: "\(ev.category.rawValue) (\(ev.processName))",
                detail: ev.message,
                relatedPid: nil,
                relatedPort: nil,
                relatedAddress: nil
            ))
        }
    }

    func requestBlockIP(_ rawIP: String, duration: FirewallRuleDuration, reason: String = "Blocked by defender") {
        guard let validIP = FirewallContainmentService.validateIPOrCIDR(rawIP) else {
            statusBanner = "Invalid or protected IP/CIDR: '\(rawIP)' (loopback & wildcard are blocked for safety)."
            return
        }
        let expiresAt = duration.seconds.map { Date().addingTimeInterval($0) }
        var nextRules = firewallRules.filter { !($0.kind == .blockIP && $0.target == validIP) }
        nextRules.insert(FirewallBlockRule(
            kind: .blockIP,
            target: validIP,
            proto: "any",
            reason: reason,
            expiresAt: expiresAt
        ), at: 0)
        applyFirewallState(
            rules: nextRules,
            lockdown: isLockdownEnabled,
            description: "Block \(validIP) (\(duration.rawValue)) in PF anchor \(FirewallContainmentService.pfAnchorName)",
            successNote: "Blocked \(validIP) via PF (\(duration.rawValue))."
        )
    }

    func requestShieldPort(_ port: UInt16, proto: String, duration: FirewallRuleDuration, reason: String = "LAN exposure shielded") {
        guard port > 0 else { return }
        let normProto = ["tcp", "udp"].contains(proto.lowercased()) ? proto.lowercased() : "any"
        let expiresAt = duration.seconds.map { Date().addingTimeInterval($0) }
        var nextRules = firewallRules.filter { !($0.kind == .shieldLANPort && $0.target == "\(port)" && $0.proto == normProto) }
        nextRules.insert(FirewallBlockRule(
            kind: .shieldLANPort,
            target: "\(port)",
            proto: normProto,
            reason: reason,
            expiresAt: expiresAt
        ), at: 0)
        applyFirewallState(
            rules: nextRules,
            lockdown: isLockdownEnabled,
            description: "Shield port :\(port)/\(normProto.uppercased()) from LAN (allow lo0 only)",
            successNote: "Shielded port :\(port) from LAN via PF."
        )
    }

    func requestRemoveFirewallRule(id: String) {
        let nextRules = firewallRules.filter { $0.id != id }
        applyFirewallState(
            rules: nextRules,
            lockdown: isLockdownEnabled,
            description: "Remove firewall rule from PF anchor \(FirewallContainmentService.pfAnchorName)",
            successNote: "Removed PF rule."
        )
    }

    func requestFlushFirewallRules() {
        applyFirewallState(
            rules: [],
            lockdown: false,
            description: "Flush all Limen rules and disable emergency lockdown",
            successNote: "Flushed PF anchor \(FirewallContainmentService.pfAnchorName)."
        )
    }

    func requestToggleLockdown(_ enabled: Bool) {
        applyFirewallState(
            rules: firewallRules,
            lockdown: enabled,
            description: enabled
                ? "Enable Emergency Host Lockdown (drop all non-loopback traffic except DHCP)"
                : "Disable Emergency Host Lockdown",
            successNote: enabled ? "Emergency host lockdown ENABLED." : "Emergency host lockdown disabled."
        )
    }

    private func applyFirewallState(
        rules: [FirewallBlockRule],
        lockdown: Bool,
        sandboxPolicies overridePolicies: [SandboxNetworkPolicy]? = nil,
        description: String,
        successNote: String,
        password: String? = nil
    ) {
        guard !isApplyingFirewall else { return }
        isApplyingFirewall = true
        firewallAuthError = nil
        let effectivePolicies = overridePolicies ?? Array(self.sandboxPolicies.values)
        pendingFirewallRules = rules
        pendingLockdownState = lockdown
        pendingSandboxPolicies = effectivePolicies
        pendingFirewallDescription = description
        pendingFirewallSuccessMessage = successNote

        Task.detached(priority: .userInitiated) { [weak self] in
            let result = FirewallContainmentService.applyAnchorRules(
                rules: rules,
                lockdownEnabled: lockdown,
                sandboxPolicies: effectivePolicies,
                password: password
            )
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isApplyingFirewall = false
                switch result {
                case .success(let msg):
                    self.firewallRules = rules.filter { !$0.isExpired }
                    self.isLockdownEnabled = lockdown
                    self.pfAppliedSandboxPolicies = Dictionary(
                        uniqueKeysWithValues: effectivePolicies
                            .filter { $0.hasActiveRestrictions }
                            .map { ($0.sandboxName, $0) }
                    )
                    self.showFirewallPasswordSheet = false
                    self.firewallAuthError = nil
                    self.pendingFirewallRules = nil
                    self.pendingLockdownState = nil
                    self.pendingSandboxPolicies = nil
                    self.statusBanner = successNote
                    Task.detached(priority: .utility) { [weak self] in
                        let kernel = FirewallContainmentService.readKernelAnchorStatus()
                        await MainActor.run { [weak self] in
                            self?.pfKernelStatus = kernel
                        }
                    }
                    self.appendTimelineEvent(SecurityTimelineEvent(
                        id: "tl-fw-\(UUID().uuidString)",
                        timestamp: Date(),
                        source: .firewall,
                        severity: lockdown ? .critical : .medium,
                        title: successNote,
                        detail: msg,
                        relatedPid: nil,
                        relatedPort: nil,
                        relatedAddress: nil
                    ))
                case .requiresPassword:
                    self.showFirewallPasswordSheet = true
                    self.firewallAuthError = nil
                case .authFailed(let err):
                    self.showFirewallPasswordSheet = true
                    self.firewallAuthError = err
                case .blockedSafety(let err), .failed(let err):
                    self.showFirewallPasswordSheet = false
                    self.statusBanner = "PF error: \(err)"
                }
            }
        }
    }

    func submitFirewallSudoPassword(_ password: String) {
        guard !password.isEmpty,
              let rules = pendingFirewallRules,
              let lockdown = pendingLockdownState else { return }
        applyFirewallState(
            rules: rules,
            lockdown: lockdown,
            sandboxPolicies: pendingSandboxPolicies,
            description: pendingFirewallDescription,
            successNote: pendingFirewallSuccessMessage ?? "Updated PF anchor.",
            password: password
        )
    }

    func cancelFirewallPasswordPrompt() {
        showFirewallPasswordSheet = false
        isApplyingFirewall = false
        firewallAuthError = nil
        pendingFirewallRules = nil
        pendingLockdownState = nil
        pendingSandboxPolicies = nil
    }

    private func expireFirewallRulesIfNeeded() {
        let expired = firewallRules.filter(\.isExpired)
        guard !expired.isEmpty else { return }
        let remaining = firewallRules.filter { !$0.isExpired }
        firewallRules = remaining
        Task.detached(priority: .utility) {
            if FirewallContainmentService.hasCachedSudoTicket() {
                _ = FirewallContainmentService.applyAnchorRules(
                    rules: remaining,
                    lockdownEnabled: false,
                    password: nil
                )
            }
        }
    }

    @discardableResult
    func suspendProcess(pid: Int32, reason: String = "Suspended from Limen") -> String {
        guard let proc = processes.first(where: { $0.id == pid }) else {
            return "Process PID \(pid) not found."
        }
        let res = FirewallContainmentService.suspendProcess(pid: pid, name: proc.name, userId: proc.userId)
        switch res {
        case .success(let msg):
            if !suspendedProcesses.contains(where: { $0.pid == pid }) {
                suspendedProcesses.insert(SuspendedProcessEntry(pid: pid, name: proc.name, reason: reason), at: 0)
            }
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-suspend-\(pid)-\(Int64(Date().timeIntervalSince1970))",
                timestamp: Date(),
                source: .containment,
                severity: .medium,
                title: "Suspended \(proc.name) (PID \(pid))",
                detail: msg,
                relatedPid: pid,
                relatedPort: nil,
                relatedAddress: nil
            ))
            statusBanner = msg
            return msg
        case .blockedSafety(let msg), .failed(let msg), .authFailed(let msg):
            statusBanner = msg
            return msg
        case .requiresPassword:
            return "Administrator privileges required."
        }
    }

    @discardableResult
    func resumeProcess(pid: Int32) -> String {
        let name = suspendedProcesses.first(where: { $0.pid == pid })?.name
            ?? processes.first(where: { $0.id == pid })?.name
            ?? "PID \(pid)"
        let res = FirewallContainmentService.resumeProcess(pid: pid, name: name)
        switch res {
        case .success(let msg):
            suspendedProcesses.removeAll { $0.pid == pid }
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-resume-\(pid)-\(Int64(Date().timeIntervalSince1970))",
                timestamp: Date(),
                source: .containment,
                severity: .low,
                title: "Resumed \(name) (PID \(pid))",
                detail: msg,
                relatedPid: pid,
                relatedPort: nil,
                relatedAddress: nil
            ))
            statusBanner = msg
            return msg
        case .blockedSafety(let msg), .failed(let msg), .authFailed(let msg):
            statusBanner = msg
            return msg
        case .requiresPassword:
            return "Administrator privileges required."
        }
    }

    func scanProcessBinary(pid: Int32) async -> BinaryIOCScanReport? {
        guard let proc = processes.first(where: { $0.id == pid }),
              let path = proc.path else {
            statusBanner = "No executable path available for PID \(pid)."
            return nil
        }
        return await scanBinaryAtPath(path, pid: pid, processName: proc.name)
    }

    func scanBinaryAtPath(_ path: String, pid: Int32? = nil, processName: String? = nil) async -> BinaryIOCScanReport {
        isScanningBinary = true
        defer { isScanningBinary = false }
        let report = await Task.detached(priority: .userInitiated) {
            ThreatIntelService.scanBinary(atPath: path, pid: pid, processName: processName)
        }.value
        self.lastBinaryScanReport = report
        if report.intelHit != nil || !report.matchedSignatures.isEmpty || report.riskScore >= 40 {
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-scan-\((path as NSString).lastPathComponent)-\(Int64(Date().timeIntervalSince1970))",
                timestamp: Date(),
                source: .threatIntel,
                severity: report.intelHit != nil ? .critical : (report.riskScore >= 50 ? .high : .medium),
                title: "IOC Scan: \((path as NSString).lastPathComponent) (Risk \(report.riskScore)/100)",
                detail: report.matchedSignatures.isEmpty ? report.trustInfo.summary : "Matched: \(report.matchedSignatures.joined(separator: ", "))",
                relatedPid: pid,
                relatedPort: nil,
                relatedAddress: nil
            ))
        }
        return report
    }

    func addCustomIOC(type: IOCIndicatorType, value: String, label: String, severity: AnomalySeverity) {
        let entry = IOCEntry(type: type, value: value, label: label, severity: severity, isBuiltIn: false)
        ThreatIntelService.shared.addCustomIOC(entry)
        ThreatIntelService.shared.saveCustomIOCs()
        customIOCs = ThreatIntelService.shared.getCustomIOCs()
        statusBanner = "Added \(type.rawValue) IOC: \(value)"
    }

    func removeCustomIOC(id: String) {
        ThreatIntelService.shared.removeCustomIOC(id: id)
        ThreatIntelService.shared.saveCustomIOCs()
        customIOCs = ThreatIntelService.shared.getCustomIOCs()
    }

    func mergeNetworkThreats(_ incoming: [NetworkThreatFinding]) {
        guard !incoming.isEmpty else { return }
        var map = Dictionary(uniqueKeysWithValues: networkThreats.map { ($0.id, $0) })
        for finding in incoming {
            map[finding.id] = finding
        }
        networkThreats = Array(map.values.sorted {
            if $0.severity != $1.severity { return $0.severity > $1.severity }
            return $0.detectedAt > $1.detectedAt
        }.prefix(100))
    }

    private func appendTimelineEvent(_ event: SecurityTimelineEvent) {
        if let idx = timelineEvents.firstIndex(where: { $0.id == event.id }) {
            timelineEvents.remove(at: idx)
        }
        timelineEvents.insert(event, at: 0)
        if timelineEvents.count > 500 {
            timelineEvents = Array(timelineEvents.prefix(500))
        }
    }

    private func recordTelemetryIntoTimeline(
        anomalies: [Anomaly],
        drifts: [BaselineDriftItem],
        threats: [NetworkThreatFinding],
        intelHits: [ThreatIntelHit],
        privacyAlerts: [HardwarePrivacyAlert]
    ) {
        var added = false
        var existingIDs = Set(timelineEvents.map(\.id))

        for a in anomalies {
            let id = "tl-anom-\(a.deduplicationKey)"
            if existingIDs.insert(id).inserted {
                timelineEvents.append(SecurityTimelineEvent(
                    id: id, timestamp: a.timestamp, source: .anomaly, severity: a.severity,
                    title: a.title, detail: a.description,
                    relatedPid: a.relatedPid, relatedPort: a.relatedPort, relatedAddress: a.relatedAddress
                ))
                added = true
            }
        }
        for d in drifts {
            let id = "tl-drift-\(d.id)"
            if existingIDs.insert(id).inserted {
                timelineEvents.append(SecurityTimelineEvent(
                    id: id, timestamp: d.detectedAt, source: .baseline, severity: d.severity,
                    title: d.title, detail: d.detail,
                    relatedPid: d.relatedPid, relatedPort: d.relatedPort, relatedAddress: nil
                ))
                added = true
            }
        }
        for t in threats {
            let id = "tl-nids-\(t.id)"
            if existingIDs.insert(id).inserted {
                timelineEvents.append(SecurityTimelineEvent(
                    id: id, timestamp: t.detectedAt, source: .nids, severity: t.severity,
                    title: t.title, detail: t.detail,
                    relatedPid: t.relatedPid, relatedPort: t.relatedPort, relatedAddress: t.relatedAddress
                ))
                added = true
            }
        }
        for h in intelHits {
            let id = "tl-intel-\(h.id)"
            if existingIDs.insert(id).inserted {
                timelineEvents.append(SecurityTimelineEvent(
                    id: id, timestamp: h.detectedAt, source: .threatIntel, severity: h.indicator.severity,
                    title: "IOC Match: \(h.indicator.label)", detail: h.context,
                    relatedPid: h.relatedPid, relatedPort: h.relatedPort, relatedAddress: h.relatedAddress
                ))
                added = true
            }
        }
        for p in privacyAlerts {
            let id = "tl-priv-\(p.id)"
            if existingIDs.insert(id).inserted {
                timelineEvents.append(SecurityTimelineEvent(
                    id: id, timestamp: p.detectedAt, source: .privacy, severity: p.severity,
                    title: p.title, detail: p.detail,
                    relatedPid: nil, relatedPort: nil, relatedAddress: nil
                ))
                added = true
            }
        }

        if added {
            timelineEvents.sort { $0.timestamp > $1.timestamp }
            if timelineEvents.count > 500 {
                timelineEvents = Array(timelineEvents.prefix(500))
            }
        }
    }

    func exportForensicBundleJSON() -> Data? {
        var externalConns: [NetworkConnection] = []
        externalConns.reserveCapacity(connectionRows.count)
        for row in connectionRows {
            let conn = row.connection
            if conn.state == .established &&
                conn.remoteAddress != "127.0.0.1" &&
                conn.remoteAddress != "::1" &&
                conn.remoteAddress != "*" {
                externalConns.append(conn)
            }
        }
        let bundle = ForensicBundleExport(
            exportedAt: Date(),
            hardwareProfile: hardwareProfile,
            defensiveScore: defensiveScore,
            lockdownEnabled: isLockdownEnabled,
            firewallRules: firewallRules,
            suspendedProcesses: suspendedProcesses,
            timelineEvents: timelineEvents,
            activeAnomalies: activeAnomalies,
            networkThreats: networkThreats,
            threatIntelHits: threatIntelHits,
            fimEvents: fimEvents,
            privacyState: privacyState,
            privacyAlerts: privacyAlerts,
            securityLogEvents: securityLogEvents,
            hardeningReport: hardeningReport,
            flaggedPersistence: persistenceItems.filter { $0.riskLevel != .trusted },
            baselineDrifts: baselineDrifts,
            externalConnections: externalConns,
            sandboxes: sandboxes,
            sandboxTraces: sandboxTraces
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(bundle)
    }

    // MARK: - Defensive Actions (Process & Port Control)

    func terminateProcess(pid: Int32, forceQuit: Bool = false, escalate: Bool = true) async -> String {
        let proc = processes.first(where: { $0.id == pid })
        let res = await core.terminateProcessVerified(
            pid: pid,
            forceQuit: forceQuit,
            expectedStartTime: proc?.startTime,
            escalate: escalate
        )
        SocketSnapshotService.shared.invalidate()
        await refreshAll()
        switch res {
        case .success:
            return "Terminated PID \(pid)."
        case .blocked(let reason):
            return "Blocked: \(reason)"
        case .requiresConfirmation(_, let msg):
            return "Confirmation required: \(msg)"
        case .accessDenied:
            return "Access denied terminating PID \(pid)."
        case .processNotFound:
            return "Process \(pid) already exited."
        case .failed(let err):
            return "Failed: \(err)"
        }
    }

    func closePort(_ detailed: DetailedPort, forceQuit: Bool = false, escalate: Bool = true) async -> String {
        let res = await core.closeDetailedPorts([detailed], forceQuit: forceQuit, escalate: escalate)
        SocketSnapshotService.shared.invalidate()
        await refreshAll()
        if res.succeeded > 0 {
            return "Closed port \(detailed.number) (\(detailed.proto.rawValue))."
        }
        return "Could not close port \(detailed.number) (failed: \(res.failed), skipped: \(res.skippedCritical + res.skippedSystem))."
    }

    func closeAllNonCriticalPorts() async -> String {
        let res = await core.closeAllNonCriticalPorts(forceQuit: false)
        SocketSnapshotService.shared.invalidate()
        await refreshAll()
        return "Closed \(res.succeeded) port(s), failed \(res.failed), skipped \(res.skippedCritical + res.skippedSystem)."
    }

    // MARK: - Concurrent Reverse DNS, Network Doctor & Latency Probing

    func resolveHostnames(for rows: [DesktopConnectionRow]) {
        let existing = resolvedHostnames
        let uniqueIPs = Array(Set(rows.map(\.remoteAddress)).filter {
            !$0.isEmpty && $0 != "*" && $0 != "0.0.0.0" && $0 != "::" && $0 != "127.0.0.1" && $0 != "::1" && existing[$0] == nil
        }.prefix(24))
        guard !uniqueIPs.isEmpty else { return }

        let coreRef = self.core
        Task.detached(priority: .utility) { [weak self] in
            var resolved: [String: String] = [:]
            await withTaskGroup(of: (String, String?).self) { group in
                for ip in uniqueIPs {
                    group.addTask {
                        let host = await coreRef.network.resolveHostname(for: ip)
                        return (ip, host)
                    }
                }
                for await (ip, host) in group {
                    if let host { resolved[ip] = host }
                }
            }
            guard !resolved.isEmpty else { return }
            let finalMap = resolved
            await MainActor.run { [weak self] in
                guard let self else { return }
                for (k, v) in finalMap {
                    self.resolvedHostnames[k] = v
                }
            }
        }
    }

    func runNetworkDiagnostics() async {
        guard !isRunningNetworkDiag else { return }
        isRunningNetworkDiag = true
        defer { isRunningNetworkDiag = false }
        do {
            let report = try await core.networkAnalyzer.analyzeNetwork(probeCount: 4, includeWiFiScan: false)
            self.networkReport = report
            if let wifi = report.wifiReport {
                self.wifiReport = wifi
            }
        } catch {
            self.statusBanner = "Diagnostics error: \(error.localizedDescription)"
        }
    }

    func runProbe(host: String, port: UInt16?, count: Int = 5) async {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isRunningProbe else { return }
        isRunningProbe = true
        defer { isRunningProbe = false }
        if let port, port > 0 {
            self.probeResult = await LatencyProber.probeTCP(host: trimmed, port: port, count: count)
        } else {
            self.probeResult = await LatencyProber.probeICMP(host: trimmed, count: count)
        }
    }

    // MARK: - Wi-Fi Security

    func refreshWiFi(performScan: Bool) async {
        guard !isScanningWiFi else { return }
        isScanningWiFi = true
        defer { isScanningWiFi = false }
        let report = await core.wifi.analyzeWiFi(interfaceName: nil, performScan: performScan)
        self.wifiReport = report
    }

    // MARK: - Native Apple Container Agent Sandboxes

    func refreshSandboxes() async {
        guard !isShowcaseMode else { return }
        guard !isRefreshingSandboxes else { return }
        isRefreshingSandboxes = true
        defer { isRefreshingSandboxes = false }

        let result = await Task.detached(priority: .utility) { () -> (
            AppleContainerRuntimeState,
            [AgentSandboxInstance],
            [AppleContainerNetwork],
            [AppleContainerImage],
            [SavedSandboxProfile],
            [SandboxNetworkPolicy],
            PFKernelAnchorStatus,
            [SandboxTraceEvent]
        ) in
            let runtime = AppleContainerService.detectRuntime()
            let traces = AppleContainerTraceStore.shared.load(limit: 250)
            let profiles = SandboxProfileStore.shared.loadAll()
            var policies = SandboxNetworkPolicyStore.shared.loadAll()
            let kernel = FirewallContainmentService.readKernelAnchorStatus()
            guard runtime.isReady else {
                return (runtime, [], [], [], profiles, policies, kernel, traces)
            }
            let list = (try? AppleContainerService.listSandboxes(includeStopped: true, managedOnly: false, includeStats: true).get()) ?? []
            let networks = (try? AppleContainerService.listNetworks().get()) ?? []
            let images = (try? AppleContainerService.listImages().get()) ?? []

            // Keep saved policy VM IPs & gateways synchronized with live running instances.
            let byID = Dictionary(uniqueKeysWithValues: list.map { ($0.id, $0) })
            for i in policies.indices {
                if let inst = byID[policies[i].sandboxName] {
                    if let ip = inst.ipAddress, policies[i].vmIPAddress != ip {
                        policies[i].vmIPAddress = ip
                        SandboxNetworkPolicyStore.shared.upsert(policies[i])
                    }
                    if let gw = inst.gateway, policies[i].gatewayIP != gw {
                        policies[i].gatewayIP = gw
                        SandboxNetworkPolicyStore.shared.upsert(policies[i])
                    }
                }
            }
            return (runtime, list, networks, images, profiles, policies, kernel, traces)
        }.value

        self.containerRuntimeState = result.0
        self.sandboxes = result.1
        self.containerNetworks = result.2
        self.containerImages = result.3
        self.savedSandboxProfiles = result.4
        self.sandboxPolicies = Dictionary(uniqueKeysWithValues: result.5.map { ($0.sandboxName, $0) })
        self.pfKernelStatus = result.6
        self.sandboxTraces = result.7
    }

    func startContainerService() async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.startSystemService(enableKernelInstall: true)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            statusBanner = err.localizedDescription
            return err.localizedDescription
        }
    }

    func stopContainerService() async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.stopSystemService()
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            statusBanner = err.localizedDescription
            return err.localizedDescription
        }
    }

    func createAgentSandbox(
        config: AgentSandboxConfig,
        initialPolicy: SandboxNetworkPolicy? = nil,
        applyPFOnLaunch: Bool = false,
        startImmediately: Bool = true
    ) async -> Result<SandboxLaunchResult, SandboxServiceError> {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }

        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.launchSandbox(config: config, startImmediately: startImmediately, dryRun: false)
        }.value

        if case .success(let launch) = res {
            var appliedTargetPolicy: SandboxNetworkPolicy? = nil
            if var policy = initialPolicy, policy.hasActiveRestrictions {
                policy.sandboxName = launch.name
                let savedPolicy = await Task.detached(priority: .userInitiated) { () -> SandboxNetworkPolicy in
                    var resolved = policy.resolvingHostTargets()
                    if case .success(let inst) = AppleContainerService.inspectSandbox(name: launch.name) {
                        resolved.vmIPAddress = inst.ipAddress
                        resolved.gatewayIP = inst.gateway
                    }
                    SandboxNetworkPolicyStore.shared.upsert(resolved)
                    return resolved
                }.value
                sandboxPolicies[launch.name] = savedPolicy
                appliedTargetPolicy = savedPolicy
            }
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-sbx-launch-\(launch.name)-\(Int64(Date().timeIntervalSince1970))",
                timestamp: Date(),
                source: .sandbox,
                severity: config.networkMode == .internalOnly ? .low : .medium,
                title: "Sandbox \(startImmediately ? "Started" : "Created"): \(launch.name)",
                detail: "Preset \(launch.preset.rawValue) • \(launch.image) • net=\(launch.network) • sha256:\(launch.configSHA256.prefix(12))",
                relatedPid: nil,
                relatedPort: nil,
                relatedAddress: nil
            ))
            statusBanner = "Launched agent sandbox '\(launch.name)'."
            if applyPFOnLaunch, startImmediately, let pol = appliedTargetPolicy, pol.vmIPAddress != nil {
                applyFirewallState(
                    rules: firewallRules,
                    lockdown: isLockdownEnabled,
                    sandboxPolicies: Array(sandboxPolicies.values),
                    description: "Apply initial PF network policy for sandbox '\(launch.name)' (\(pol.egressMode.title))",
                    successNote: "Applied initial PF policy for '\(launch.name)'."
                )
            }
        }
        await refreshSandboxes()
        return res
    }

    func execInAgentSandbox(
        name: String,
        commandLine: String,
        workdir: String? = nil
    ) async -> Result<SandboxExecResult, SandboxServiceError> {
        let trimmed = commandLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failure(.validationFailed("Enter a command to execute."))
        }
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }

        let agentId = sandboxes.first(where: { $0.id == name })?.agentId
        let sessionId = sandboxes.first(where: { $0.id == name })?.sessionId
        let args = ["/bin/sh", "-c", trimmed]

        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.execInSandbox(
                name: name,
                command: args,
                workdir: workdir,
                agentId: agentId,
                sessionId: sessionId
            )
        }.value

        sandboxTraces = await Task.detached(priority: .utility) {
            AppleContainerTraceStore.shared.load(limit: 250)
        }.value
        return res
    }

    func fetchAgentSandboxLogs(name: String, tail: Int = 200, bootLog: Bool) async -> String {
        let res = await Task.detached(priority: .utility) {
            AppleContainerService.fetchLogs(name: name, tail: tail, bootLog: bootLog)
        }.value
        switch res {
        case .success(let text): return text
        case .failure(let err): return "Error: \(err.localizedDescription)"
        }
    }

    func startAgentSandbox(name: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.startSandbox(name: name)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-sbx-start-\(name)-\(Int64(Date().timeIntervalSince1970))",
                timestamp: Date(),
                source: .sandbox,
                severity: .low,
                title: "Sandbox Started: \(name)",
                detail: msg,
                relatedPid: nil,
                relatedPort: nil,
                relatedAddress: nil
            ))
            return msg
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func stopAgentSandbox(name: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.stopSandbox(name: name)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-sbx-stop-\(name)-\(Int64(Date().timeIntervalSince1970))",
                timestamp: Date(),
                source: .sandbox,
                severity: .low,
                title: "Sandbox Stopped: \(name)",
                detail: msg,
                relatedPid: nil,
                relatedPort: nil,
                relatedAddress: nil
            ))
            return msg
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func deleteAgentSandbox(name: String, force: Bool) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.deleteSandbox(name: name, force: force)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg): return msg
        case .failure(let err): return err.localizedDescription
        }
    }

    func quarantineAgentSandbox(instance: AgentSandboxInstance) {
        guard let ip = instance.ipAddress,
              let validIP = FirewallContainmentService.validateIPOrCIDR(ip) else {
            statusBanner = "Sandbox '\(instance.id)' does not have a blockable vmnet IP."
            return
        }
        var policy = sandboxPolicies[instance.id] ?? SandboxNetworkPolicy(sandboxName: instance.id)
        policy.vmIPAddress = validIP
        policy.gatewayIP = instance.gateway
        policy.egressMode = .quarantined
        SandboxNetworkPolicyStore.shared.upsert(policy)
        sandboxPolicies[instance.id] = policy

        AppleContainerTraceStore.shared.record(SandboxTraceEvent(
            sandboxName: instance.id,
            agentId: instance.agentId,
            sessionId: instance.sessionId,
            eventType: .pfQuarantined,
            summary: "Requested PF quarantine for VM IP \(validIP) in \(FirewallContainmentService.pfAnchorName)",
            vmIPAddress: validIP
        ))
        sandboxTraces = AppleContainerTraceStore.shared.load(limit: 250)

        applyFirewallState(
            rules: firewallRules,
            lockdown: isLockdownEnabled,
            sandboxPolicies: Array(sandboxPolicies.values),
            description: "Quarantine sandbox '\(instance.id)' (\(validIP)) in PF anchor \(FirewallContainmentService.pfAnchorName)",
            successNote: "Quarantined sandbox '\(instance.id)' (\(validIP)) via PF."
        )
    }

    func saveSandboxNetworkPolicy(_ draft: SandboxNetworkPolicy, applyPF: Bool) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }

        let inst = sandboxes.first(where: { $0.id == draft.sandboxName })
        var toSave = draft
        if let ip = inst?.ipAddress { toSave.vmIPAddress = ip }
        if let gw = inst?.gateway { toSave.gatewayIP = gw }

        let resolved = await Task.detached(priority: .userInitiated) { () -> SandboxNetworkPolicy in
            let updated = toSave.resolvingHostTargets()
            SandboxNetworkPolicyStore.shared.upsert(updated)
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: updated.sandboxName,
                agentId: inst?.agentId,
                sessionId: inst?.sessionId,
                eventType: updated.egressMode == .quarantined ? .pfQuarantined : .networkPolicyUpdated,
                summary: "Saved network policy: mode=\(updated.egressMode.rawValue), blockLAN=\(updated.blockPrivateLAN), rules=\(updated.rules.count)",
                vmIPAddress: updated.vmIPAddress
            ))
            return updated
        }.value

        sandboxPolicies[resolved.sandboxName] = resolved
        sandboxTraces = AppleContainerTraceStore.shared.load(limit: 250)

        if applyPF {
            applyFirewallState(
                rules: firewallRules,
                lockdown: isLockdownEnabled,
                sandboxPolicies: Array(sandboxPolicies.values),
                description: "Apply PF network policy for sandbox '\(resolved.sandboxName)' (\(resolved.egressMode.title))",
                successNote: "Applied PF network policy for '\(resolved.sandboxName)'."
            )
            return "Saved policy for '\(resolved.sandboxName)' and requested PF enforcement."
        }
        return "Saved network policy for '\(resolved.sandboxName)' (\(resolved.rules.count) custom rule(s))."
    }

    func clearSandboxNetworkPolicy(sandboxName: String, applyPF: Bool) {
        SandboxNetworkPolicyStore.shared.remove(sandboxName: sandboxName)
        sandboxPolicies.removeValue(forKey: sandboxName)
        AppleContainerTraceStore.shared.record(SandboxTraceEvent(
            sandboxName: sandboxName,
            eventType: .pfReleased,
            summary: "Cleared per-sandbox PF network policy for '\(sandboxName)'"
        ))
        sandboxTraces = AppleContainerTraceStore.shared.load(limit: 250)
        if applyPF {
            applyFirewallState(
                rules: firewallRules,
                lockdown: isLockdownEnabled,
                sandboxPolicies: Array(sandboxPolicies.values),
                description: "Release PF network rules for sandbox '\(sandboxName)'",
                successNote: "Released PF network policy for '\(sandboxName)'."
            )
        }
    }

    func applyAllSandboxPoliciesToPF() {
        applyFirewallState(
            rules: firewallRules,
            lockdown: isLockdownEnabled,
            sandboxPolicies: Array(sandboxPolicies.values),
            description: "Apply \(sandboxPolicies.count) per-sandbox PF network policy set(s) in \(FirewallContainmentService.pfAnchorName)",
            successNote: "Applied per-sandbox PF network policies."
        )
    }

    func createContainerNetwork(name: String, internalOnly: Bool, subnet: String?) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.createNetwork(name: name, internalOnly: internalOnly, subnet: subnet)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            statusBanner = err.localizedDescription
            return err.localizedDescription
        }
    }

    func deleteContainerNetwork(name: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.deleteNetwork(name: name)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            statusBanner = err.localizedDescription
            return err.localizedDescription
        }
    }

    func clearAgentSandboxTraces(sandboxName: String? = nil) {
        AppleContainerTraceStore.shared.clear(sandboxName: sandboxName)
        sandboxTraces = AppleContainerTraceStore.shared.load(limit: 250)
    }

    // MARK: - Profiles, File Copy, Snapshots, Ephemeral Tasks, Images, PF Readback & Auto-Quarantine

    func saveCurrentDraftAsProfile(name: String, summary: String, config: AgentSandboxConfig, policy: SandboxNetworkPolicy?) -> String {
        let profile = SavedSandboxProfile(name: name, summary: summary, config: config, networkPolicy: policy)
        switch SandboxProfileStore.shared.save(profile) {
        case .success(let saved):
            savedSandboxProfiles = SandboxProfileStore.shared.loadAll()
            statusBanner = "Saved sandbox profile '\(saved.name)'."
            return "Saved profile '\(saved.name)'."
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func applySavedProfileToDraft(_ profile: SavedSandboxProfile) {
        let cfg = profile.config
        sandboxDraft.preset = cfg.preset
        sandboxDraft.image = cfg.image
        sandboxDraft.cpus = cfg.cpus
        sandboxDraft.memoryMB = cfg.memoryMB
        sandboxDraft.readOnlyRootFS = cfg.readOnlyRootFS
        sandboxDraft.tmpfsEnabled = !cfg.tmpfsPaths.isEmpty
        sandboxDraft.networkMode = cfg.networkMode
        sandboxDraft.customNetwork = cfg.customNetworkName
        sandboxDraft.disableDNS = cfg.disableDNS
        sandboxDraft.dnsServersText = cfg.dnsServers.joined(separator: ", ")
        sandboxDraft.dnsDomain = cfg.dnsDomain
        sandboxDraft.dnsSearchText = cfg.dnsSearchDomains.joined(separator: ", ")
        sandboxDraft.mounts = cfg.mounts
        sandboxDraft.ports = cfg.publishedPorts.map {
            SandboxPortPublish(hostAddress: $0.hostAddress, hostPort: $0.hostPort, containerPort: $0.containerPort, proto: $0.proto)
        }
        sandboxDraft.sockets = cfg.publishedSockets
        sandboxDraft.dropAllCaps = cfg.dropCapabilities.contains("ALL")
        sandboxDraft.dropRiskyCaps = !cfg.dropCapabilities.isEmpty
        sandboxDraft.initProcess = cfg.initProcess
        sandboxDraft.rosetta = cfg.rosetta
        sandboxDraft.forwardSSH = cfg.forwardSSHAgent
        sandboxDraft.autoRemove = cfg.autoRemove
        sandboxDraft.ttlMinutes = (cfg.ttlSeconds ?? 0) / 60
        sandboxDraft.workdir = cfg.workdir
        sandboxDraft.purpose = profile.summary
        if let pol = profile.networkPolicy {
            sandboxDraft.initialEgressMode = pol.egressMode == .quarantined ? .allowlist : pol.egressMode
            sandboxDraft.initialBlockLAN = pol.blockPrivateLAN
            sandboxDraft.initialRules = pol.rules
        } else {
            sandboxDraft.initialEgressMode = .unrestricted
            sandboxDraft.initialBlockLAN = false
            sandboxDraft.initialRules = []
        }
        statusBanner = "Loaded profile '\(profile.name)'."
    }

    func deleteSavedSandboxProfile(name: String) -> String {
        _ = SandboxProfileStore.shared.delete(name: name)
        savedSandboxProfiles = SandboxProfileStore.shared.loadAll()
        return "Deleted profile '\(name)'."
    }

    func copySandboxFiles(
        sandboxName: String,
        direction: SandboxCopyDirection,
        hostPath: String,
        containerPath: String,
        blockExecutables: Bool = false
    ) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let inst = sandboxes.first(where: { $0.id == sandboxName })
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.copyFilesAudited(
                sandboxName: sandboxName,
                direction: direction,
                hostPath: hostPath,
                containerPath: containerPath,
                blockExecutables: blockExecutables,
                agentId: inst?.agentId,
                sessionId: inst?.sessionId
            )
        }.value
        sandboxTraces = AppleContainerTraceStore.shared.load(limit: 250)
        switch res {
        case .success(let (msg, audit)):
            if let audit {
                lastStageOutAudit = audit
            }
            statusBanner = msg
            return msg
        case .failure(let err):
            statusBanner = err.localizedDescription
            return err.localizedDescription
        }
    }

    func diffAgentSandboxDirectory(
        sandboxName: String,
        containerPath: String,
        hostBaselinePath: String?
    ) async -> Result<SandboxDirectoryDiffReport, SandboxServiceError> {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.diffSandboxDirectory(
                name: sandboxName,
                containerPath: containerPath,
                hostBaselinePath: hostBaselinePath
            )
        }.value
        if case .success(let report) = res {
            lastSandboxDiff = report
        }
        return res
    }

    // MARK: - Declarative Project Spec (`limen-sandbox.json`) & Auto-TTL Reaper

    func importProjectSpecToDraft(from path: String) -> String {
        let baseDir = ((path as NSString).expandingTildeInPath as NSString).deletingLastPathComponent
        switch AppleContainerService.loadProjectSpec(at: path) {
        case .failure(let err):
            return err.localizedDescription
        case .success(let spec):
            switch AppleContainerService.resolveProjectSpec(spec, baseDirectory: baseDir) {
            case .failure(let err):
                return err.localizedDescription
            case .success(let (cfg, pol, _)):
                let tempProfile = SavedSandboxProfile(
                    name: spec.name,
                    summary: spec.summary,
                    config: cfg,
                    networkPolicy: pol
                )
                applySavedProfileToDraft(tempProfile)
                sandboxDraft.name = cfg.name
                statusBanner = "Imported declarative spec '\((path as NSString).lastPathComponent)'."
                return "Imported spec '\(spec.name)' (sha256:\(spec.specSHA256().prefix(12))…)."
            }
        }
    }

    func exportCurrentDraftAsProjectSpec(to path: String, config: AgentSandboxConfig, policy: SandboxNetworkPolicy?) -> String {
        let ttlStr = config.ttlSeconds.map { "\($0 / 60)m" }
        let spec = SandboxProjectSpec(
            name: config.name,
            summary: config.purpose,
            ttl: ttlStr,
            config: config,
            networkPolicy: policy
        )
        switch AppleContainerService.saveProjectSpec(spec, to: path, overwrite: true) {
        case .success(let savedPath):
            statusBanner = "Exported declarative spec to \((savedPath as NSString).lastPathComponent)."
            return "Exported spec to \(savedPath) (sha256:\(spec.specSHA256().prefix(12))…)."
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func launchProjectSpecFromFile(at path: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.launchProjectSpec(at: path, dryRun: false)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let up):
            let msg = "Launched '\(up.launch.name)' from \((up.specPath as NSString).lastPathComponent)."
            statusBanner = msg
            return msg
        case .failure(let err):
            statusBanner = err.localizedDescription
            return err.localizedDescription
        }
    }

    func reapExpiredAgentSandboxes() async -> String {
        let res = await Task.detached(priority: .utility) {
            AppleContainerService.reapExpiredSandboxes(dryRun: false)
        }.value
        switch res {
        case .success(let report):
            if !report.reapedSandboxes.isEmpty {
                await refreshSandboxes()
                let msg = "Reaped \(report.reapedSandboxes.count) expired TTL sandbox(es): \(report.reapedSandboxes.joined(separator: ", "))."
                statusBanner = msg
                appendTimelineEvent(SecurityTimelineEvent(
                    id: "tl-sbx-reap-\(Int64(Date().timeIntervalSince1970))",
                    timestamp: Date(),
                    source: .sandbox,
                    severity: .low,
                    title: "Auto-Reaped Expired Sandboxes",
                    detail: report.reapedSandboxes.joined(separator: ", "),
                    relatedPid: nil,
                    relatedPort: nil,
                    relatedAddress: nil
                ))
                return msg
            }
            return "No expired TTL sandboxes found."
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func reapExpiredAgentSandboxesIfNeeded() async {
        let hasExpired = sandboxes.contains { $0.isTTLExpired() }
        guard hasExpired else { return }
        _ = await reapExpiredAgentSandboxes()
    }

    func commitAgentSandbox(name: String, imageReference: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.commitSandbox(name: name, imageReference: imageReference)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func exportAgentSandbox(name: String, outputPath: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.exportSandbox(name: name, outputPath: outputPath)
        }.value
        sandboxTraces = AppleContainerTraceStore.shared.load(limit: 250)
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func runEphemeralAgentTask(_ spec: SandboxEphemeralTaskSpec) async -> Result<SandboxTaskReceipt, SandboxServiceError> {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.runEphemeralTask(spec, dryRun: false)
        }.value
        if case .success(let receipt) = res {
            lastTaskReceipt = receipt
            appendTimelineEvent(SecurityTimelineEvent(
                id: "tl-sbx-task-\(receipt.taskId)",
                timestamp: Date(),
                source: .sandbox,
                severity: receipt.exitCode == 0 ? .low : .medium,
                title: "Ephemeral Task Exit \(receipt.exitCode): \(receipt.image)",
                detail: "cmd='\(receipt.command.joined(separator: " ").prefix(80))' • destroyed=\(receipt.destroyed) • receipt:\(receipt.receiptSHA256.prefix(12))",
                relatedPid: nil,
                relatedPort: nil,
                relatedAddress: nil
            ))
        }
        await refreshSandboxes()
        return res
    }

    func pullContainerImage(reference: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.pullImage(reference: reference)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func deleteContainerImage(reference: String) async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.deleteImage(reference: reference, force: true)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func pruneContainerImages() async -> String {
        isPerformingSandboxAction = true
        defer { isPerformingSandboxAction = false }
        let res = await Task.detached(priority: .userInitiated) {
            AppleContainerService.pruneImages(allUnused: false)
        }.value
        await refreshSandboxes()
        switch res {
        case .success(let msg):
            statusBanner = msg
            return msg
        case .failure(let err):
            return err.localizedDescription
        }
    }

    func verifyKernelPFStatus() async -> String {
        let status = await Task.detached(priority: .userInitiated) {
            FirewallContainmentService.readKernelAnchorStatus()
        }.value
        pfKernelStatus = status
        return status.detail
    }

    @discardableResult
    func refreshSandboxDynamicDNS(applyToKernel: Bool) async -> String {
        let outcome = await Task.detached(priority: .utility) { () -> (policies: [SandboxNetworkPolicy], tables: [String: [String]], changedRules: Int, kernelResult: ContainmentActionResult?) in
            let res = SandboxNetworkPolicyStore.shared.refreshAllDynamicDNS()
            var kRes: ContainmentActionResult? = nil
            if applyToKernel && !res.tables.isEmpty && (geteuid() == 0 || FirewallContainmentService.hasCachedSudoTicket()) {
                kRes = FirewallContainmentService.refreshKernelTables(res.tables)
            }
            return (res.policies, res.tables, res.changedRules, kRes)
        }.value

        if !outcome.policies.isEmpty {
            self.sandboxPolicies = Dictionary(uniqueKeysWithValues: outcome.policies.map { ($0.sandboxName, $0) })
        }
        var msg = "Refreshed dynamic DNS (\(outcome.changedRules) rule(s) updated across \(outcome.tables.count) PF table(s))."
        if case .success(let kMsg) = outcome.kernelResult {
            msg += " \(kMsg)"
        }
        return msg
    }

    func evaluateAutoQuarantineIfNeeded(
        for sandbox: AgentSandboxInstance,
        summary: SandboxTrafficAnalysisSummary
    ) {
        guard let policy = sandboxPolicies[sandbox.id],
              policy.autoQuarantineOnThreat,
              policy.egressMode != .quarantined,
              summary.shouldAutoQuarantine,
              !autoQuarantinedSandboxes.contains(sandbox.id) else {
            return
        }
        autoQuarantinedSandboxes.insert(sandbox.id)
        let reason = summary.autoQuarantineReason ?? "Malicious traffic detected"
        AppleContainerTraceStore.shared.record(SandboxTraceEvent(
            sandboxName: sandbox.id,
            agentId: sandbox.agentId,
            sessionId: sandbox.sessionId,
            eventType: .autoQuarantined,
            summary: "Auto-quarantined VM \(summary.vmIP) on threat: \(reason)",
            vmIPAddress: summary.vmIP
        ))
        appendTimelineEvent(SecurityTimelineEvent(
            id: "tl-sbx-autoq-\(sandbox.id)-\(Int64(Date().timeIntervalSince1970))",
            timestamp: Date(),
            source: .sandbox,
            severity: .critical,
            title: "Auto-Quarantined Sandbox '\(sandbox.id)'",
            detail: reason,
            relatedPid: nil,
            relatedPort: nil,
            relatedAddress: summary.vmIP
        ))
        quarantineAgentSandbox(instance: sandbox)
    }

    func exportSandboxAuditJSON() -> Data? {
        struct SandboxAuditExport: Encodable {
            let exportedAt: Date
            let runtime: AppleContainerRuntimeState
            let networks: [AppleContainerNetwork]
            let sandboxes: [AgentSandboxInstance]
            let networkPolicies: [SandboxNetworkPolicy]
            let traces: [SandboxTraceEvent]
        }
        let payload = SandboxAuditExport(
            exportedAt: Date(),
            runtime: containerRuntimeState,
            networks: containerNetworks,
            sandboxes: sandboxes,
            networkPolicies: Array(sandboxPolicies.values).sorted { $0.sandboxName < $1.sandboxName },
            traces: sandboxTraces
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(payload)
    }
}

// MARK: - Isolated Packet Analyzer Store (Zero Re-renders from 2s Telemetry Ticks)

@MainActor
final class PacketAnalyzerStore: ObservableObject {
    let captureController = LiveCaptureController()
    let packetAI = PacketAIAssistant()

    @Published var packetFileName: String?
    @Published var allPackets: [DissectedPacket] = []
    @Published var filteredPackets: [DissectedPacket] = []
    @Published var displayFilterText: String = ""
    @Published var displayFilterError: String?
    @Published var packetStats: PacketStatisticsReport?
    @Published var expertReport: ExpertAnalysisReport?
    @Published var streams: [StreamSummary] = []
    @Published var packetThreats: [NetworkThreatFinding] = []
    @Published var isLoadingPackets = false
    @Published var isFiltering = false
    @Published var packetLoadSummary: String?

    let hardwareProfile: HardwareAccelerationProfile = PacketParallelEngine.hardwareProfile
    private var filterTask: Task<Void, Never>?

    func loadCaptureFile(url: URL) {
        isLoadingPackets = true
        displayFilterError = nil
        let cores = hardwareProfile.performanceCores
        Task.detached(priority: .userInitiated) {
            let t0 = DispatchTime.now().uptimeNanoseconds
            do {
                let (_, rawPackets) = try PCAPFileReader.read(url: url)
                let dissected = PacketParallelEngine.dissectBatch(rawPackets)
                let stats = PacketStatisticsEngine.analyze(packets: dissected)
                let expert = PacketExpertAnalyzer.analyze(packets: dissected)
                let streams = StreamReassembler.listStreams(packets: dissected)
                let threats = NetworkThreatAnalyzer.analyzePackets(dissected)
                let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

                await MainActor.run {
                    self.packetFileName = url.lastPathComponent
                    self.allPackets = dissected
                    self.packetStats = stats
                    self.expertReport = expert
                    self.streams = streams
                    self.packetThreats = threats
                    self.packetLoadSummary = String(
                        format: "%d packets dissected on %d P-cores in %.1f ms",
                        dissected.count,
                        cores,
                        elapsedMs
                    )
                    self.isLoadingPackets = false
                    self.applyDisplayFilter()
                }
            } catch {
                await MainActor.run {
                    self.displayFilterError = error.localizedDescription
                    self.isLoadingPackets = false
                }
            }
        }
    }

    func loadSampleSecurityCapture() {
        isLoadingPackets = true
        displayFilterError = nil
        Task.detached(priority: .userInitiated) {
            let rawPackets = Self.buildDefensiveSampleTrace()
            let t0 = DispatchTime.now().uptimeNanoseconds
            let dissected = PacketParallelEngine.dissectBatch(rawPackets)
            let stats = PacketStatisticsEngine.analyze(packets: dissected)
            let expert = PacketExpertAnalyzer.analyze(packets: dissected)
            let streams = StreamReassembler.listStreams(packets: dissected)
            let threats = NetworkThreatAnalyzer.analyzePackets(dissected)
            let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

            await MainActor.run {
                self.packetFileName = "sample-defensive-trace.pcap (synthetic)"
                self.allPackets = dissected
                self.packetStats = stats
                self.expertReport = expert
                self.streams = streams
                self.packetThreats = threats
                self.packetLoadSummary = String(
                    format: "%d sample packets analyzed in %.2f ms",
                    dissected.count,
                    elapsedMs
                )
                self.isLoadingPackets = false
                self.applyDisplayFilter()
            }
        }
    }

    func applyDisplayFilter() {
        filterTask?.cancel()
        let expr = displayFilterText.trimmingCharacters(in: .whitespacesAndNewlines)
        if expr.isEmpty {
            displayFilterError = nil
            filteredPackets = allPackets
            isFiltering = false
            return
        }
        let source = allPackets
        isFiltering = true
        filterTask = Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let compiled = try DisplayFilter.compile(expr)
                let matched = source.filter { compiled.matches($0) }
                guard !Task.isCancelled else { return }
                await MainActor.run { [weak self] in
                    self?.displayFilterError = nil
                    self?.filteredPackets = matched
                    self?.isFiltering = false
                }
            } catch {
                guard !Task.isCancelled else { return }
                await MainActor.run { [weak self] in
                    self?.displayFilterError = error.localizedDescription
                    self?.isFiltering = false
                }
            }
        }
    }

    func renderStreamAsync(streamId: Int, format: StreamOutputFormat, redactSecrets: Bool) async -> String {
        let packets = allPackets
        return await Task.detached(priority: .userInitiated) {
            guard let stream = StreamReassembler.followStream(packets: packets, streamId: streamId) else {
                return "Unable to reassemble stream #\(streamId)."
            }
            return StreamReassembler.renderStream(stream, format: format, redactSecrets: redactSecrets)
        }.value
    }

    // MARK: - Built-in Defensive Security Sample Trace

    private nonisolated static func buildDefensiveSampleTrace() -> [RawCapturedPacket] {
        func ethIPv4TCP(srcIP: [UInt8], dstIP: [UInt8], sp: UInt16, dp: UInt16, seq: UInt32, ack: UInt32, flags: UInt8, win: UInt16 = 65535, payload: [UInt8] = []) -> Data {
            var tcp: [UInt8] = [
                UInt8(sp >> 8), UInt8(sp & 0xFF),
                UInt8(dp >> 8), UInt8(dp & 0xFF),
                UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
                UInt8((ack >> 24) & 0xFF), UInt8((ack >> 16) & 0xFF), UInt8((ack >> 8) & 0xFF), UInt8(ack & 0xFF),
                0x50, flags, UInt8(win >> 8), UInt8(win & 0xFF), 0x00, 0x00, 0x00, 0x00,
            ]
            tcp.append(contentsOf: payload)
            let tot = UInt16(20 + tcp.count)
            var ip: [UInt8] = [
                0x45, 0x00, UInt8(tot >> 8), UInt8(tot & 0xFF),
                0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00,
                srcIP[0], srcIP[1], srcIP[2], srcIP[3],
                dstIP[0], dstIP[1], dstIP[2], dstIP[3],
            ]
            ip.append(contentsOf: tcp)
            var eth: [UInt8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x08, 0x00]
            eth.append(contentsOf: ip)
            return Data(eth)
        }

        func ethIPv4UDP(srcIP: [UInt8], dstIP: [UInt8], sp: UInt16, dp: UInt16, payload: [UInt8]) -> Data {
            let ulen = UInt16(8 + payload.count)
            var udp: [UInt8] = [
                UInt8(sp >> 8), UInt8(sp & 0xFF), UInt8(dp >> 8), UInt8(dp & 0xFF),
                UInt8(ulen >> 8), UInt8(ulen & 0xFF), 0x00, 0x00,
            ]
            udp.append(contentsOf: payload)
            let tot = UInt16(20 + udp.count)
            var ip: [UInt8] = [
                0x45, 0x00, UInt8(tot >> 8), UInt8(tot & 0xFF),
                0x00, 0x02, 0x40, 0x00, 64, 17, 0x00, 0x00,
                srcIP[0], srcIP[1], srcIP[2], srcIP[3],
                dstIP[0], dstIP[1], dstIP[2], dstIP[3],
            ]
            ip.append(contentsOf: udp)
            var eth: [UInt8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x08, 0x00]
            eth.append(contentsOf: ip)
            return Data(eth)
        }

        func arpReply(mac: [UInt8], ip: [UInt8]) -> Data {
            var eth: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] + mac + [0x08, 0x06]
            let arp: [UInt8] = [
                0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02,
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ip[0], ip[1], ip[2], ip[3],
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 10, 0, 0, 1,
            ]
            eth.append(contentsOf: arp)
            return Data(eth)
        }

        let base = Date()
        let client: [UInt8] = [10, 0, 0, 39]
        let server: [UInt8] = [93, 184, 216, 34]
        let dnsSrv: [UInt8] = [1, 1, 1, 1]

        let dnsQ: [UInt8] = [
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x04, 0x61, 0x75, 0x74, 0x68, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ]
        let dnsR: [UInt8] = [
            0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x04, 0x61, 0x75, 0x74, 0x68, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, 0x00, 0x01,
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 93, 184, 216, 34,
        ]
        let httpReq = Array("GET /v1/session HTTP/1.1\r\nHost: auth.example.com\r\nAuthorization: Bearer secret-demo-token\r\nUser-Agent: LimenAudit/1.0\r\n\r\n".utf8)
        let httpResp = Array("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}".utf8)

        let frames: [(Double, Data)] = [
            (0.000, ethIPv4UDP(srcIP: client, dstIP: dnsSrv, sp: 54001, dp: 53, payload: dnsQ)),
            (0.012, ethIPv4UDP(srcIP: dnsSrv, dstIP: client, sp: 53, dp: 54001, payload: dnsR)),
            (0.020, ethIPv4TCP(srcIP: client, dstIP: server, sp: 55120, dp: 80, seq: 1000, ack: 0, flags: 0x02)),
            (0.250, ethIPv4TCP(srcIP: server, dstIP: client, sp: 80, dp: 55120, seq: 5000, ack: 1001, flags: 0x12)),
            (0.260, ethIPv4TCP(srcIP: client, dstIP: server, sp: 55120, dp: 80, seq: 1001, ack: 5001, flags: 0x10)),
            (0.270, ethIPv4TCP(srcIP: client, dstIP: server, sp: 55120, dp: 80, seq: 1001, ack: 5001, flags: 0x18, payload: httpReq)),
            (0.295, ethIPv4TCP(srcIP: client, dstIP: server, sp: 55120, dp: 80, seq: 1001, ack: 5001, flags: 0x18, payload: httpReq)),
            (0.310, ethIPv4TCP(srcIP: server, dstIP: client, sp: 80, dp: 55120, seq: 5001, ack: 1001 + UInt32(httpReq.count), flags: 0x18, payload: httpResp)),
            (0.350, ethIPv4TCP(srcIP: server, dstIP: client, sp: 80, dp: 55120, seq: 5001 + UInt32(httpResp.count), ack: 1001 + UInt32(httpReq.count), flags: 0x10, win: 0)),
            (0.400, ethIPv4TCP(srcIP: server, dstIP: client, sp: 80, dp: 55120, seq: 5001 + UInt32(httpResp.count), ack: 1001 + UInt32(httpReq.count), flags: 0x04)),
            (0.450, arpReply(mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], ip: [10, 0, 0, 1])),
            (0.460, arpReply(mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01], ip: [10, 0, 0, 1])),
        ]

        return frames.enumerated().map { idx, item in
            RawCapturedPacket(
                number: idx + 1,
                timestamp: base.addingTimeInterval(item.0),
                relativeSeconds: item.0,
                linkType: DataLinkType.ethernet.rawValue,
                wireLength: item.1.count,
                bytes: item.1
            )
        }
    }
}
