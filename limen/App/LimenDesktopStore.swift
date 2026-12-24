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

enum DesktopSection: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case anomalies = "Anomalies"
    case network = "Network"
    case surface = "Ports & Processes"
    case wifi = "Wi-Fi Security"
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
        case .packets: return "magnifyingglass.circle"
        case .assistant: return "sparkles"
        }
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
        "\(type.rawValue)|\(relatedPid ?? -1)|\(relatedPort ?? 0)|\(relatedAddress ?? "")|\(title)"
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

    // Network Diagnostics & Probing
    @Published var networkReport: NetworkAnalysisReport?
    @Published var isRunningNetworkDiag = false
    @Published var probeResult: LatencyProbeResult?
    @Published var isRunningProbe = false
    @Published var resolvedHostnames: [String: String] = [:]

    // Wi-Fi Security
    @Published var wifiReport: WiFiAnalysisReport?
    @Published var isScanningWiFi = false

    let hardwareProfile: HardwareAccelerationProfile = PacketParallelEngine.hardwareProfile
    private let core = LimenCore.shared
    private var monitorTask: Task<Void, Never>?
    private var isRefreshing = false
    private var sampleSeq = 0
    private var prevByteTotals: (timestamp: Date, bytesIn: UInt64, bytesOut: UInt64)?
    private var prevInterfaceCounters: [String: (timestamp: Date, bytesIn: UInt64, bytesOut: UInt64)] = [:]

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
        return max(0, min(100, score))
    }

    var highOrCriticalAnomalyCount: Int {
        activeAnomalies.filter { $0.severity >= .high }.count
    }

    // MARK: - Monitoring Lifecycle

    func startMonitoring() {
        guard !isMonitoring else { return }
        isMonitoring = true
        monitorTask?.cancel()
        monitorTask = Task { [weak self] in
            guard let self else { return }
            await self.refreshAll()
            await self.refreshWiFi(performScan: false)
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
            wifiReport: wifiReport
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(report)
    }

    /// Single-pass off-main-thread system snapshot (1 process scan, 1 socket scan, 1 interface scan).
    func refreshAll() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }

        let prevTotals = self.prevByteTotals
        let prevIfaces = self.prevInterfaceCounters
        let coreRef = self.core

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
            self.lastUpdated = batch.timestamp
            self.baselineSamples += 1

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
}

// MARK: - Isolated Packet Analyzer Store (Zero Re-renders from 2s Telemetry Ticks)

@MainActor
final class PacketAnalyzerStore: ObservableObject {
    @Published var packetFileName: String?
    @Published var allPackets: [DissectedPacket] = []
    @Published var filteredPackets: [DissectedPacket] = []
    @Published var displayFilterText: String = ""
    @Published var displayFilterError: String?
    @Published var packetStats: PacketStatisticsReport?
    @Published var expertReport: ExpertAnalysisReport?
    @Published var streams: [StreamSummary] = []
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
                let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

                await MainActor.run {
                    self.packetFileName = url.lastPathComponent
                    self.allPackets = dissected
                    self.packetStats = stats
                    self.expertReport = expert
                    self.streams = streams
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
            let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

            await MainActor.run {
                self.packetFileName = "sample-defensive-trace.pcap (synthetic)"
                self.allPackets = dissected
                self.packetStats = stats
                self.expertReport = expert
                self.streams = streams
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
