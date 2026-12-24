//
//  LimenCore.swift
//  limen
//
//  Main facade for accessing all Limen monitoring capabilities.
//  Designed for use by menubar app, TUI, or CLI.
//

import Foundation
#if canImport(Combine)
import Combine
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Main entry point for Limen monitoring functionality
/// Thread-safe and designed for concurrent access
public final class LimenCore: @unchecked Sendable {

    // MARK: - Shared Instance

    /// Shared instance for convenience (can also create custom instances)
    public static let shared = LimenCore()

    // MARK: - Providers

    public let processes: ProcessProviding
    public let network: NetworkProviding
    public let ports: PortProviding
    public let wifi: WiFiProviding
    public let networkAnalyzer: NetworkAnalyzer
    public let packets: PacketCaptureService

    // MARK: - Anomaly Detection

    public let anomalyDetection: AnomalyDetectionService

    // MARK: - Initialization

    public init(
        processProvider: ProcessProviding? = nil,
        networkProvider: NetworkProviding? = nil,
        portProvider: PortProviding? = nil,
        anomalyConfig: AnomalyDetectionConfig? = nil,
        wifiProvider: WiFiProviding? = nil
    ) {
        let procProvider = (processProvider as? ProcessProvider) ?? ProcessProvider()
        let netProvider = (networkProvider as? NetworkProvider) ?? NetworkProvider()
        let resolvedNet = networkProvider ?? netProvider
        let resolvedWiFi = wifiProvider ?? WiFiProvider()

        self.processes = processProvider ?? procProvider
        self.network = resolvedNet
        self.ports = portProvider ?? PortProvider(networkProvider: netProvider, processProvider: procProvider)
        self.wifi = resolvedWiFi
        self.networkAnalyzer = NetworkAnalyzer(networkProvider: resolvedNet, wifiProvider: resolvedWiFi)
        self.packets = PacketCaptureService(networkProvider: resolvedNet)
        self.anomalyDetection = AnomalyDetectionService(config: anomalyConfig ?? AnomalyDetectionConfig())
    }

    // MARK: - Convenience Methods

    /// Get a snapshot of all system activity
    public func getSystemSnapshot() async throws -> SystemSnapshot {
        async let processList = processes.listProcesses()
        async let connectionList = network.listConnections()
        async let portList = ports.listListeningPorts()
        async let netStats = network.getStats()
        async let portSummary = ports.getSummary()

        return try await SystemSnapshot(
            timestamp: Date(),
            processes: processList,
            connections: connectionList,
            listeningPorts: portList,
            networkStats: netStats,
            portSummary: portSummary
        )
    }

    /// Get detailed ports enriched with owning process info, safety level, and sibling ports.
    public func getDetailedPorts(listeningOnly: Bool = true) async throws -> [DetailedPort] {
        async let fetchedPorts: [Port] = listeningOnly ? ports.listListeningPorts() : ports.listPorts()
        async let fetchedProcesses: [Process] = processes.listProcesses()

        let (portList, processList) = try await (fetchedPorts, fetchedProcesses)
        let processByPid = Dictionary(uniqueKeysWithValues: processList.map { ($0.id, $0) })

        var portsByPid: [Int32: Set<UInt16>] = [:]
        for port in portList {
            if let pid = port.pid {
                portsByPid[pid, default: []].insert(port.number)
            }
        }

        return portList.map { port in
            let proc = port.pid.flatMap { processByPid[$0] }
            let siblings: [UInt16]
            if let pid = port.pid, let set = portsByPid[pid] {
                siblings = set.filter { $0 != port.number }.sorted()
            } else {
                siblings = []
            }
            return DetailedPort(
                port: port,
                process: proc,
                siblingPorts: siblings
            )
        }
    }

    /// Perform a two-point process sample to report accurate real-time delta CPU%.
    public func sampleTopProcesses(byMemory: Bool = false, limit: Int = 25, sampleDurationMs: Int = 100) async throws -> [Process] {
        _ = try await processes.listProcesses()
        if sampleDurationMs > 0 {
            try? await Task.sleep(nanoseconds: UInt64(sampleDurationMs) * 1_000_000)
        }
        let sampled = try await processes.listProcesses()
        let sorted = byMemory
            ? sampled.sorted { $0.memoryBytes > $1.memoryBytes }
            : sampled.sorted { $0.cpuUsage > $1.cpuUsage }
        return limit > 0 ? Array(sorted.prefix(limit)) : sorted
    }

    /// Get processes using the most CPU
    public func getTopProcessesByCPU(limit: Int = 10) async throws -> [Process] {
        let all = try await processes.listProcesses()
        return Array(all.sorted { $0.cpuUsage > $1.cpuUsage }.prefix(limit))
    }

    /// Get processes using the most memory
    public func getTopProcessesByMemory(limit: Int = 10) async throws -> [Process] {
        let all = try await processes.listProcesses()
        return Array(all.sorted { $0.memoryBytes > $1.memoryBytes }.prefix(limit))
    }

    /// Get all connections for a process by name
    public func getConnectionsForProcess(name: String) async throws -> [NetworkConnection] {
        let all = try await network.listConnections()
        return all.filter { $0.processName?.lowercased() == name.lowercased() }
    }

    /// Get established connections (active traffic)
    public func getActiveConnections() async throws -> [NetworkConnection] {
        try await network.listConnections(state: .established)
    }

    /// Check which process is using a port
    public func whichProcessUsesPort(_ port: UInt16) async throws -> (pid: Int32, name: String)? {
        if let result = try await ports.findProcess(usingPort: port, protocol: .tcp) {
            return result
        }
        return try await ports.findProcess(usingPort: port, protocol: .udp)
    }

    // MARK: - Process Control

    /// Validate if a process can be killed (check safety level)
    public func validateKill(pid: Int32, force: Bool = false) async -> KillResult {
        await processes.validateKill(pid: pid, force: force)
    }

    /// Terminate a process (SIGTERM) - requires confirmation for non-background processes
    public func terminateProcess(pid: Int32) async -> KillResult {
        await processes.terminateProcess(pid: pid, force: false)
    }

    /// Force quit a process (SIGKILL) - requires confirmation, may cause data loss
    public func forceQuitProcess(pid: Int32) async -> KillResult {
        await processes.forceQuitProcess(pid: pid)
    }

    /// Execute kill after user has confirmed - this actually sends the signal
    public func executeConfirmedKill(pid: Int32, forceQuit: Bool = false) async -> KillResult {
        let signal = forceQuit ? SIGKILL : SIGTERM
        let result = await processes.executeConfirmedKill(pid: pid, signal: signal)
        if case .success = result {
            SocketSnapshotService.shared.invalidate()
        }
        return result
    }

    /// Execute a verified kill with TOCTOU `(pid, startTime)` protection and optional
    /// SIGTERM -> SIGKILL escalation.
    public func terminateProcessVerified(
        pid: Int32,
        forceQuit: Bool = false,
        expectedStartTime: Date? = nil,
        escalate: Bool = false,
        graceTimeoutMs: Int = 800
    ) async -> KillResult {
        let result: KillResult
        if let provider = processes as? ProcessProvider {
            result = await provider.terminateAndVerify(
                pid: pid,
                forceQuit: forceQuit,
                expectedStartTime: expectedStartTime,
                escalate: escalate,
                graceTimeoutMs: graceTimeoutMs
            )
        } else {
            let signal = forceQuit ? SIGKILL : SIGTERM
            result = await processes.executeConfirmedKill(pid: pid, signal: signal)
        }
        if case .success = result {
            SocketSnapshotService.shared.invalidate()
        }
        return result
    }

    /// Get the safety level for a process
    public func getProcessSafetyLevel(pid: Int32) async -> ProcessSafetyLevel? {
        guard let process = try? await processes.getProcess(pid: pid) else {
            return nil
        }
        return process.safetyLevel
    }

    // MARK: - Port Control

    /// Validate if a port can be closed (check safety level)
    public func validateClosePort(port: UInt16, protocol proto: Port.PortProtocol, force: Bool = false) async -> PortCloseResult {
        await ports.validateClosePort(port: port, protocol: proto, force: force)
    }

    /// Close a port by killing the process using it
    public func closePort(port: UInt16, protocol proto: Port.PortProtocol, force: Bool = false) async -> PortCloseResult {
        await ports.closePort(port: port, protocol: proto, force: force)
    }

    /// Execute port close after user has confirmed
    public func executeConfirmedClosePort(port: UInt16, protocol proto: Port.PortProtocol, forceQuit: Bool = false) async -> PortCloseResult {
        await ports.executeConfirmedClose(port: port, protocol: proto, forceQuit: forceQuit)
    }

    /// Get the safety level for a port
    public func getPortSafetyLevel(port: UInt16, protocol proto: Port.PortProtocol) async -> PortSafetyLevel? {
        guard let portInfo = try? await ports.getPortInfo(port: port, protocol: proto) else {
            return nil
        }
        return portInfo.safetyLevel
    }

    /// Get all ports that can be closed (non-critical, non-system)
    public func getClosablePorts() async throws -> [Port] {
        try await ports.getClosablePorts()
    }

    /// Close all non-critical ports
    public func closeAllNonCriticalPorts(forceQuit: Bool = false) async -> BulkCloseResult {
        await ports.closeAllNonCritical(forceQuit: forceQuit)
    }

    /// Close a selected set of detailed ports, preserving captured process `startTime`
    /// metadata for TOCTOU PID-reuse protection and avoiding redundant `getProcess` calls.
    public func closeDetailedPorts(
        _ detailedPorts: [DetailedPort],
        forceQuit: Bool = false,
        allowSystem: Bool = false,
        escalate: Bool = false,
        graceTimeoutMs: Int = 800
    ) async -> BulkCloseResult {
        if let portProvider = ports as? PortProvider {
            var knownProcesses: [Int32: Process] = [:]
            for item in detailedPorts {
                if let proc = item.process {
                    knownProcesses[proc.id] = proc
                }
            }
            return await portProvider.closePorts(
                detailedPorts.map(\.port),
                forceQuit: forceQuit,
                allowSystem: allowSystem,
                escalate: escalate,
                graceTimeoutMs: graceTimeoutMs,
                knownProcesses: knownProcesses
            )
        }
        return await closeSelectedPorts(
            detailedPorts.map(\.port),
            forceQuit: forceQuit,
            allowSystem: allowSystem,
            escalate: escalate,
            graceTimeoutMs: graceTimeoutMs
        )
    }

    /// Close a selected set of ports (PID-deduplicated).
    public func closeSelectedPorts(
        _ selectedPorts: [Port],
        forceQuit: Bool = false,
        allowSystem: Bool = false,
        escalate: Bool = false,
        graceTimeoutMs: Int = 800
    ) async -> BulkCloseResult {
        if let portProvider = ports as? PortProvider {
            return await portProvider.closePorts(
                selectedPorts,
                forceQuit: forceQuit,
                allowSystem: allowSystem,
                escalate: escalate,
                graceTimeoutMs: graceTimeoutMs
            )
        }

        // Fallback for custom PortProviding mocks.
        var processedPIDs: Set<Int32> = []
        var results: [BulkCloseResult.PortCloseResultItem] = []

        for port in selectedPorts {
            let level = port.safetyLevel
            if level == .critical {
                results.append(BulkCloseResult.PortCloseResultItem(
                    port: port.number,
                    protocol: port.protocol,
                    processName: port.processName,
                    result: .blocked(reason: "Critical system port"),
                    safetyLevel: level
                ))
                continue
            }
            if level == .system && !allowSystem {
                results.append(BulkCloseResult.PortCloseResultItem(
                    port: port.number,
                    protocol: port.protocol,
                    processName: port.processName,
                    result: .blocked(reason: "System port - requires individual confirmation"),
                    safetyLevel: level
                ))
                continue
            }
            if let pid = port.pid, processedPIDs.contains(pid) {
                results.append(BulkCloseResult.PortCloseResultItem(
                    port: port.number,
                    protocol: port.protocol,
                    processName: port.processName,
                    result: .success,
                    safetyLevel: level
                ))
                continue
            }
            let closeResult = await ports.executeConfirmedClose(port: port.number, protocol: port.protocol, forceQuit: forceQuit)
            if case .success = closeResult, let pid = port.pid {
                processedPIDs.insert(pid)
            }
            results.append(BulkCloseResult.PortCloseResultItem(
                port: port.number,
                protocol: port.protocol,
                processName: port.processName,
                result: closeResult,
                safetyLevel: level
            ))
        }

        return BulkCloseResult(results: results)
    }
}

// MARK: - System Snapshot

/// Complete snapshot of system state at a point in time
public struct SystemSnapshot: Sendable, Codable {
    public let timestamp: Date
    public let processes: [Process]
    public let connections: [NetworkConnection]
    public let listeningPorts: [Port]
    public let networkStats: NetworkStats
    public let portSummary: PortSummary

    /// Total number of running processes
    public var processCount: Int { processes.count }

    /// Total number of active connections
    public var connectionCount: Int { connections.count }

    /// Number of listening ports
    public var listeningPortCount: Int { listeningPorts.count }

    /// Processes grouped by user
    public var processesByUser: [String: [Process]] {
        Dictionary(grouping: processes, by: { $0.user })
    }

    /// Connections grouped by process
    public var connectionsByProcess: [String: [NetworkConnection]] {
        Dictionary(grouping: connections.filter { $0.processName != nil }, by: { $0.processName! })
    }
}

// MARK: - Observable Monitor

#if canImport(Combine)
/// Observable wrapper for real-time monitoring with SwiftUI/Combine
@MainActor
public final class LimenMonitor: ObservableObject {
    private let core: LimenCore
    private var refreshTask: Task<Void, Never>?

    @Published public var processes: [Process] = []
    @Published public var connections: [NetworkConnection] = []
    @Published public var ports: [Port] = []
    @Published public var networkStats: NetworkStats?
    @Published public var wifiSnapshot: WiFiInterfaceSnapshot?
    @Published public var isMonitoring: Bool = false
    @Published public var lastError: Error?
    @Published public var lastUpdated: Date?

    // Anomaly detection
    @Published public var anomalies: [Anomaly] = []
    @Published public var anomalySummary: AnomalySummary = AnomalySummary(anomalies: [])
    @Published public var anomalyDetectionEnabled: Bool = true

    public init(core: LimenCore = .shared) {
        self.core = core
    }

    /// Start monitoring with specified refresh interval
    public func startMonitoring(interval: TimeInterval = 2.0) {
        guard !isMonitoring else { return }
        isMonitoring = true
        lastError = nil

        refreshTask = Task {
            while !Task.isCancelled && isMonitoring {
                await refresh()
                try? await Task.sleep(nanoseconds: UInt64(max(interval, 0.1) * 1_000_000_000))
            }
        }
    }

    /// Stop monitoring
    public func stopMonitoring() {
        isMonitoring = false
        refreshTask?.cancel()
        refreshTask = nil
    }

    /// Manually refresh all data
    public func refresh() async {
        do {
            async let p = core.processes.listProcesses()
            async let c = core.network.listConnections()
            async let pt = core.ports.listListeningPorts()
            async let s = core.network.getStats()
            async let w = core.wifi.currentLink(interfaceName: nil)

            let (procs, conns, ports, stats, wifiSnap) = try await (p, c, pt, s, w)

            self.processes = procs
            self.connections = conns
            self.ports = ports
            self.networkStats = stats
            self.wifiSnapshot = wifiSnap
            self.lastUpdated = Date()
            self.lastError = nil

            if anomalyDetectionEnabled {
                let detected = core.anomalyDetection.analyze(
                    processes: procs,
                    connections: conns,
                    ports: ports,
                    networkStats: stats
                )
                self.anomalies = detected
                self.anomalySummary = AnomalySummary(anomalies: detected)
            }
        } catch {
            self.lastError = error
        }
    }

    // MARK: - Anomaly Detection Controls

    public func setAnomalyDetection(enabled: Bool) {
        anomalyDetectionEnabled = enabled
        if !enabled {
            anomalies = []
            anomalySummary = AnomalySummary(anomalies: [])
        }
    }

    public func updateAnomalyConfig(_ config: AnomalyDetectionConfig) {
        core.anomalyDetection.updateConfig(config)
    }

    public func getAnomalyConfig() -> AnomalyDetectionConfig {
        core.anomalyDetection.getConfig()
    }

    public func resetAnomalyBaselines() {
        core.anomalyDetection.resetBaselines()
        anomalies = []
        anomalySummary = AnomalySummary(anomalies: [])
    }

    public func getAnomalyHistory() -> [Anomaly] {
        core.anomalyDetection.getAnomalyHistory()
    }

    public func clearAnomalyHistory() {
        core.anomalyDetection.clearHistory()
    }

    public func hasAnomalies(pid: Int32) -> Bool {
        core.anomalyDetection.isProcessAnomalous(pid)
    }

    public func getAnomalies(forPid pid: Int32) -> [Anomaly] {
        core.anomalyDetection.getAnomaliesForProcess(pid)
    }

    public func hasAnomalies(port: UInt16) -> Bool {
        core.anomalyDetection.isPortAnomalous(port)
    }

    public func getAnomalies(forPort port: UInt16) -> [Anomaly] {
        core.anomalyDetection.getAnomaliesForPort(port)
    }

    public func getAnomalies(category: AnomalyCategory) -> [Anomaly] {
        anomalies.filter { $0.category == category }
    }

    public func getAnomalies(minimumSeverity: AnomalySeverity) -> [Anomaly] {
        anomalies.filter { $0.severity >= minimumSeverity }
    }

    // MARK: - Process Control

    public func validateKill(pid: Int32, force: Bool = false) async -> KillResult {
        await core.validateKill(pid: pid, force: force)
    }

    public func executeKill(pid: Int32, forceQuit: Bool = false) async -> KillResult {
        let result = await core.executeConfirmedKill(pid: pid, forceQuit: forceQuit)
        if case .success = result {
            await refresh()
        }
        return result
    }

    // MARK: - Port Control

    public func validateClosePort(port: UInt16, protocol proto: Port.PortProtocol, force: Bool = false) async -> PortCloseResult {
        await core.validateClosePort(port: port, protocol: proto, force: force)
    }

    public func executeClosePort(port: UInt16, protocol proto: Port.PortProtocol, forceQuit: Bool = false) async -> PortCloseResult {
        let result = await core.executeConfirmedClosePort(port: port, protocol: proto, forceQuit: forceQuit)
        if case .success = result {
            await refresh()
        }
        return result
    }

    public func getClosablePorts() async -> [Port] {
        (try? await core.getClosablePorts()) ?? []
    }

    public func closeAllNonCriticalPorts(forceQuit: Bool = false) async -> BulkCloseResult {
        let result = await core.closeAllNonCriticalPorts(forceQuit: forceQuit)
        if result.succeeded > 0 {
            await refresh()
        }
        return result
    }

    deinit {
        refreshTask?.cancel()
    }
}
#endif

// MARK: - Formatting Helpers

public extension LimenCore {

    /// Format bytes to human readable string
    static func formatBytes(_ bytes: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(bytes)
        var unitIndex = 0

        while value >= 1024 && unitIndex < units.count - 1 {
            value /= 1024
            unitIndex += 1
        }

        if unitIndex == 0 {
            return "\(bytes) B"
        }
        return "\(String(format: "%.1f", value)) \(units[unitIndex])"
    }

    /// Format bytes per second to human readable string
    static func formatBytesPerSecond(_ bytesPerSecond: Double) -> String {
        let units = ["B/s", "KB/s", "MB/s", "GB/s"]
        var value = bytesPerSecond
        var unitIndex = 0

        while value >= 1024 && unitIndex < units.count - 1 {
            value /= 1024
            unitIndex += 1
        }

        return "\(String(format: "%.1f", value)) \(units[unitIndex])"
    }

    /// Format percentage
    static func formatPercent(_ value: Double) -> String {
        "\(String(format: "%.1f", value))%"
    }

    /// Format process uptime
    static func formatUptime(from startTime: Date?) -> String {
        guard let start = startTime else { return "Unknown" }

        let elapsed = max(0, Date().timeIntervalSince(start))

        if elapsed < 60 {
            return "\(Int(elapsed))s"
        } else if elapsed < 3600 {
            return "\(Int(elapsed / 60))m"
        } else if elapsed < 86400 {
            let hours = Int(elapsed / 3600)
            let minutes = Int((elapsed.truncatingRemainder(dividingBy: 3600)) / 60)
            return "\(hours)h \(minutes)m"
        } else {
            let days = Int(elapsed / 86400)
            let hours = Int((elapsed.truncatingRemainder(dividingBy: 86400)) / 3600)
            return "\(days)d \(hours)h"
        }
    }
}
