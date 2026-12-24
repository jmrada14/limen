//
//  AnomalyDetectionService.swift
//  limen
//
//  Service for detecting anomalies in processes, network, and ports.
//  Maintains baselines and triggers alerts when deviations are detected.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Service for detecting anomalies across system resources
public final class AnomalyDetectionService: @unchecked Sendable {
    private let lock = NSLock()

    // Configuration
    private var config: AnomalyDetectionConfig

    // Baselines
    private var processBaselines: [Int32: ProcessBaseline] = [:]
    private var networkBaseline: NetworkBaseline = NetworkBaseline()
    private var portBaseline: PortBaseline = PortBaseline()

    // Known processes for detecting unusual ones
    private var knownProcessNames: Set<String> = []
    private var processFirstSeen: [String: Date] = [:]

    // Previous state for delta detection
    private var previousProcessCount: Int = 0
    private var previousPids: Set<Int32> = []
    private var previousConnectionsByProcess: [String: Int] = [:]

    // Active anomalies
    private var activeAnomalies: [Anomaly] = []
    private var anomalyHistory: [Anomaly] = []
    private let maxHistorySize = 100
    private var mutedRuleKeys: Set<String> = []
    private var occurrenceTracker: [String: (firstSeen: Date, count: Int)] = [:]

    // Sample counter for baseline initialization
    private var sampleCount: Int = 0

    public init(config: AnomalyDetectionConfig = AnomalyDetectionConfig()) {
        self.config = config
        initializeKnownProcesses()
    }

    // MARK: - Configuration

    /// Update detection configuration
    public func updateConfig(_ config: AnomalyDetectionConfig) {
        lock.lock()
        defer { lock.unlock() }
        self.config = config
    }

    /// Get current configuration
    public func getConfig() -> AnomalyDetectionConfig {
        lock.lock()
        defer { lock.unlock() }
        return config
    }

    // MARK: - Main Detection

    /// Analyze system snapshot and detect anomalies
    public func analyze(
        processes: [Process],
        connections: [NetworkConnection],
        ports: [Port],
        networkStats: NetworkStats?
    ) -> [Anomaly] {
        lock.lock()
        defer { lock.unlock() }

        sampleCount += 1
        var detectedAnomalies: [Anomaly] = []

        // Always run stateless rule-based anomaly checks starting on sample 1.
        // Detect BEFORE updating baselines so sudden spikes are measured against
        // prior history instead of contaminating the mean and standard deviation.
        let hasBaseline = sampleCount >= config.minSamplesForBaseline

        // Detect anomalies
        detectedAnomalies.append(contentsOf: detectProcessAnomalies(processes, includeBaselineChecks: hasBaseline))
        detectedAnomalies.append(contentsOf: detectNetworkAnomalies(connections, stats: networkStats, includeBaselineChecks: hasBaseline))
        detectedAnomalies.append(contentsOf: detectPortAnomalies(ports, includeBaselineChecks: hasBaseline))

        // Update baselines after detection
        updateProcessBaselines(processes)
        updateNetworkBaseline(networkStats, connectionCount: connections.count)
        portBaseline.update(ports: ports)

        // Filter muted rules and deduplicate within this tick
        var seenTickKeys = Set<String>()
        var processedAnomalies: [Anomaly] = []
        processedAnomalies.reserveCapacity(detectedAnomalies.count)

        for raw in detectedAnomalies {
            guard !mutedRuleKeys.contains(raw.ruleMuteKey) else { continue }
            let key = raw.deduplicationKey
            guard seenTickKeys.insert(key).inserted else { continue }

            let updated: Anomaly
            if let prev = occurrenceTracker[key] {
                let nextCount = prev.count + 1
                occurrenceTracker[key] = (prev.firstSeen, nextCount)
                updated = raw.withOccurrence(firstSeen: prev.firstSeen, timestamp: raw.timestamp, count: nextCount)
            } else {
                occurrenceTracker[key] = (raw.timestamp, 1)
                updated = raw
            }
            processedAnomalies.append(updated)
        }

        // Update active anomalies
        activeAnomalies = processedAnomalies

        // Deduplicate history by deduplicationKey (move updated entries to index 0)
        for anomaly in processedAnomalies {
            let key = anomaly.deduplicationKey
            if let existingIdx = anomalyHistory.firstIndex(where: { $0.deduplicationKey == key }) {
                anomalyHistory.remove(at: existingIdx)
            }
            anomalyHistory.insert(anomaly, at: 0)
        }
        if anomalyHistory.count > maxHistorySize {
            anomalyHistory = Array(anomalyHistory.prefix(maxHistorySize))
        }

        // Prune occurrenceTracker if it grows beyond 512 entries
        if occurrenceTracker.count > 512 {
            var keepKeys = Set(processedAnomalies.map(\.deduplicationKey))
            for item in anomalyHistory {
                keepKeys.insert(item.deduplicationKey)
            }
            occurrenceTracker = occurrenceTracker.filter { keepKeys.contains($0.key) }
        }

        // Update previous state
        previousProcessCount = processes.count
        previousPids = Set(processes.map { $0.id })

        var connByProcess: [String: Int] = [:]
        for conn in connections {
            if let name = conn.processName {
                connByProcess[name, default: 0] += 1
            }
        }
        previousConnectionsByProcess = connByProcess

        return processedAnomalies
    }

    /// Get currently active anomalies
    public func getActiveAnomalies() -> [Anomaly] {
        lock.lock()
        defer { lock.unlock() }
        return activeAnomalies
    }

    /// Get anomaly history
    public func getAnomalyHistory() -> [Anomaly] {
        lock.lock()
        defer { lock.unlock() }
        return anomalyHistory
    }

    /// Get anomaly summary
    public func getSummary() -> AnomalySummary {
        lock.lock()
        defer { lock.unlock() }
        return AnomalySummary(anomalies: activeAnomalies)
    }

    /// Clear anomaly history
    public func clearHistory() {
        lock.lock()
        defer { lock.unlock() }
        anomalyHistory.removeAll()
        let activeKeys = Set(activeAnomalies.map(\.deduplicationKey))
        occurrenceTracker = occurrenceTracker.filter { activeKeys.contains($0.key) }
    }

    /// Mute a PID-independent anomaly rule and remove matching active entries.
    public func muteRule(_ ruleKey: String) {
        lock.lock()
        defer { lock.unlock() }
        mutedRuleKeys.insert(ruleKey)
        activeAnomalies.removeAll { $0.ruleMuteKey == ruleKey }
    }

    /// Unmute a previously muted anomaly rule.
    public func unmuteRule(_ ruleKey: String) {
        lock.lock()
        defer { lock.unlock() }
        mutedRuleKeys.remove(ruleKey)
    }

    /// Replace the full set of muted rules (e.g., when loading persisted preferences).
    public func setMutedRules(_ keys: Set<String>) {
        lock.lock()
        defer { lock.unlock() }
        mutedRuleKeys = keys
        activeAnomalies.removeAll { keys.contains($0.ruleMuteKey) }
    }

    /// Return the currently muted rule keys.
    public func getMutedRules() -> Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return mutedRuleKeys
    }

    /// Clear all muted rules.
    public func clearMutedRules() {
        lock.lock()
        defer { lock.unlock() }
        mutedRuleKeys.removeAll()
    }

    /// Reset all baselines
    public func resetBaselines() {
        lock.lock()
        defer { lock.unlock() }
        processBaselines.removeAll()
        networkBaseline = NetworkBaseline()
        portBaseline = PortBaseline()
        sampleCount = 0
    }

    // MARK: - Process Anomaly Detection

    private func detectProcessAnomalies(_ processes: [Process], includeBaselineChecks: Bool) -> [Anomaly] {
        var anomalies: [Anomaly] = []

        for process in processes {
            if includeBaselineChecks {
                // CPU spike detection
                if let cpuAnomaly = detectCpuSpike(process) {
                    anomalies.append(cpuAnomaly)
                }

                // Memory spike detection
                if let memoryAnomaly = detectMemorySpike(process) {
                    anomalies.append(memoryAnomaly)
                }
            }

            // Unusual process detection (stateless)
            if let unusualAnomaly = detectUnusualProcess(process) {
                anomalies.append(unusualAnomaly)
            }

            // Zombie process detection (stateless)
            if process.status == .zombie {
                anomalies.append(Anomaly(
                    type: .zombieProcess,
                    title: "Zombie Process: \(process.name)",
                    description: "Process \(process.name) (PID \(process.id)) is in zombie state",
                    details: .process(ProcessAnomalyDetails(
                        processName: process.name,
                        pid: process.id,
                        currentValue: 0,
                        baselineValue: 0,
                        threshold: 0,
                        userId: process.userId
                    )),
                    relatedPid: process.id
                ))
            }
        }

        // Rapid process spawn detection (delta-based)
        if includeBaselineChecks {
            let currentPids = Set(processes.map { $0.id })
            let newPids = currentPids.subtracting(previousPids)
            if newPids.count > config.processSpawnRate {
                anomalies.append(Anomaly(
                    type: .processSpawn,
                    severity: .medium,
                    title: "Rapid Process Spawning",
                    description: "\(newPids.count) new processes spawned since last check",
                    details: .none
                ))
            }
        }

        return anomalies
    }

    private func detectCpuSpike(_ process: Process) -> Anomaly? {
        guard let baseline = processBaselines[process.id],
              baseline.cpuSamples.count >= config.minSamplesForBaseline else {
            return nil
        }

        let avgCpu = baseline.avgCpu
        let stdDev = baseline.cpuStdDev
        let threshold = max(avgCpu + stdDev * config.cpuSpikeMultiplier, config.cpuSpikeThreshold)

        guard process.cpuUsage > threshold else { return nil }

        let severity: AnomalySeverity
        if process.cpuUsage > 95 {
            severity = .critical
        } else if process.cpuUsage > 90 {
            severity = .high
        } else {
            severity = .medium
        }

        return Anomaly(
            type: .cpuSpike,
            severity: severity,
            title: "CPU Spike: \(process.name)",
            description: "Process \(process.name) CPU at \(String(format: "%.1f", process.cpuUsage))% (baseline: \(String(format: "%.1f", avgCpu))%)",
            details: .process(ProcessAnomalyDetails(
                processName: process.name,
                pid: process.id,
                currentValue: process.cpuUsage,
                baselineValue: avgCpu,
                threshold: threshold,
                userId: process.userId
            )),
            relatedPid: process.id
        )
    }

    private func detectMemorySpike(_ process: Process) -> Anomaly? {
        guard let baseline = processBaselines[process.id],
              baseline.memorySamples.count >= config.minSamplesForBaseline else {
            return nil
        }

        let avgMemory = baseline.avgMemory
        let stdDev = baseline.memoryStdDev
        let threshold = max(avgMemory + stdDev * config.memorySpikeMultiplier, config.memorySpikeThreshold)

        guard process.memoryPercent > threshold else { return nil }

        let severity: AnomalySeverity
        if process.memoryPercent > 90 {
            severity = .critical
        } else if process.memoryPercent > 80 {
            severity = .high
        } else {
            severity = .medium
        }

        return Anomaly(
            type: .memorySpike,
            severity: severity,
            title: "Memory Spike: \(process.name)",
            description: "Process \(process.name) memory at \(String(format: "%.1f", process.memoryPercent))% (baseline: \(String(format: "%.1f", avgMemory))%)",
            details: .process(ProcessAnomalyDetails(
                processName: process.name,
                pid: process.id,
                currentValue: process.memoryPercent,
                baselineValue: avgMemory,
                threshold: threshold,
                userId: process.userId
            )),
            relatedPid: process.id
        )
    }

    private func detectUnusualProcess(_ process: Process) -> Anomaly? {
        let name = process.name.lowercased()

        // Skip known system processes
        guard !knownProcessNames.contains(name) else { return nil }

        // Check if this is a recently seen process
        if let firstSeen = processFirstSeen[name] {
            // Only alert if process seen for less than 1 minute
            guard Date().timeIntervalSince(firstSeen) < 60 else { return nil }
        } else {
            processFirstSeen[name] = Date()
        }

        // Check for suspicious characteristics
        var suspiciousReasons: [String] = []

        // Skip kernel threads on Linux (they never have an executable path).
        let isLinuxKernelThread = process.parentId == 2 || name == "kthreadd"
        let currentEuid = UInt32(geteuid())
        let isUnprivilegedForeignProc = currentEuid != 0 && process.userId != currentEuid
        let trustStatus = CodeSignatureInspector.inspect(pid: process.id, startTime: process.startTime).status
        let isAppleSigned = trustStatus == .appleSigned

        // Process with no path (could be hidden) — skip foreign PIDs when unprivileged and Apple-signed daemons.
        if process.path == nil && !isLinuxKernelThread && !isUnprivilegedForeignProc && !isAppleSigned {
            suspiciousReasons.append("no executable path")
        }

        // Process running as root from unusual location
        var hasRootTempPathViolation = false
        if process.userId == 0, let path = process.path {
            let suspiciousPaths = ["/tmp/", "/var/tmp/", "/Users/", "/private/tmp/"]
            for suspPath in suspiciousPaths {
                if path.hasPrefix(suspPath) {
                    suspiciousReasons.append("root process in \(suspPath)")
                    hasRootTempPathViolation = true
                    break
                }
            }
        }

        // Process with suspicious name patterns matched on token boundaries
        // (avoids matching substrings like 'nc' inside 'cmdlauncher' or 'sync_wq').
        if !isAppleSigned {
            let suspiciousPatterns: Set<String> = ["nc", "ncat", "netcat", "socat", "reverse", "shell", "backdoor", "exploit", "payload"]
            let tokens = name.split { !$0.isLetter && !$0.isNumber }.map(String.init)
            for token in tokens {
                if suspiciousPatterns.contains(token) {
                    suspiciousReasons.append("suspicious name pattern '\(token)'")
                    break
                }
            }
        }

        if isAppleSigned && !hasRootTempPathViolation {
            return nil
        }

        guard !suspiciousReasons.isEmpty else { return nil }

        return Anomaly(
            type: .unusualProcess,
            severity: process.userId == 0 ? .critical : .high,
            title: "Unusual Process: \(process.name)",
            description: "Detected unusual process: \(suspiciousReasons.joined(separator: ", "))",
            details: .process(ProcessAnomalyDetails(
                processName: process.name,
                pid: process.id,
                currentValue: 0,
                baselineValue: 0,
                threshold: 0,
                userId: process.userId
            )),
            relatedPid: process.id
        )
    }

    // MARK: - Network Anomaly Detection

    private func detectNetworkAnomalies(_ connections: [NetworkConnection], stats: NetworkStats?, includeBaselineChecks: Bool) -> [Anomaly] {
        var anomalies: [Anomaly] = []

        if includeBaselineChecks {
            // Traffic spike detection
            if let stats = stats {
                if let trafficAnomaly = detectTrafficSpike(stats) {
                    anomalies.append(trafficAnomaly)
                }
            }

            // Connection flood detection
            var connectionsByProcess: [String: [NetworkConnection]] = [:]
            for conn in connections {
                if let name = conn.processName {
                    connectionsByProcess[name, default: []].append(conn)
                }
            }

            for (processName, conns) in connectionsByProcess {
                if conns.count > config.connectionFloodThreshold {
                    let previousCount = previousConnectionsByProcess[processName] ?? 0
                    // Only alert if significant increase
                    if conns.count > previousCount + 20 {
                        anomalies.append(Anomaly(
                            type: .connectionFlood,
                            severity: .high,
                            title: "Connection Flood: \(processName)",
                            description: "\(processName) has \(conns.count) active connections",
                            details: .network(NetworkAnomalyDetails(
                                connectionCount: conns.count,
                                processName: processName
                            )),
                            relatedPid: conns.first?.pid
                        ))
                    }
                }
            }
        }

        // Suspicious connection detection (stateless)
        for conn in connections {
            if let suspiciousAnomaly = detectSuspiciousConnection(conn) {
                anomalies.append(suspiciousAnomaly)
            }
        }

        return anomalies
    }

    private func detectTrafficSpike(_ stats: NetworkStats) -> Anomaly? {
        guard networkBaseline.bytesInSamples.count >= config.minSamplesForBaseline else {
            return nil
        }

        let totalBytesPerSec = stats.bytesInPerSecond + stats.bytesOutPerSecond
        let avgTotal = networkBaseline.avgBytesIn + networkBaseline.avgBytesOut
        let threshold = max(avgTotal * config.trafficSpikeMultiplier, config.minBytesForSpike)

        guard totalBytesPerSec > threshold else { return nil }

        let severity: AnomalySeverity
        let ratio = totalBytesPerSec / max(avgTotal, 1)
        if ratio > 10 {
            severity = .critical
        } else if ratio > 7 {
            severity = .high
        } else {
            severity = .medium
        }

        return Anomaly(
            type: .trafficSpike,
            severity: severity,
            title: "Network Traffic Spike",
            description: "Traffic at \(LimenCore.formatBytesPerSecond(totalBytesPerSec)) (baseline: \(LimenCore.formatBytesPerSecond(avgTotal)))",
            details: .network(NetworkAnomalyDetails(
                bytesPerSecond: totalBytesPerSec,
                baselineBytesPerSecond: avgTotal,
                connectionCount: stats.activeConnections
            ))
        )
    }

    private func detectSuspiciousConnection(_ conn: NetworkConnection) -> Anomaly? {
        // Check for suspicious ports (skip if port is 0, which means no remote connection)
        if conn.remotePort > 0 && config.suspiciousPorts.contains(conn.remotePort) {
            return Anomaly(
                type: .suspiciousPort,
                severity: .high,
                title: "Suspicious Port Connection",
                description: "Connection to suspicious port \(conn.remotePort) from \(conn.processName ?? "unknown")",
                details: .network(NetworkAnomalyDetails(
                    remoteAddress: conn.remoteAddress,
                    remotePort: conn.remotePort,
                    processName: conn.processName
                )),
                relatedPid: conn.pid,
                relatedPort: conn.remotePort,
                relatedAddress: conn.remoteAddress
            )
        }

        // Check for unusual protocols (non-standard ports with high traffic potential)
        // Could be expanded with more sophisticated protocol analysis

        return nil
    }

    // MARK: - Port Anomaly Detection

    private func detectPortAnomalies(_ ports: [Port], includeBaselineChecks: Bool) -> [Anomaly] {
        var anomalies: [Anomaly] = []

        // Deduplicate dual-stack IPv4 + IPv6 listening entries by (port, proto, pid),
        // preferring any LAN-exposed bind entry if both loopback and wildcard exist.
        var dedupListening: [String: Port] = [:]
        dedupListening.reserveCapacity(ports.count)
        for port in ports where port.state == .listening {
            let key = "\(port.number)|\(port.protocol.rawValue)|\(port.pid ?? -1)"
            if let existing = dedupListening[key] {
                if !Self.isLANExposedAddress(existing.address) && Self.isLANExposedAddress(port.address) {
                    dedupListening[key] = port
                }
            } else {
                dedupListening[key] = port
            }
        }

        let systemProcesses = [
            "launchd", "kernel_task", "mDNSResponder", "rapportd", "sharingd",
            "configd", "netbiosd", "kdc", "cupsd", "WiFiAgent", "ControlCenter",
            "AirPlayXPCHelper", "httpd", "nginx", "apache", "systemd", "sshd",
            "dnsmasq", "chronyd", "ntpd",
        ]
        let knownServices: Set<UInt16> = [22, 53, 67, 68, 80, 88, 111, 123, 137, 138, 139, 443, 445, 515, 548, 631]

        for port in dedupListening.values {
            // New listening port detection (baseline-relative)
            if includeBaselineChecks && config.alertOnNewListeningPorts {
                if portBaseline.isNewPort(port.number, protocol: port.protocol.rawValue) {
                    let severity: AnomalySeverity = port.number < config.privilegedPortThreshold ? .high : .medium

                    anomalies.append(Anomaly(
                        type: .newListeningPort,
                        severity: severity,
                        title: "New Listening Port: \(port.number)",
                        description: "New \(port.protocol.rawValue) port \(port.number) opened by \(port.processName ?? "unknown")",
                        details: .port(PortAnomalyDetails(
                            port: port.number,
                            protocol: port.protocol.rawValue,
                            processName: port.processName,
                            pid: port.pid,
                            isPrivileged: port.number < config.privilegedPortThreshold
                        )),
                        relatedPid: port.pid,
                        relatedPort: port.number
                    ))
                }
            }

            // Privileged port opened by non-system / untrusted process
            if port.number < config.privilegedPortThreshold && !knownServices.contains(port.number) {
                if let processName = port.processName {
                    let isKnownSystem = systemProcesses.contains(where: {
                        processName.lowercased().contains($0.lowercased())
                    })
                    let isLANExposed = Self.isLANExposedAddress(port.address)
                    var emitSeverity: AnomalySeverity? = nil

                    #if os(macOS)
                    if let pid = port.pid, pid > 0 {
                        let trust = CodeSignatureInspector.inspect(pid: pid)
                        switch trust.status {
                        case .appleSigned:
                            emitSeverity = nil
                        case .developerSigned:
                            emitSeverity = isLANExposed ? .medium : nil
                        case .unsigned, .invalid, .adHoc:
                            emitSeverity = .critical
                        case .unknown:
                            emitSeverity = isKnownSystem ? nil : .critical
                        }
                    } else if !isKnownSystem {
                        emitSeverity = .critical
                    }
                    #else
                    if !isKnownSystem {
                        emitSeverity = .critical
                    }
                    #endif

                    if let severity = emitSeverity {
                        anomalies.append(Anomaly(
                            type: .privilegedPort,
                            severity: severity,
                            title: "Privileged Port: \(port.number)",
                            description: "Non-system process \(processName) listening on privileged port \(port.number)",
                            details: .port(PortAnomalyDetails(
                                port: port.number,
                                protocol: port.protocol.rawValue,
                                processName: processName,
                                pid: port.pid,
                                isPrivileged: true
                            )),
                            relatedPid: port.pid,
                            relatedPort: port.number
                        ))
                    }
                }
            }

            // Suspicious port detection
            if config.suspiciousPorts.contains(port.number) {
                anomalies.append(Anomaly(
                    type: .unusualPortActivity,
                    severity: .high,
                    title: "Suspicious Port Listening: \(port.number)",
                    description: "Process \(port.processName ?? "unknown") listening on suspicious port \(port.number)",
                    details: .port(PortAnomalyDetails(
                        port: port.number,
                        protocol: port.protocol.rawValue,
                        processName: port.processName,
                        pid: port.pid,
                        isPrivileged: port.number < config.privilegedPortThreshold
                    )),
                    relatedPid: port.pid,
                    relatedPort: port.number
                ))
            }
        }

        return anomalies
    }

    // MARK: - Baseline Management

    private func updateProcessBaselines(_ processes: [Process]) {
        for process in processes {
            if var baseline = processBaselines[process.id] {
                baseline.addSample(
                    cpu: process.cpuUsage,
                    memory: process.memoryPercent,
                    maxSamples: config.baselineWindowSize
                )
                processBaselines[process.id] = baseline
            } else {
                var baseline = ProcessBaseline(pid: process.id, name: process.name)
                baseline.addSample(
                    cpu: process.cpuUsage,
                    memory: process.memoryPercent,
                    maxSamples: config.baselineWindowSize
                )
                processBaselines[process.id] = baseline
            }
        }

        // Clean up old baselines for processes that no longer exist
        let currentPids = Set(processes.map { $0.id })
        let stalePids = processBaselines.keys.filter { !currentPids.contains($0) }
        for pid in stalePids {
            processBaselines.removeValue(forKey: pid)
        }
    }

    private func updateNetworkBaseline(_ stats: NetworkStats?, connectionCount: Int) {
        guard let stats = stats else { return }
        networkBaseline.addSample(
            bytesIn: stats.bytesInPerSecond,
            bytesOut: stats.bytesOutPerSecond,
            connections: connectionCount,
            maxSamples: config.baselineWindowSize
        )
    }

    // MARK: - Known Processes

    private func initializeKnownProcesses() {
        // Common macOS system processes
        knownProcessNames = Set([
            "kernel_task", "launchd", "loginwindow", "windowserver", "finder",
            "dock", "systemuiserver", "notificationcenterui", "cfprefsd",
            "distnoted", "coreaudiod", "coreservicesd", "mdworker", "mds",
            "spotlight", "usermanagerd", "diskarbitrationd", "securityd",
            "powerd", "trustd", "opendirectoryd", "networkd", "nsurlsessiond",
            "usernotificationcenter", "sharedfilelistd", "quicklook",
            "syncdefaultsd", "imagent", "callservicesd", "identityservicesd",
            "apsd", "locationd", "cloudd", "bird", "assistantd",
            "mediaremoted", "mediaanalysisd", "photoanalysisd", "photolibraryd",
            "softwareupdated", "appstoreagent", "storedownloadd",
            "sandboxd", "symptomsd", "analyticsd", "diagnosticd",
            "ctkd", "containermanagerd", "biomesyncd", "duetexpertd",
            "airplayuiagent", "controlcenter", "syspolicyd", "thermald",
            "amfid", "logd", "syslogd", "iconservicesagent", "lsd",
            "revisiond", "secinitd", "contextstored", "bluetoothd",
            "audioaccessoryd", "airportd", "wifi-network-cm", "wifip2pd",
            "xpc_service", "com.apple", "safari", "chrome", "firefox",
            "code", "terminal", "iterm", "xcode", "simulator"
        ])
    }
}

// MARK: - Convenience Extensions

extension AnomalyDetectionService {
    /// Returns true if a listening/bind address is exposed beyond loopback (e.g. `*`, `0.0.0.0`, `::`, or a non-loopback IP).
    nonisolated public static func isLANExposedAddress(_ address: String) -> Bool {
        let trimmed = address
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard !trimmed.isEmpty else { return false }
        if trimmed == "*" || trimmed == "0.0.0.0" || trimmed == "::" {
            return true
        }
        if trimmed == "localhost" || trimmed == "127.0.0.1" || trimmed == "::1" || trimmed.hasPrefix("127.") || trimmed == "::ffff:127.0.0.1" {
            return false
        }
        return true
    }

    /// Check if a specific process is anomalous
    public func isProcessAnomalous(_ pid: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return activeAnomalies.contains { $0.relatedPid == pid }
    }

    /// Get anomalies for a specific process
    public func getAnomaliesForProcess(_ pid: Int32) -> [Anomaly] {
        lock.lock()
        defer { lock.unlock() }
        return activeAnomalies.filter { $0.relatedPid == pid }
    }

    /// Check if a specific port is anomalous
    public func isPortAnomalous(_ port: UInt16) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return activeAnomalies.contains { $0.relatedPort == port }
    }

    /// Get anomalies for a specific port
    public func getAnomaliesForPort(_ port: UInt16) -> [Anomaly] {
        lock.lock()
        defer { lock.unlock() }
        return activeAnomalies.filter { $0.relatedPort == port }
    }

    /// Filter anomalies by category
    public func getAnomalies(category: AnomalyCategory) -> [Anomaly] {
        lock.lock()
        defer { lock.unlock() }
        return activeAnomalies.filter { $0.category == category }
    }

    /// Filter anomalies by severity
    public func getAnomalies(minimumSeverity: AnomalySeverity) -> [Anomaly] {
        lock.lock()
        defer { lock.unlock() }
        return activeAnomalies.filter { $0.severity >= minimumSeverity }
    }
}
