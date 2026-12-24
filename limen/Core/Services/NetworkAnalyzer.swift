//
//  NetworkAnalyzer.swift
//  limen
//
//  Route/DNS parsers, real-time interface throughput & sparkline history tracking,
//  connection analytics, and end-to-end cross-layer network diagnostics.
//

import Foundation

public enum RouteConfigurationParser {
    /// Parse Linux `/proc/net/route` to find the default IPv4 gateway and interface.
    public static func parseLinuxProcNetRoute(_ text: String) -> (interface: String?, gateway: String?) {
        var bestMetric = Int.max
        var bestIface: String?
        var bestGateway: String?

        for line in text.split(separator: "\n").dropFirst() {
            let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard cols.count >= 7 else { continue }
            let iface = String(cols[0])
            let dest = String(cols[1])
            let gwHex = String(cols[2])
            let flags = UInt32(cols[3], radix: 16) ?? 0
            let metric = Int(cols[6]) ?? Int.max

            // Default route has destination 00000000 and RTF_GATEWAY (0x2).
            guard dest == "00000000", (flags & 0x2) != 0, metric <= bestMetric else { continue }
            if let gw = hexLittleEndianIPv4(gwHex) {
                bestMetric = metric
                bestIface = iface
                bestGateway = gw
            }
        }
        return (bestIface, bestGateway)
    }

    /// Parse macOS `route -n get default`.
    public static func parseMacOSRouteGetDefault(_ text: String) -> (interface: String?, gateway: String?) {
        var iface: String?
        var gateway: String?
        for rawLine in text.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("gateway:") {
                gateway = line.dropFirst("gateway:".count).trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("interface:") {
                iface = line.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
            }
        }
        return (iface, gateway)
    }

    /// Parse `/etc/resolv.conf` for nameservers and search domains.
    public static func parseResolvConf(_ text: String) -> (dnsServers: [String], searchDomains: [String]) {
        var servers: [String] = []
        var domains: [String] = []

        for rawLine in text.split(separator: "\n") {
            let stripped = rawLine.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            let cols = stripped.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard cols.count >= 2 else { continue }
            let directive = cols[0].lowercased()
            if directive == "nameserver" {
                let server = String(cols[1])
                if !servers.contains(server) {
                    servers.append(server)
                }
            } else if directive == "search" || directive == "domain" {
                for item in cols.dropFirst() {
                    let dom = String(item)
                    if !domains.contains(dom) {
                        domains.append(dom)
                    }
                }
            }
        }
        return (servers, domains)
    }

    /// Parse macOS `scutil --dns`.
    public static func parseMacOSScutilDNS(_ text: String) -> (dnsServers: [String], searchDomains: [String]) {
        var servers: [String] = []
        var domains: [String] = []
        var inScoped = false

        for rawLine in text.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.lowercased().hasPrefix("dns configuration (for scoped queries)") {
                inScoped = true
            }
            if inScoped { continue }

            if line.hasPrefix("nameserver[") {
                if let colon = line.firstIndex(of: ":") {
                    let ip = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if !ip.isEmpty && !servers.contains(ip) {
                        servers.append(ip)
                    }
                }
            } else if line.hasPrefix("search domain[") {
                if let colon = line.firstIndex(of: ":") {
                    let dom = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if !dom.isEmpty && !domains.contains(dom) {
                        domains.append(dom)
                    }
                }
            }
        }
        return (servers, domains)
    }

    private static func hexLittleEndianIPv4(_ hex: String) -> String? {
        guard hex.count == 8, let raw = UInt32(hex, radix: 16), raw != 0 else {
            return nil
        }
        let b1 = raw & 0xFF
        let b2 = (raw >> 8) & 0xFF
        let b3 = (raw >> 16) & 0xFF
        let b4 = (raw >> 24) & 0xFF
        return "\(b1).\(b2).\(b3).\(b4)"
    }
}

public final class NetworkAnalyzer: @unchecked Sendable {
    private struct PreviousInterfaceState {
        let timestamp: Date
        let interface: NetworkInterface
    }

    private let lock = NSLock()
    private let networkProvider: NetworkProviding
    private let wifiProvider: WiFiProviding
    private let maxHistory = 40
    private let routeTTL: TimeInterval = 5.0

    private var previousInterfaces: [String: PreviousInterfaceState] = [:]
    private var rxHistory: [Double] = []
    private var txHistory: [Double] = []
    private var cachedRoute: (timestamp: Date, config: RouteConfiguration)?

    public init(networkProvider: NetworkProviding, wifiProvider: WiFiProviding) {
        self.networkProvider = networkProvider
        self.wifiProvider = wifiProvider
    }

    // MARK: - Route Configuration

    public func readRouteConfiguration(forceRefresh: Bool = false) async -> RouteConfiguration {
        if !forceRefresh, let cached = getCachedRoute() {
            return cached
        }
        let fresh = await Task.detached(priority: .userInitiated) {
            Self.loadRouteConfiguration()
        }.value
        storeCachedRoute(fresh)
        return fresh
    }

    private static func loadRouteConfiguration() -> RouteConfiguration {
        #if os(macOS)
        var iface: String?
        var gw: String?
        if let res = try? SubprocessRunner.run(executable: "/sbin/route", arguments: ["-n", "get", "default"]), res.exitCode == 0 {
            let parsed = RouteConfigurationParser.parseMacOSRouteGetDefault(res.output)
            iface = parsed.interface
            gw = parsed.gateway
        }
        var servers: [String] = []
        var domains: [String] = []
        if let res = try? SubprocessRunner.run(executable: "/usr/sbin/scutil", arguments: ["--dns"]), res.exitCode == 0 {
            let parsed = RouteConfigurationParser.parseMacOSScutilDNS(res.output)
            servers = parsed.dnsServers
            domains = parsed.searchDomains
        }
        if servers.isEmpty, let resolv = try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8) {
            let parsed = RouteConfigurationParser.parseResolvConf(resolv)
            servers = parsed.dnsServers
            if domains.isEmpty { domains = parsed.searchDomains }
        }
        return RouteConfiguration(defaultInterface: iface, defaultGateway: gw, dnsServers: servers, searchDomains: domains)
        #else
        var iface: String?
        var gw: String?
        if let routeRaw = try? String(contentsOfFile: "/proc/net/route", encoding: .utf8) {
            let parsed = RouteConfigurationParser.parseLinuxProcNetRoute(routeRaw)
            iface = parsed.interface
            gw = parsed.gateway
        }
        var servers: [String] = []
        var domains: [String] = []
        if let resolv = try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8) {
            let parsed = RouteConfigurationParser.parseResolvConf(resolv)
            servers = parsed.dnsServers
            domains = parsed.searchDomains
        }
        return RouteConfiguration(defaultInterface: iface, defaultGateway: gw, dnsServers: servers, searchDomains: domains)
        #endif
    }

    // MARK: - Connection Analytics

    public func buildConnectionAnalytics(
        connections: [NetworkConnection],
        resolveHostnames: Bool = false
    ) async -> ConnectionAnalytics {
        var stateCounts: [String: Int] = [:]
        var protocolCounts: [String: Int] = [:]

        struct ProcAccum {
            var pid: Int32?
            var name: String
            var total = 0
            var established = 0
            var listening = 0
            var closeWait = 0
            var remotes: Set<String> = []
        }

        struct RemoteAccum {
            var count = 0
            var established = 0
            var processes: Set<String> = []
            var ports: Set<UInt16> = []
        }

        var byProc: [String: ProcAccum] = [:]
        var byRemote: [String: RemoteAccum] = [:]

        for conn in connections {
            stateCounts[conn.state.rawValue, default: 0] += 1
            protocolCounts[conn.protocol.rawValue, default: 0] += 1

            let procName = conn.processName ?? "(restricted)"
            let procKey = conn.pid.map { "\($0):\(procName)" } ?? "nil:\(procName)"
            var pAccum = byProc[procKey] ?? ProcAccum(pid: conn.pid, name: procName)
            pAccum.total += 1
            if conn.state == .established { pAccum.established += 1 }
            if conn.state == .listen { pAccum.listening += 1 }
            if conn.state == .closeWait { pAccum.closeWait += 1 }
            if !conn.remoteAddress.isEmpty && conn.remoteAddress != "*" && conn.remoteAddress != "0.0.0.0" && conn.remoteAddress != "::" {
                pAccum.remotes.insert(conn.remoteAddress)

                var rAccum = byRemote[conn.remoteAddress] ?? RemoteAccum()
                rAccum.count += 1
                if conn.state == .established { rAccum.established += 1 }
                rAccum.processes.insert(procName)
                if conn.remotePort > 0 { rAccum.ports.insert(conn.remotePort) }
                byRemote[conn.remoteAddress] = rAccum
            }
            byProc[procKey] = pAccum
        }

        let topProcs = byProc.values
            .sorted { a, b in
                if a.established != b.established { return a.established > b.established }
                if a.total != b.total { return a.total > b.total }
                return a.name < b.name
            }
            .map { p in
                let key = p.pid.map { "\($0):\(p.name)" } ?? "nil:\(p.name)"
                return ProcessNetworkSummary(
                    id: key,
                    pid: p.pid,
                    processName: p.name,
                    totalConnections: p.total,
                    establishedCount: p.established,
                    listeningCount: p.listening,
                    closeWaitCount: p.closeWait,
                    uniqueRemoteHosts: p.remotes.count,
                    sampleRemoteAddresses: Array(p.remotes.sorted().prefix(3))
                )
            }

        let sortedRemotes = byRemote
            .sorted { a, b in
                if a.value.established != b.value.established { return a.value.established > b.value.established }
                if a.value.count != b.value.count { return a.value.count > b.value.count }
                return a.key < b.key
            }
            .prefix(25)

        var resolvedMap: [String: String] = [:]
        if resolveHostnames {
            for (ip, _) in sortedRemotes.prefix(12) {
                if let host = await networkProvider.resolveHostname(for: ip) {
                    resolvedMap[ip] = host
                }
            }
        }

        let topRemotes = sortedRemotes.map { ip, r in
            RemoteHostSummary(
                address: ip,
                hostname: resolvedMap[ip],
                connectionCount: r.count,
                establishedCount: r.established,
                processes: Array(r.processes.sorted().prefix(4)),
                remotePorts: Array(r.ports.sorted().prefix(6))
            )
        }

        return ConnectionAnalytics(
            totalConnections: connections.count,
            stateCounts: stateCounts,
            protocolCounts: protocolCounts,
            topProcesses: topProcs,
            topRemoteHosts: topRemotes
        )
    }

    // MARK: - Live Monitor Snapshot

    public func sampleSnapshot(resolveHostnames: Bool = false) async throws -> NetworkMonitorSnapshot {
        async let interfacesTask = networkProvider.listInterfaces()
        async let connectionsTask = networkProvider.listConnections()
        async let routeTask = readRouteConfiguration()
        async let wifiTask = wifiProvider.currentLink(interfaceName: nil)

        let (interfaces, connections, route, wifi) = try await (interfacesTask, connectionsTask, routeTask, wifiTask)
        let analytics = await buildConnectionAnalytics(connections: connections, resolveHostnames: resolveHostnames)
        let now = Date()

        let computed = computeThroughputAndHistory(interfaces: interfaces, now: now)

        return NetworkMonitorSnapshot(
            timestamp: now,
            route: route,
            interfaces: computed.items,
            connections: connections,
            analytics: analytics,
            wifi: wifi,
            externalRxBytesPerSecond: computed.externalRx,
            externalTxBytesPerSecond: computed.externalTx,
            loopbackRxBytesPerSecond: computed.loopbackRx,
            loopbackTxBytesPerSecond: computed.loopbackTx,
            totalBytesIn: computed.totalBytesIn,
            totalBytesOut: computed.totalBytesOut,
            rxHistory: computed.rxHistory,
            txHistory: computed.txHistory
        )
    }

    // MARK: - Full Cross-Layer Diagnostics

    public func analyzeNetwork(
        internetTarget: String = "1.1.1.1",
        internetPort: UInt16 = 443,
        dnsTestHost: String = "one.one.one.one",
        probeCount: Int = 4,
        includeWiFiScan: Bool = true
    ) async throws -> NetworkAnalysisReport {
        async let snapshotTask = sampleSnapshot(resolveHostnames: false)
        async let wifiTask = wifiProvider.analyzeWiFi(interfaceName: nil, performScan: includeWiFiScan)

        let (snapshot, wifiReport) = try await (snapshotTask, wifiTask)
        let route = snapshot.route

        // Run gateway, DNS server, DNS resolution, and internet probes concurrently.
        async let gatewayProbeTask: LatencyProbeResult? = {
            guard let gw = route.defaultGateway, !gw.isEmpty else { return nil }
            let icmp = await LatencyProber.probeICMP(host: gw, count: probeCount, timeoutMs: 1000)
            if let icmp, icmp.received > 0 {
                return icmp
            }
            return await LatencyProber.probeTCP(host: gw, port: 53, count: probeCount, timeoutMs: 800, treatRefusedAsReachable: true)
        }()

        async let dnsServerProbeTask: LatencyProbeResult? = {
            guard let dnsIP = route.dnsServers.first, !dnsIP.isEmpty else { return nil }
            return await LatencyProber.probeTCP(host: dnsIP, port: 53, count: probeCount, timeoutMs: 1000, treatRefusedAsReachable: true)
        }()

        async let dnsLookupTask = LatencyProber.measureDNSLookup(hostname: dnsTestHost)

        async let internetProbeTask = LatencyProber.probeHost(
            target: internetTarget,
            port: internetPort,
            count: probeCount,
            timeoutMs: 1200,
            preferTCP: true
        )

        let gatewayProbe = await gatewayProbeTask
        let dnsServerProbe = await dnsServerProbeTask
        let dnsLookup = await dnsLookupTask
        let internetProbe = await internetProbeTask

        let (findings, score) = Self.synthesizeFindings(
            snapshot: snapshot,
            wifiReport: wifiReport,
            gatewayProbe: gatewayProbe,
            dnsServerProbe: dnsServerProbe,
            dnsLookupHost: dnsTestHost,
            dnsLookupMs: dnsLookup.durationMs,
            dnsResolvedAddress: dnsLookup.resolvedIP,
            internetProbe: internetProbe
        )

        let status: String
        if score >= 80 {
            status = "Healthy"
        } else if score >= 50 {
            status = "Degraded"
        } else {
            status = "Unhealthy"
        }

        return NetworkAnalysisReport(
            timestamp: Date(),
            healthScore: score,
            status: status,
            route: route,
            interfaces: snapshot.interfaces,
            wifiReport: wifiReport.isWiFiSupported ? wifiReport : nil,
            gatewayProbe: gatewayProbe,
            dnsServerProbe: dnsServerProbe,
            dnsLookupHost: dnsTestHost,
            dnsLookupMs: dnsLookup.durationMs,
            dnsResolvedAddress: dnsLookup.resolvedIP,
            internetProbe: internetProbe,
            analytics: snapshot.analytics,
            findings: findings
        )
    }

    // MARK: - Locked State Helpers (Sync only for Swift 6 safety)

    private func getCachedRoute() -> RouteConfiguration? {
        lock.lock()
        defer { lock.unlock() }
        guard let cached = cachedRoute, Date().timeIntervalSince(cached.timestamp) < routeTTL else {
            return nil
        }
        return cached.config
    }

    private func storeCachedRoute(_ config: RouteConfiguration) {
        lock.lock()
        cachedRoute = (Date(), config)
        lock.unlock()
    }

    private func computeThroughputAndHistory(interfaces: [NetworkInterface], now: Date) -> (
        items: [InterfaceThroughput],
        externalRx: Double,
        externalTx: Double,
        loopbackRx: Double,
        loopbackTx: Double,
        totalBytesIn: UInt64,
        totalBytesOut: UInt64,
        rxHistory: [Double],
        txHistory: [Double]
    ) {
        lock.lock()
        defer { lock.unlock() }

        var items: [InterfaceThroughput] = []
        items.reserveCapacity(interfaces.count)

        var extRx = 0.0
        var extTx = 0.0
        var loRx = 0.0
        var loTx = 0.0
        var totalIn: UInt64 = 0
        var totalOut: UInt64 = 0
        var sawPrevious = false

        for iface in interfaces {
            totalIn += iface.bytesIn
            totalOut += iface.bytesOut

            var rxBps = 0.0
            var txBps = 0.0
            var rxPps = 0.0
            var txPps = 0.0
            var errDelta: UInt64 = 0
            var dropDelta: UInt64 = 0

            if let prev = previousInterfaces[iface.name] {
                let elapsed = now.timeIntervalSince(prev.timestamp)
                if elapsed > 0 {
                    sawPrevious = true
                    rxBps = iface.bytesIn >= prev.interface.bytesIn ? Double(iface.bytesIn - prev.interface.bytesIn) / elapsed : 0
                    txBps = iface.bytesOut >= prev.interface.bytesOut ? Double(iface.bytesOut - prev.interface.bytesOut) / elapsed : 0
                    rxPps = iface.packetsIn >= prev.interface.packetsIn ? Double(iface.packetsIn - prev.interface.packetsIn) / elapsed : 0
                    txPps = iface.packetsOut >= prev.interface.packetsOut ? Double(iface.packetsOut - prev.interface.packetsOut) / elapsed : 0

                    let prevErr = prev.interface.errorsIn + prev.interface.errorsOut
                    let curErr = iface.errorsIn + iface.errorsOut
                    errDelta = curErr >= prevErr ? curErr - prevErr : 0

                    let prevDrop = prev.interface.dropsIn + prev.interface.dropsOut
                    let curDrop = iface.dropsIn + iface.dropsOut
                    dropDelta = curDrop >= prevDrop ? curDrop - prevDrop : 0
                }
            }

            if iface.isLoopback {
                loRx += rxBps
                loTx += txBps
            } else {
                extRx += rxBps
                extTx += txBps
            }

            previousInterfaces[iface.name] = PreviousInterfaceState(timestamp: now, interface: iface)
            items.append(InterfaceThroughput(
                interface: iface,
                rxBytesPerSecond: rxBps,
                txBytesPerSecond: txBps,
                rxPacketsPerSecond: rxPps,
                txPacketsPerSecond: txPps,
                errorDelta: errDelta,
                dropDelta: dropDelta
            ))
        }

        if sawPrevious {
            rxHistory.append(extRx)
            txHistory.append(extTx)
            if rxHistory.count > maxHistory {
                rxHistory.removeFirst(rxHistory.count - maxHistory)
            }
            if txHistory.count > maxHistory {
                txHistory.removeFirst(txHistory.count - maxHistory)
            }
        }

        return (items, extRx, extTx, loRx, loTx, totalIn, totalOut, rxHistory, txHistory)
    }

    // MARK: - Cross-Layer Diagnostic Synthesis

    private static func synthesizeFindings(
        snapshot: NetworkMonitorSnapshot,
        wifiReport: WiFiAnalysisReport,
        gatewayProbe: LatencyProbeResult?,
        dnsServerProbe: LatencyProbeResult?,
        dnsLookupHost: String,
        dnsLookupMs: Double?,
        dnsResolvedAddress: String?,
        internetProbe: LatencyProbeResult?
    ) -> ([NetworkDiagnosticFinding], Int) {
        var findings: [NetworkDiagnosticFinding] = []
        var score = 100

        // 1. Default route & interface status
        if let defaultIfaceName = snapshot.route.defaultInterface {
            if let iface = snapshot.interfaces.first(where: { $0.interface.name == defaultIfaceName })?.interface, !iface.isUp {
                score -= 40
                findings.append(NetworkDiagnosticFinding(
                    id: "route.default_down",
                    severity: .critical,
                    domain: .routing,
                    title: "Default interface \(defaultIfaceName) is DOWN",
                    detail: "Traffic cannot exit the host while the default route interface is down."
                ))
            }
        } else {
            score -= 35
            findings.append(NetworkDiagnosticFinding(
                id: "route.missing_default",
                severity: .critical,
                domain: .routing,
                title: "No default IPv4 route detected",
                detail: "Could not find a default gateway in the system routing table.",
                recommendation: "Check Wi-Fi/Ethernet connection and DHCP lease."
            ))
        }

        // 2. Interface errors & drops
        for item in snapshot.interfaces where !item.interface.isLoopback && item.interface.isUp {
            let errs = item.interface.errorsIn + item.interface.errorsOut
            let drops = item.interface.dropsIn + item.interface.dropsOut
            let packets = max(1, item.interface.packetsIn + item.interface.packetsOut)
            let errRatio = Double(errs) / Double(packets)
            let dropRatio = Double(drops) / Double(packets)

            if errRatio > 0.01 || item.errorDelta > 5 {
                score -= 18
                findings.append(NetworkDiagnosticFinding(
                    id: "iface.errors.\(item.id)",
                    severity: .warning,
                    domain: .interface,
                    title: "Packet errors on \(item.id) (\(errs) total)",
                    detail: "Error rate is \(String(format: "%.2f%%", errRatio * 100)) across \(packets) packets.",
                    recommendation: "Inspect cable/driver health on wired links or RF interference on Wi-Fi."
                ))
            }
            if dropRatio > 0.01 || item.dropDelta > 10 {
                score -= 12
                findings.append(NetworkDiagnosticFinding(
                    id: "iface.drops.\(item.id)",
                    severity: .warning,
                    domain: .interface,
                    title: "Packet drops on \(item.id) (\(drops) total)",
                    detail: "Drop rate is \(String(format: "%.2f%%", dropRatio * 100)) across \(packets) packets.",
                    recommendation: "Check interface queue pressure, MTU mismatch, or congested uplink."
                ))
            }
        }

        // 3. Gateway vs Internet latency / jitter / packet loss isolation
        let gwAvg = gatewayProbe?.avgMs
        let gwLoss = gatewayProbe?.packetLossPercent ?? 0
        let wanAvg = internetProbe?.avgMs
        let wanLoss = internetProbe?.packetLossPercent ?? 0

        if let gw = gatewayProbe {
            if gwLoss >= 25 {
                score -= 30
                findings.append(NetworkDiagnosticFinding(
                    id: "latency.gateway_loss",
                    severity: .critical,
                    domain: .latency,
                    title: "Local gateway packet loss (\(String(format: "%.0f%%", gwLoss)))",
                    detail: "Gateway \(gw.target) dropped \(gw.transmitted - gw.received)/\(gw.transmitted) probes.",
                    recommendation: "Problem is on the local LAN/Wi-Fi hop before the ISP. Check router or wireless signal."
                ))
            } else if let avg = gw.avgMs, avg > 25 {
                score -= 12
                findings.append(NetworkDiagnosticFinding(
                    id: "latency.gateway_high",
                    severity: .warning,
                    domain: .latency,
                    title: "High local gateway latency (\(String(format: "%.1f", avg)) ms)",
                    detail: "First-hop RTT to \(gw.target) should normally be under 5 ms on LAN/good Wi-Fi.",
                    recommendation: "Inspect Wi-Fi congestion, bufferbloat, or local network load."
                ))
            }
        }

        if let wan = internetProbe {
            if wanLoss >= 100 {
                score -= 40
                findings.append(NetworkDiagnosticFinding(
                    id: "latency.wan_unreachable",
                    severity: .critical,
                    domain: .latency,
                    title: "Internet target \(wan.target) unreachable",
                    detail: "All \(wan.transmitted) probes failed.",
                    recommendation: gwLoss < 25
                        ? "Local gateway responds; check ISP uplink, firewall, or proxy settings."
                        : "Check local network connectivity and router status."
                ))
            } else if wanLoss > 0 {
                score -= 20
                findings.append(NetworkDiagnosticFinding(
                    id: "latency.wan_loss",
                    severity: .warning,
                    domain: .latency,
                    title: "Upstream packet loss (\(String(format: "%.0f%%", wanLoss)))",
                    detail: "Lost \(wan.transmitted - wan.received)/\(wan.transmitted) probes to \(wan.target).",
                    recommendation: gwLoss == 0
                        ? "Gateway has 0% loss — packet loss is likely upstream at your ISP or the remote host."
                        : "Packet loss starts on the local hop; troubleshoot Wi-Fi/router first."
                ))
            }

            if let wAvg = wanAvg, let gAvg = gwAvg, gAvg > 15 && wAvg - gAvg < 15 {
                findings.append(NetworkDiagnosticFinding(
                    id: "latency.bottleneck_local",
                    severity: .warning,
                    domain: .latency,
                    title: "Latency bottleneck appears on the local hop",
                    detail: "Gateway RTT (\(String(format: "%.1f", gAvg)) ms) accounts for most of internet RTT (\(String(format: "%.1f", wAvg)) ms)."
                ))
            } else if let wJitter = wan.jitterMs, wJitter > 20 {
                score -= 10
                findings.append(NetworkDiagnosticFinding(
                    id: "latency.high_jitter",
                    severity: .warning,
                    domain: .latency,
                    title: "High network jitter (\(String(format: "%.1f", wJitter)) ms)",
                    detail: "Large RTT variance degrades real-time audio/video and interactive SSH sessions."
                ))
            } else if let wAvg = wanAvg, wanLoss == 0 {
                findings.append(NetworkDiagnosticFinding(
                    id: "latency.wan_ok",
                    severity: .ok,
                    domain: .latency,
                    title: "Healthy internet reachability (\(String(format: "%.1f", wAvg)) ms avg, 0% loss)",
                    detail: "Target \(wan.target)\(wan.port.map { ":\($0)" } ?? "") via \(wan.method.rawValue)."
                ))
            }
        }

        // 4. DNS diagnostics
        if snapshot.route.dnsServers.isEmpty {
            score -= 20
            findings.append(NetworkDiagnosticFinding(
                id: "dns.no_servers",
                severity: .critical,
                domain: .dns,
                title: "No DNS servers configured",
                detail: "System resolver configuration lists no nameservers."
            ))
        } else if dnsResolvedAddress == nil {
            score -= 25
            findings.append(NetworkDiagnosticFinding(
                id: "dns.resolution_failed",
                severity: .critical,
                domain: .dns,
                title: "DNS lookup failed for \(dnsLookupHost)",
                detail: "Configured nameservers: \(snapshot.route.dnsServers.joined(separator: ", ")).",
                recommendation: "Try testing an alternate resolver such as 1.1.1.1 or 8.8.8.8."
            ))
        } else if let ms = dnsLookupMs {
            if ms > 250 {
                score -= 15
                findings.append(NetworkDiagnosticFinding(
                    id: "dns.slow_lookup",
                    severity: .warning,
                    domain: .dns,
                    title: "Slow DNS resolution (\(String(format: "%.1f", ms)) ms)",
                    detail: "Resolved \(dnsLookupHost) → \(dnsResolvedAddress ?? "") via \(snapshot.route.dnsServers.first ?? "resolver").",
                    recommendation: "Consider a closer/faster DNS resolver or local caching."
                ))
            } else {
                findings.append(NetworkDiagnosticFinding(
                    id: "dns.ok",
                    severity: .ok,
                    domain: .dns,
                    title: "DNS resolution healthy (\(String(format: "%.1f", ms)) ms)",
                    detail: "\(dnsLookupHost) → \(dnsResolvedAddress ?? "")"
                ))
            }
        }

        if let dnsProbe = dnsServerProbe, dnsProbe.packetLossPercent >= 50 {
            score -= 10
            findings.append(NetworkDiagnosticFinding(
                id: "dns.server_unreachable",
                severity: .warning,
                domain: .dns,
                title: "Primary DNS server \(dnsProbe.target) did not respond on TCP/53",
                detail: "Some resolvers only accept UDP/53; check DNS lookup timing above for confirmation."
            ))
        }

        // 5. Socket state health
        let closeWait = snapshot.analytics.stateCounts["CLOSE_WAIT"] ?? 0
        if closeWait >= 25 {
            score -= 8
            findings.append(NetworkDiagnosticFinding(
                id: "conn.close_wait",
                severity: .warning,
                domain: .connections,
                title: "Elevated CLOSE_WAIT sockets (\(closeWait))",
                detail: "Processes may be leaking sockets that peers have already closed.",
                recommendation: "Check `limen nm --tab processes` to identify offending PIDs."
            ))
        }
        let synSent = snapshot.analytics.stateCounts["SYN_SENT"] ?? 0
        if synSent >= 15 {
            score -= 8
            findings.append(NetworkDiagnosticFinding(
                id: "conn.syn_sent",
                severity: .warning,
                domain: .connections,
                title: "Elevated SYN_SENT connections (\(synSent))",
                detail: "Multiple outbound connections are stalled waiting for handshakes."
            ))
        }

        // 6. Include Wi-Fi findings when Wi-Fi is supported
        if wifiReport.isWiFiSupported {
            for wf in wifiReport.findings {
                findings.append(wf)
                if wf.severity == .critical { score -= 12 }
                else if wf.severity == .warning { score -= 5 }
            }
        }

        return (findings.sorted { $0.severity > $1.severity }, max(0, min(100, score)))
    }
}
