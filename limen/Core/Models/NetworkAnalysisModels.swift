//
//  NetworkAnalysisModels.swift
//  limen
//
//  Models for network diagnostics, latency probing, route configuration,
//  throughput tracking, and connection analytics.
//

import Foundation

public enum DiagnosticSeverity: String, Sendable, Codable, Comparable {
    case info = "Info"
    case ok = "OK"
    case warning = "Warning"
    case critical = "Critical"

    public static func < (lhs: DiagnosticSeverity, rhs: DiagnosticSeverity) -> Bool {
        let order: [DiagnosticSeverity] = [.info, .ok, .warning, .critical]
        guard let l = order.firstIndex(of: lhs), let r = order.firstIndex(of: rhs) else {
            return false
        }
        return l < r
    }
}

public enum NetworkDiagnosticDomain: String, Sendable, Codable {
    case interface = "Interface"
    case wifi = "Wi-Fi"
    case routing = "Routing"
    case dns = "DNS"
    case latency = "Latency"
    case connections = "Connections"
}

public struct NetworkDiagnosticFinding: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let severity: DiagnosticSeverity
    public let domain: NetworkDiagnosticDomain
    public let title: String
    public let detail: String
    public let recommendation: String?

    public init(
        id: String,
        severity: DiagnosticSeverity,
        domain: NetworkDiagnosticDomain,
        title: String,
        detail: String,
        recommendation: String? = nil
    ) {
        self.id = id
        self.severity = severity
        self.domain = domain
        self.title = title
        self.detail = detail
        self.recommendation = recommendation
    }
}

public struct RouteConfiguration: Hashable, Sendable, Codable {
    public let defaultInterface: String?
    public let defaultGateway: String?
    public let dnsServers: [String]
    public let searchDomains: [String]

    public init(
        defaultInterface: String? = nil,
        defaultGateway: String? = nil,
        dnsServers: [String] = [],
        searchDomains: [String] = []
    ) {
        self.defaultInterface = defaultInterface
        self.defaultGateway = defaultGateway
        self.dnsServers = dnsServers
        self.searchDomains = searchDomains
    }
}

public enum ProbeMethod: String, Sendable, Codable {
    case icmp = "ICMP"
    case tcp = "TCP"
    case dns = "DNS"
}

public struct ProbeSample: Hashable, Sendable, Codable {
    public let sequence: Int
    public let rttMs: Double?
    public let succeeded: Bool
    public let error: String?

    nonisolated public init(sequence: Int, rttMs: Double? = nil, succeeded: Bool, error: String? = nil) {
        self.sequence = sequence
        self.rttMs = rttMs
        self.succeeded = succeeded
        self.error = error
    }
}

public struct LatencyProbeResult: Hashable, Sendable, Codable {
    public let target: String
    public let resolvedAddress: String?
    public let port: UInt16?
    public let method: ProbeMethod
    public let samples: [ProbeSample]
    public let transmitted: Int
    public let received: Int
    public let packetLossPercent: Double
    public let minMs: Double?
    public let avgMs: Double?
    public let p95Ms: Double?
    public let maxMs: Double?
    public let jitterMs: Double?

    nonisolated public init(
        target: String,
        resolvedAddress: String? = nil,
        port: UInt16? = nil,
        method: ProbeMethod,
        samples: [ProbeSample],
        transmitted: Int,
        received: Int,
        packetLossPercent: Double,
        minMs: Double? = nil,
        avgMs: Double? = nil,
        p95Ms: Double? = nil,
        maxMs: Double? = nil,
        jitterMs: Double? = nil
    ) {
        self.target = target
        self.resolvedAddress = resolvedAddress
        self.port = port
        self.method = method
        self.samples = samples
        self.transmitted = transmitted
        self.received = received
        self.packetLossPercent = packetLossPercent
        self.minMs = minMs
        self.avgMs = avgMs
        self.p95Ms = p95Ms
        self.maxMs = maxMs
        self.jitterMs = jitterMs
    }
}

public struct InterfaceThroughput: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let interface: NetworkInterface
    public let rxBytesPerSecond: Double
    public let txBytesPerSecond: Double
    public let rxPacketsPerSecond: Double
    public let txPacketsPerSecond: Double
    public let errorDelta: UInt64
    public let dropDelta: UInt64

    public init(
        interface: NetworkInterface,
        rxBytesPerSecond: Double = 0,
        txBytesPerSecond: Double = 0,
        rxPacketsPerSecond: Double = 0,
        txPacketsPerSecond: Double = 0,
        errorDelta: UInt64 = 0,
        dropDelta: UInt64 = 0
    ) {
        self.id = interface.name
        self.interface = interface
        self.rxBytesPerSecond = rxBytesPerSecond
        self.txBytesPerSecond = txBytesPerSecond
        self.rxPacketsPerSecond = rxPacketsPerSecond
        self.txPacketsPerSecond = txPacketsPerSecond
        self.errorDelta = errorDelta
        self.dropDelta = dropDelta
    }
}

public struct ProcessNetworkSummary: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let pid: Int32?
    public let processName: String
    public let totalConnections: Int
    public let establishedCount: Int
    public let listeningCount: Int
    public let closeWaitCount: Int
    public let uniqueRemoteHosts: Int
    public let sampleRemoteAddresses: [String]

    public init(
        id: String,
        pid: Int32?,
        processName: String,
        totalConnections: Int,
        establishedCount: Int,
        listeningCount: Int,
        closeWaitCount: Int,
        uniqueRemoteHosts: Int,
        sampleRemoteAddresses: [String]
    ) {
        self.id = id
        self.pid = pid
        self.processName = processName
        self.totalConnections = totalConnections
        self.establishedCount = establishedCount
        self.listeningCount = listeningCount
        self.closeWaitCount = closeWaitCount
        self.uniqueRemoteHosts = uniqueRemoteHosts
        self.sampleRemoteAddresses = sampleRemoteAddresses
    }
}

public struct RemoteHostSummary: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let address: String
    public let hostname: String?
    public let connectionCount: Int
    public let establishedCount: Int
    public let processes: [String]
    public let remotePorts: [UInt16]

    public init(
        address: String,
        hostname: String? = nil,
        connectionCount: Int,
        establishedCount: Int,
        processes: [String],
        remotePorts: [UInt16]
    ) {
        self.id = address
        self.address = address
        self.hostname = hostname
        self.connectionCount = connectionCount
        self.establishedCount = establishedCount
        self.processes = processes
        self.remotePorts = remotePorts
    }
}

public struct ConnectionAnalytics: Sendable, Codable {
    public let totalConnections: Int
    public let stateCounts: [String: Int]
    public let protocolCounts: [String: Int]
    public let topProcesses: [ProcessNetworkSummary]
    public let topRemoteHosts: [RemoteHostSummary]

    public init(
        totalConnections: Int,
        stateCounts: [String: Int],
        protocolCounts: [String: Int],
        topProcesses: [ProcessNetworkSummary],
        topRemoteHosts: [RemoteHostSummary]
    ) {
        self.totalConnections = totalConnections
        self.stateCounts = stateCounts
        self.protocolCounts = protocolCounts
        self.topProcesses = topProcesses
        self.topRemoteHosts = topRemoteHosts
    }
}

public struct NetworkMonitorSnapshot: Sendable, Codable {
    public let timestamp: Date
    public let route: RouteConfiguration
    public let interfaces: [InterfaceThroughput]
    public let connections: [NetworkConnection]
    public let analytics: ConnectionAnalytics
    public let wifi: WiFiInterfaceSnapshot?
    public let externalRxBytesPerSecond: Double
    public let externalTxBytesPerSecond: Double
    public let loopbackRxBytesPerSecond: Double
    public let loopbackTxBytesPerSecond: Double
    public let totalBytesIn: UInt64
    public let totalBytesOut: UInt64
    public let rxHistory: [Double]
    public let txHistory: [Double]

    public init(
        timestamp: Date = Date(),
        route: RouteConfiguration,
        interfaces: [InterfaceThroughput],
        connections: [NetworkConnection],
        analytics: ConnectionAnalytics,
        wifi: WiFiInterfaceSnapshot? = nil,
        externalRxBytesPerSecond: Double = 0,
        externalTxBytesPerSecond: Double = 0,
        loopbackRxBytesPerSecond: Double = 0,
        loopbackTxBytesPerSecond: Double = 0,
        totalBytesIn: UInt64 = 0,
        totalBytesOut: UInt64 = 0,
        rxHistory: [Double] = [],
        txHistory: [Double] = []
    ) {
        self.timestamp = timestamp
        self.route = route
        self.interfaces = interfaces
        self.connections = connections
        self.analytics = analytics
        self.wifi = wifi
        self.externalRxBytesPerSecond = externalRxBytesPerSecond
        self.externalTxBytesPerSecond = externalTxBytesPerSecond
        self.loopbackRxBytesPerSecond = loopbackRxBytesPerSecond
        self.loopbackTxBytesPerSecond = loopbackTxBytesPerSecond
        self.totalBytesIn = totalBytesIn
        self.totalBytesOut = totalBytesOut
        self.rxHistory = rxHistory
        self.txHistory = txHistory
    }
}

public struct NetworkAnalysisReport: Sendable, Codable {
    public let timestamp: Date
    public let healthScore: Int
    public let status: String
    public let route: RouteConfiguration
    public let interfaces: [InterfaceThroughput]
    public let wifiReport: WiFiAnalysisReport?
    public let gatewayProbe: LatencyProbeResult?
    public let dnsServerProbe: LatencyProbeResult?
    public let dnsLookupHost: String
    public let dnsLookupMs: Double?
    public let dnsResolvedAddress: String?
    public let internetProbe: LatencyProbeResult?
    public let analytics: ConnectionAnalytics
    public let findings: [NetworkDiagnosticFinding]

    public init(
        timestamp: Date = Date(),
        healthScore: Int,
        status: String,
        route: RouteConfiguration,
        interfaces: [InterfaceThroughput],
        wifiReport: WiFiAnalysisReport? = nil,
        gatewayProbe: LatencyProbeResult? = nil,
        dnsServerProbe: LatencyProbeResult? = nil,
        dnsLookupHost: String,
        dnsLookupMs: Double? = nil,
        dnsResolvedAddress: String? = nil,
        internetProbe: LatencyProbeResult? = nil,
        analytics: ConnectionAnalytics,
        findings: [NetworkDiagnosticFinding]
    ) {
        self.timestamp = timestamp
        self.healthScore = healthScore
        self.status = status
        self.route = route
        self.interfaces = interfaces
        self.wifiReport = wifiReport
        self.gatewayProbe = gatewayProbe
        self.dnsServerProbe = dnsServerProbe
        self.dnsLookupHost = dnsLookupHost
        self.dnsLookupMs = dnsLookupMs
        self.dnsResolvedAddress = dnsResolvedAddress
        self.internetProbe = internetProbe
        self.analytics = analytics
        self.findings = findings
    }
}
