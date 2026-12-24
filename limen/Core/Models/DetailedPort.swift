//
//  DetailedPort.swift
//  limen
//
//  Enriched port model combining socket state with owning process metadata,
//  safety classification, and sibling ports sharing the same PID.
//

import Foundation

/// Detailed view of a port enriched with its owning process and safety info.
public struct DetailedPort: Identifiable, Hashable, Sendable, Codable {
    public let port: Port
    public let process: Process?
    public let safetyLevel: PortSafetyLevel
    public let siblingPorts: [UInt16]

    public var id: String {
        "\(port.number)-\(port.protocol.rawValue)-\(port.pid ?? -1)-\(port.address)"
    }

    public init(
        port: Port,
        process: Process? = nil,
        safetyLevel: PortSafetyLevel? = nil,
        siblingPorts: [UInt16] = []
    ) {
        self.port = port
        self.process = process
        self.safetyLevel = safetyLevel ?? PortSafety.classify(
            port: port.number,
            processName: process?.name ?? port.processName,
            processPid: port.pid,
            processUserId: process?.userId ?? port.userId
        )
        self.siblingPorts = siblingPorts
    }

    // MARK: - Convenience Accessors

    public var number: UInt16 { port.number }
    public var proto: Port.PortProtocol { port.protocol }
    public var state: Port.PortState { port.state }
    public var address: String { port.address }
    public var pid: Int32? { port.pid }
    public var processName: String? { process?.name ?? port.processName }
    public var user: String? {
        if let user = process?.user, !user.isEmpty {
            return user
        }
        return port.userId.map { String($0) }
    }
    public var cpuUsage: Double { process?.cpuUsage ?? 0 }
    public var memoryBytes: UInt64 { process?.memoryBytes ?? 0 }
    public var memoryPercent: Double { process?.memoryPercent ?? 0 }
    public var command: String? { process?.command }
    public var path: String? { process?.path }
    public var connectionCount: Int { port.connectionCount }
    public var serviceName: String? { port.serviceName }
    public var canBeClosed: Bool { safetyLevel != .critical }
}
