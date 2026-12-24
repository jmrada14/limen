//
//  SafetyAndAnomalyTests.swift
//  LimenTests
//

import Foundation
import XCTest
@testable import LimenCore

final class SafetyAndAnomalyTests: XCTestCase {
    func testProcessAndPortSafetyClassifications() {
        XCTAssertEqual(ProcessSafety.classify(name: "launchd", pid: 1, userId: 0), .critical)
        XCTAssertEqual(ProcessSafety.classify(name: "systemd", pid: 1, userId: 0), .critical)
        XCTAssertEqual(ProcessSafety.classify(name: "sshd", pid: 500, userId: 0), .system)
        XCTAssertEqual(ProcessSafety.classify(name: "Visual Studio Code", pid: 800, userId: 501), .important)
        XCTAssertEqual(ProcessSafety.classify(name: "my-worker", pid: 900, userId: 501), .normal)
        XCTAssertEqual(ProcessSafety.classify(name: "CrashHelper", pid: 901, userId: 501), .background)

        XCTAssertEqual(PortSafety.classify(port: 22, processName: "sshd", processPid: 500, processUserId: 0), .critical)
        XCTAssertEqual(PortSafety.classify(port: 53, processName: "systemd-resolved", processPid: 300, processUserId: 992), .critical)
        XCTAssertEqual(PortSafety.classify(port: 443, processName: "nginx", processPid: 600, processUserId: 0), .system)
        XCTAssertEqual(PortSafety.classify(port: 3000, processName: "node", processPid: 700, processUserId: 501), .important)
        XCTAssertEqual(PortSafety.classify(port: 4567, processName: "python3", processPid: 701, processUserId: 501), .normal)
        XCTAssertEqual(PortSafety.classify(port: 55000, processName: "python3", processPid: 702, processUserId: 501), .ephemeral)
    }

    func testInstantStatelessAnomaliesTriggerOnSampleOne() {
        let service = AnomalyDetectionService(config: AnomalyDetectionConfig())

        let zombie = LimenProcess(id: 123, name: "deadproc", user: "user", userId: 1000, status: .zombie)
        let tmpRoot = LimenProcess(id: 124, name: "mystery", path: "/tmp/mystery", user: "root", userId: 0, status: .running)
        let suspiciousConn = NetworkConnection(
            protocol: .tcp,
            localAddress: "127.0.0.1",
            localPort: 50000,
            remoteAddress: "10.0.0.5",
            remotePort: 4444,
            state: .established,
            pid: 124,
            processName: "mystery"
        )
        let privilegedPort = LimenPort(
            number: 808,
            protocol: .tcp,
            state: .listening,
            address: "0.0.0.0",
            pid: 124,
            processName: "mystery"
        )

        let anomalies = service.analyze(
            processes: [zombie, tmpRoot],
            connections: [suspiciousConn],
            ports: [privilegedPort],
            networkStats: NetworkStats(totalBytesIn: 100, totalBytesOut: 100, activeConnections: 1)
        )

        let types = Set(anomalies.map(\.type))
        XCTAssertTrue(types.contains(.zombieProcess))
        XCTAssertTrue(types.contains(.unusualProcess))
        XCTAssertTrue(types.contains(.suspiciousPort))
        XCTAssertTrue(types.contains(.privilegedPort))
        // Baseline-only checks should NOT fire on sample 1.
        XCTAssertFalse(types.contains(.cpuSpike))
        XCTAssertFalse(types.contains(.newListeningPort))
    }

    func testBaselineSpikeTriggersAfterMinSamples() {
        var config = AnomalyDetectionConfig()
        config.minSamplesForBaseline = 3
        let service = AnomalyDetectionService(config: config)

        for _ in 0..<3 {
            let proc = LimenProcess(id: 500, name: "worker", path: "/usr/bin/worker", user: "dev", userId: 1000, cpuUsage: 5.0, memoryPercent: 2.0)
            _ = service.analyze(processes: [proc], connections: [], ports: [], networkStats: nil)
        }

        let spiked = LimenProcess(id: 500, name: "worker", path: "/usr/bin/worker", user: "dev", userId: 1000, cpuUsage: 98.0, memoryPercent: 2.0)
        let anomalies = service.analyze(processes: [spiked], connections: [], ports: [], networkStats: nil)
        XCTAssertTrue(anomalies.contains { $0.type == .cpuSpike && $0.relatedPid == 500 })
    }

    func testCloseSelectedPortsDeduplicatesByPID() async {
        let mockPorts = MockPortProvider()
        let core = LimenCore(portProvider: mockPorts)

        let sharedPortA = LimenPort(number: 3001, protocol: .tcp, state: .listening, pid: 4242, processName: "devserver")
        let sharedPortB = LimenPort(number: 3002, protocol: .tcp, state: .listening, pid: 4242, processName: "devserver")
        let criticalPort = LimenPort(number: 22, protocol: .tcp, state: .listening, pid: 100, processName: "sshd")

        let result = await core.closeSelectedPorts([sharedPortA, sharedPortB, criticalPort], forceQuit: false)
        XCTAssertEqual(result.succeeded, 2)
        XCTAssertEqual(result.skippedCritical, 1)
        XCTAssertEqual(result.failed, 0)
        // Only one close signal should be dispatched for PID 4242.
        let calls = await mockPorts.executedCloses
        XCTAssertEqual(calls.count, 1)
    }

    func testFormatHelpersProduceCleanStrings() {
        XCTAssertEqual(LimenCore.formatBytes(512), "512 B")
        XCTAssertEqual(LimenCore.formatBytes(2048), "2.0 KB")
        XCTAssertEqual(LimenCore.formatBytesPerSecond(1536), "1.5 KB/s")
        XCTAssertEqual(LimenCore.formatPercent(12.34), "12.3%")
    }
}

private actor MockPortProvider: PortProviding {
    var executedCloses: [(UInt16, LimenPort.PortProtocol, Bool)] = []

    func listPorts() async throws -> [LimenPort] { [] }
    func listListeningPorts() async throws -> [LimenPort] { [] }
    func getPorts(forPid pid: Int32) async throws -> [LimenPort] { [] }
    func isPortInUse(port: UInt16, protocol: LimenPort.PortProtocol) async throws -> Bool { false }
    func getPortInfo(port: UInt16, protocol: LimenPort.PortProtocol) async throws -> LimenPort? { nil }
    func getSummary() async throws -> PortSummary { PortSummary() }
    func findProcess(usingPort port: UInt16, protocol: LimenPort.PortProtocol) async throws -> (pid: Int32, name: String)? { nil }
    func closePort(port: UInt16, protocol: LimenPort.PortProtocol, force: Bool) async -> PortCloseResult { .success }
    func validateClosePort(port: UInt16, protocol: LimenPort.PortProtocol, force: Bool) async -> PortCloseResult { .success }

    func executeConfirmedClose(port: UInt16, protocol proto: LimenPort.PortProtocol, forceQuit: Bool) async -> PortCloseResult {
        executedCloses.append((port, proto, forceQuit))
        return .success
    }

    func getClosablePorts() async throws -> [LimenPort] { [] }
    func closeAllNonCritical(forceQuit: Bool) async -> BulkCloseResult { BulkCloseResult(results: []) }
}
