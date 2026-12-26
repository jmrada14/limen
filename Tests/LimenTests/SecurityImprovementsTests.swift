//
//  SecurityImprovementsTests.swift
//  LimenTests
//
//  Verifies anomaly noise reduction/deduplication/muting, SHA-256 hashing,
//  process ancestry cycle handling, LaunchAgent/Daemon persistence auditing,
//  and known-good baseline drift detection.
//

import Foundation
import XCTest
@testable import LimenCore

final class SecurityImprovementsTests: XCTestCase {

    // MARK: - Helpers

    private func makeProcess(
        pid: Int32,
        parentId: Int32 = 1,
        name: String,
        user: String = "root",
        userId: UInt32 = 0,
        path: String? = nil
    ) -> LimenProcess {
        LimenProcess(
            id: pid,
            parentId: parentId,
            name: name,
            path: path,
            user: user,
            userId: userId,
            status: .running,
            cpuUsage: 0.5,
            memoryBytes: 1024 * 1024,
            memoryPercent: 0.1,
            threadCount: 1,
            startTime: Date(timeIntervalSince1970: 1_700_000_000),
            command: path ?? name
        )
    }

    private func makePort(
        number: UInt16,
        proto: LimenPort.PortProtocol = .tcp,
        address: String = "0.0.0.0",
        pid: Int32? = 5000,
        processName: String? = "customsvc"
    ) -> LimenPort {
        LimenPort(
            number: number,
            protocol: proto,
            state: .listening,
            address: address,
            pid: pid,
            processName: processName
        )
    }

    // MARK: - Anomaly Signal Quality, Deduplication & Muting

    func testForeignUIDProcessWithoutPathIsNotFlaggedWhenUnprivileged() {
        #if os(macOS) || os(Linux)
        guard geteuid() != 0 else { return }
        #endif

        var config = AnomalyDetectionConfig()
        config.minSamplesForBaseline = 100
        let service = AnomalyDetectionService(config: config)

        let foreignDaemon = makeProcess(
            pid: 99_991,
            parentId: 1,
            name: "mysteryd",
            user: "root",
            userId: 0,
            path: nil
        )

        let anomalies = service.analyze(
            processes: [foreignDaemon],
            connections: [],
            ports: [],
            networkStats: nil
        )

        let noPathFlags = anomalies.filter {
            $0.type == .unusualProcess && $0.description.contains("no executable path")
        }
        XCTAssertTrue(noPathFlags.isEmpty, "Unprivileged foreign-UID process with nil path should not trigger false positive.")
    }

    func testDualStackListeningPortsEmitSingleAnomaly() {
        var config = AnomalyDetectionConfig()
        config.minSamplesForBaseline = 1
        config.alertOnNewListeningPorts = true
        let service = AnomalyDetectionService(config: config)

        let v4 = makePort(number: 8443, proto: .tcp, address: "0.0.0.0", pid: 4242, processName: "myserver")
        let v6 = makePort(number: 8443, proto: .tcp, address: "::", pid: 4242, processName: "myserver")

        let anomalies = service.analyze(
            processes: [],
            connections: [],
            ports: [v4, v6],
            networkStats: nil
        )

        let newPortAnomalies = anomalies.filter { $0.type == .newListeningPort && $0.relatedPort == 8443 }
        XCTAssertEqual(newPortAnomalies.count, 1, "Dual-stack IPv4+IPv6 sockets should deduplicate to one anomaly.")
    }

    func testAnomalyHistoryDeduplicatesAndIncrementsOccurrenceCount() {
        var config = AnomalyDetectionConfig()
        config.minSamplesForBaseline = 1
        config.suspiciousPorts = [4444]
        let service = AnomalyDetectionService(config: config)

        let suspicious = makePort(number: 4444, proto: .tcp, address: "0.0.0.0", pid: 7001, processName: "listener")

        let tick1 = service.analyze(processes: [], connections: [], ports: [suspicious], networkStats: nil)
        let firstSeen1 = tick1.first(where: { $0.type == .unusualPortActivity && $0.relatedPort == 4444 })?.firstSeen
        XCTAssertNotNil(firstSeen1)

        let tick2 = service.analyze(processes: [], connections: [], ports: [suspicious], networkStats: nil)
        let tick3 = service.analyze(processes: [], connections: [], ports: [suspicious], networkStats: nil)

        let history = service.getAnomalyHistory().filter { $0.type == .unusualPortActivity && $0.relatedPort == 4444 }
        XCTAssertEqual(history.count, 1, "History should contain a single deduplicated entry across repeated ticks.")
        XCTAssertEqual(history.first?.occurrenceCount, 3)
        XCTAssertEqual(history.first?.firstSeen, firstSeen1)
        XCTAssertEqual(tick2.first(where: { $0.type == .unusualPortActivity })?.occurrenceCount, 2)
        XCTAssertEqual(tick3.first(where: { $0.type == .unusualPortActivity })?.occurrenceCount, 3)
    }

    func testRuleMutingSurvivesPIDChangeAndCanBeUnmuted() {
        var config = AnomalyDetectionConfig()
        config.minSamplesForBaseline = 1
        config.alertOnNewListeningPorts = false
        config.suspiciousPorts = [31337]
        let service = AnomalyDetectionService(config: config)

        let p1 = makePort(number: 31337, proto: .tcp, address: "0.0.0.0", pid: 1001, processName: "demoapp")
        let initial = service.analyze(processes: [], connections: [], ports: [p1], networkStats: nil)
        guard let target = initial.first(where: { $0.type == .unusualPortActivity }) else {
            return XCTFail("Expected suspicious port anomaly")
        }

        service.muteRule(target.ruleMuteKey)
        XCTAssertTrue(service.getActiveAnomalies().isEmpty)

        // Same port/process with a brand new PID should remain muted
        let p2 = makePort(number: 31337, proto: .tcp, address: "0.0.0.0", pid: 2002, processName: "demoapp")
        let mutedResult = service.analyze(processes: [], connections: [], ports: [p2], networkStats: nil)
        XCTAssertTrue(mutedResult.filter { $0.type == .unusualPortActivity }.isEmpty)

        // Unmuting restores detection
        service.unmuteRule(target.ruleMuteKey)
        let restored = service.analyze(processes: [], connections: [], ports: [p2], networkStats: nil)
        XCTAssertEqual(restored.filter { $0.type == .unusualPortActivity }.count, 1)
    }

    // MARK: - SHA-256, Ancestry, Hardening, Persistence & Baseline Drift

    func testSHA256MatchesNISTVectorForDataAndFile() throws {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        XCTAssertEqual(HostSecurityAuditor.sha256Hex(data: Data("abc".utf8)), expected)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("limen-sha-test-\(UUID().uuidString).bin")
        defer { try? FileManager.default.removeItem(at: tempURL) }
        try Data("abc".utf8).write(to: tempURL)

        XCTAssertEqual(HostSecurityAuditor.sha256Hex(forFileAtPath: tempURL.path), expected)
    }

    func testProcessAncestryOrdersRootToLeafAndHandlesCycles() {
        let procs = [
            makeProcess(pid: 1, parentId: 0, name: "launchd", path: "/sbin/launchd"),
            makeProcess(pid: 100, parentId: 1, name: "zsh", user: "dev", userId: 501, path: "/bin/zsh"),
            makeProcess(pid: 250, parentId: 100, name: "python3", user: "dev", userId: 501, path: "/usr/bin/python3"),
        ]

        let chain = HostSecurityAuditor.processAncestry(for: 250, in: procs)
        XCTAssertEqual(chain.map(\.pid), [1, 100, 250])
        XCTAssertEqual(chain.map(\.name), ["launchd", "zsh", "python3"])

        let cyclic = [
            makeProcess(pid: 10, parentId: 20, name: "a"),
            makeProcess(pid: 20, parentId: 10, name: "b"),
        ]
        let cyclicChain = HostSecurityAuditor.processAncestry(for: 10, in: cyclic)
        XCTAssertEqual(cyclicChain.count, 2, "Cycle guard must terminate cleanly.")
    }

    func testPersistenceAuditClassifiesHighRiskFixtures() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("limen-persist-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let missingPlist: [String: Any] = [
            "Label": "com.test.missing",
            "ProgramArguments": ["/nonexistent/path/ghost-binary"],
            "RunAtLoad": true,
        ]
        let missingURL = tempDir.appendingPathComponent("com.test.missing.plist")
        try PropertyListSerialization.data(fromPropertyList: missingPlist, format: .xml, options: 0)
            .write(to: missingURL)

        let inlinePlist: [String: Any] = [
            "Label": "com.test.inline",
            "ProgramArguments": ["/bin/bash", "-c", "echo hi"],
            "RunAtLoad": true,
        ]
        let inlineURL = tempDir.appendingPathComponent("com.test.inline.plist")
        try PropertyListSerialization.data(fromPropertyList: inlinePlist, format: .xml, options: 0)
            .write(to: inlineURL)

        let tmpExecPlist: [String: Any] = [
            "Label": "com.test.tmp",
            "Program": "/tmp/backdoor.sh",
            "RunAtLoad": true,
        ]
        let tmpURL = tempDir.appendingPathComponent("com.test.tmp.plist")
        try PropertyListSerialization.data(fromPropertyList: tmpExecPlist, format: .xml, options: 0)
            .write(to: tmpURL)

        let items = HostSecurityAuditor.auditPersistence(searchDirectories: [(.userAgent, tempDir.path)])
        XCTAssertEqual(items.count, 3)
        XCTAssertTrue(items.allSatisfy { $0.riskLevel == .highRisk })
    }

    func testHardeningAuditCompletesWithinBounds() {
        let report = HostSecurityAuditor.auditHardening(listeningPorts: [])
        XCTAssertFalse(report.checks.isEmpty)
        XCTAssertGreaterThanOrEqual(report.score, 0)
        XCTAssertLessThanOrEqual(report.score, 100)
    }

    func testBaselineDriftDetectsNewLANPortAndModifiedPersistenceHash() {
        let trust = BinaryTrustInfo(
            status: .developerSigned,
            signingIdentifier: "com.example.agent",
            teamIdentifier: "TEAM123",
            isHardenedRuntime: true,
            summary: "Developer Signed"
        )
        let originalItem = PersistenceItem(
            id: "/Users/dev/Library/LaunchAgents/com.example.agent.plist",
            label: "com.example.agent",
            scope: .userAgent,
            plistPath: "/Users/dev/Library/LaunchAgents/com.example.agent.plist",
            executablePath: "/Applications/Example.app/Contents/MacOS/Example",
            programArguments: ["/Applications/Example.app/Contents/MacOS/Example"],
            runAtLoad: true,
            keepAlive: false,
            executableExists: true,
            trustInfo: trust,
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            riskLevel: .trusted,
            riskReasons: []
        )

        let basePort = DetailedPort(port: makePort(number: 8080, address: "0.0.0.0", pid: 10, processName: "websvc"), process: nil, siblingPorts: [])
        let baseline = HostSecurityAuditor.buildBaseline(
            detailedPorts: [basePort],
            persistenceItems: [originalItem]
        )

        let newPort = DetailedPort(port: makePort(number: 9090, address: "*", pid: 11, processName: "rogue"), process: nil, siblingPorts: [])
        let modifiedItem = PersistenceItem(
            id: originalItem.id,
            label: originalItem.label,
            scope: originalItem.scope,
            plistPath: originalItem.plistPath,
            executablePath: originalItem.executablePath,
            programArguments: originalItem.programArguments,
            runAtLoad: true,
            keepAlive: false,
            executableExists: true,
            trustInfo: trust,
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            riskLevel: .trusted,
            riskReasons: []
        )

        let drifts = HostSecurityAuditor.evaluateDrift(
            baseline: baseline,
            detailedPorts: [basePort, newPort],
            connections: [],
            processes: [],
            persistenceItems: [modifiedItem]
        )

        XCTAssertTrue(drifts.contains(where: { $0.kind == .newLANPort && $0.relatedPort == 9090 }))
        XCTAssertTrue(drifts.contains(where: { $0.kind == .newOrModifiedPersistence && $0.title.contains("com.example.agent") }))
    }

    func testSummarizePersistenceConfigRedactsSecretsAndExtractsTriggers() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("limen-persist-summary-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }

        let plistURL = dir.appendingPathComponent("com.test.agent.plist")
        let plistDict: [String: Any] = [
            "Label": "com.test.agent",
            "StartInterval": 300,
            "WatchPaths": ["/tmp/drop"],
            "EnvironmentVariables": [
                "API_TOKEN": "super-secret-value-123",
                "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
                "LOG_LEVEL": "info",
            ],
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
        try plistData.write(to: plistURL)

        let plistSummary = HostSecurityAuditor.summarizePersistenceConfig(atPath: plistURL.path, scope: .userAgent)
        XCTAssertTrue(plistSummary.contains("StartInterval=300s"))
        XCTAssertTrue(plistSummary.contains("WatchPaths=[/tmp/drop]"))
        XCTAssertTrue(plistSummary.contains("API_TOKEN=<REDACTED>"))
        XCTAssertFalse(plistSummary.contains("super-secret-value-123"))
        XCTAssertTrue(plistSummary.contains("DYLD_INSERT_LIBRARIES=/tmp/evil.dylib"))

        let zshURL = dir.appendingPathComponent(".zshrc")
        try Data("# comment\nexport PATH=\"$HOME/.local/bin:$PATH\"\nexport OPENAI_API_KEY=sk-live-999999\n".utf8).write(to: zshURL)
        let shellSummary = HostSecurityAuditor.summarizePersistenceConfig(atPath: zshURL.path, scope: .shellProfile)
        XCTAssertTrue(shellSummary.contains("export OPENAI_API_KEY=<REDACTED>"))
        XCTAssertFalse(shellSummary.contains("sk-live-999999"))

        let sshURL = dir.appendingPathComponent("authorized_keys")
        try Data("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialForUnitTest laptop@mac\n".utf8).write(to: sshURL)
        let sshSummary = HostSecurityAuditor.summarizePersistenceConfig(atPath: sshURL.path, scope: .sshKeys)
        XCTAssertTrue(sshSummary.contains("1 authorized key(s): ssh-ed25519(laptop@mac)"))
        XCTAssertFalse(sshSummary.contains("AAAAC3NzaC1lZDI1NTE5"))
    }
}
