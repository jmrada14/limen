//
//  AgentSandboxTests.swift
//  LimenTests
//
//  Unit tests for AppleContainerService policy presets, mount guardrails (including
//  symlink escape prevention), CLI argument generation, secret redaction, JSON
//  parsing, stats merging, and persistent NDJSON trace ledger behavior.
//

import Foundation
import XCTest
@testable import LimenCore

final class AgentSandboxTests: XCTestCase {
    func testPresetsProduceExpectedIsolationAndDeterministicPolicyHash() {
        let airgapped = AgentSandboxConfig.fromPreset(.airgapped, name: "sbx-air", image: "alpine:latest")
        XCTAssertTrue(airgapped.readOnlyRootFS)
        XCTAssertTrue(airgapped.mounts.isEmpty)
        XCTAssertEqual(airgapped.networkMode, .internalOnly)
        XCTAssertTrue(airgapped.disableDNS)
        XCTAssertEqual(airgapped.dropCapabilities, ["ALL"])
        XCTAssertFalse(airgapped.forwardSSHAgent)
        XCTAssertEqual(airgapped.configSHA256(), airgapped.configSHA256())

        let ro = AgentSandboxConfig.fromPreset(.workspaceRO, name: "sbx-ro", workspacePath: "/tmp/demo-ws")
        XCTAssertTrue(ro.readOnlyRootFS)
        XCTAssertEqual(ro.mounts.count, 1)
        XCTAssertEqual(ro.mounts.first?.containerPath, "/workspace")
        XCTAssertEqual(ro.mounts.first?.readOnly, true)
        XCTAssertEqual(ro.networkMode, .internalOnly)
        XCTAssertTrue(ro.disableDNS)

        let rw = AgentSandboxConfig.fromPreset(.workspaceRW, name: "sbx-rw", workspacePath: "/tmp/demo-ws")
        XCTAssertFalse(rw.readOnlyRootFS)
        XCTAssertEqual(rw.mounts.first?.readOnly, false)
        XCTAssertEqual(rw.networkMode, .defaultVMNet)
        XCTAssertFalse(rw.disableDNS)
        XCTAssertEqual(rw.dropCapabilities, ["CAP_NET_RAW", "CAP_SYS_ADMIN"])

        let custom = AgentSandboxConfig.fromPreset(.custom, name: "sbx-custom")
        XCTAssertEqual(custom.preset, .custom)
        XCTAssertTrue(custom.initProcess)
    }

    func testBuildContainerArgumentsAndSecretRedaction() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("limen-sbx-ws-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        var cfg = AgentSandboxConfig.fromPreset(
            .workspaceRO,
            name: "agent-alpha",
            image: "python:3.12-slim",
            workspacePath: tmpDir.path,
            agentId: "coder-1",
            sessionId: "sess-99",
            purpose: "Audit parser"
        )
        cfg.publishedPorts = [SandboxPortPublish(hostAddress: "127.0.0.1", hostPort: 8080, containerPort: 80, proto: "tcp")]
        cfg.environment = [
            "SAFE_FLAG": "1",
            "OPENAI_API_KEY": "sk-super-secret-value",
        ]

        let args = try AppleContainerService.buildContainerArguments(for: cfg, startImmediately: true)
        XCTAssertEqual(args.first, "run")
        XCTAssertTrue(args.contains("-d"))
        XCTAssertTrue(args.contains("--name"))
        XCTAssertTrue(args.contains("agent-alpha"))
        XCTAssertTrue(args.contains("-c"))
        XCTAssertTrue(args.contains("-m"))
        XCTAssertTrue(args.contains("--init"))
        XCTAssertTrue(args.contains("--read-only"))
        XCTAssertTrue(args.contains("--tmpfs"))
        XCTAssertTrue(args.contains("--network"))
        XCTAssertTrue(args.contains(AppleContainerService.internalNetworkName))
        XCTAssertTrue(args.contains("--no-dns"))
        XCTAssertTrue(args.contains("127.0.0.1:8080:80/tcp"))
        XCTAssertTrue(args.contains("--cap-drop"))
        XCTAssertTrue(args.contains("ALL"))
        XCTAssertTrue(args.contains("com.limen.managed=true"))
        XCTAssertTrue(args.contains("com.limen.agent=coder-1"))
        XCTAssertTrue(args.contains("com.limen.session=sess-99"))
        XCTAssertTrue(args.contains(where: { $0.hasPrefix("type=bind,source=") && $0.hasSuffix(",target=/workspace,readonly") }))

        let preview = AppleContainerService.renderShellPreview(arguments: args)
        XCTAssertTrue(preview.contains("OPENAI_API_KEY=<REDACTED>"))
        XCTAssertFalse(preview.contains("sk-super-secret-value"))
        XCTAssertTrue(preview.contains("SAFE_FLAG=1"))

        // Changing a sensitive env value keeps the redacted policy hash identical.
        var cfgCopy = cfg
        cfgCopy.environment["OPENAI_API_KEY"] = "sk-different-secret"
        XCTAssertEqual(cfg.configSHA256(), cfgCopy.configSHA256())
    }

    func testMountGuardrailsBlockSensitivePathsAndSymlinkEscapes() throws {
        let home = NSHomeDirectory()
        let blocked = [
            "/",
            "/etc",
            "/etc/ssh",
            home,
            (home as NSString).appendingPathComponent(".ssh"),
            (home as NSString).appendingPathComponent("Library/Keychains"),
            (home as NSString).appendingPathComponent(".aws"),
            (home as NSString).appendingPathComponent(".gnupg"),
            (home as NSString).appendingPathComponent(".kube"),
            (home as NSString).appendingPathComponent("Library/Application Support/Limen"),
            "/tmp/bad,comma/path",
        ]
        for path in blocked {
            if case .success(let resolved) = AppleContainerService.validateHostMountPath(path) {
                XCTFail("Expected '\(path)' to be blocked, but resolved to '\(resolved)'.")
            }
        }

        // Verify symlink pointing into ~/.ssh is blocked after resolving symlinks.
        let linkURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("limen-symlink-ssh-\(UUID().uuidString)")
        let sshTarget = (home as NSString).appendingPathComponent(".ssh")
        try FileManager.default.createSymbolicLink(atPath: linkURL.path, withDestinationPath: sshTarget)
        defer { try? FileManager.default.removeItem(at: linkURL) }
        if case .success = AppleContainerService.validateHostMountPath(linkURL.path) {
            XCTFail("Expected symlink to ~/.ssh to be blocked.")
        }

        // Valid workspace folder passes.
        let validDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("limen-valid-ws-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: validDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: validDir) }
        if case .failure(let err) = AppleContainerService.validateHostMountPath(validDir.path) {
            XCTFail("Expected valid temp workspace to be allowed, got error: \(err)")
        }
    }

    func testParseContainersJSONAndMergeStats() throws {
        let containerJSON = """
        [
          {
            "status": "running",
            "networks": [
              {
                "network": "limen-internal",
                "address": "192.168.64.5/24",
                "gateway": "192.168.64.1"
              }
            ],
            "configuration": {
              "id": "agent-sbx-42",
              "readOnly": true,
              "image": { "reference": "alpine:latest" },
              "resources": { "cpus": 2, "memoryInBytes": 1073741824 },
              "mounts": [
                { "source": "/tmp/ws", "destination": "/workspace", "options": ["ro"] }
              ],
              "publishedPorts": [
                { "hostAddress": "127.0.0.1", "hostPort": 8080, "containerPort": 80, "proto": "tcp" }
              ],
              "labels": {
                "com.limen.managed": "true",
                "com.limen.preset": "workspace-ro",
                "com.limen.agent": "reviewer",
                "com.limen.session": "s-42",
                "com.limen.config_sha256": "abcdef123456"
              }
            }
          }
        ]
        """
        let statsJSON = """
        [
          {
            "id": "agent-sbx-42",
            "memoryUsageBytes": 52428800,
            "cpuUsageUsec": 91000,
            "networkRxBytes": 4096,
            "networkTxBytes": 2048,
            "numProcesses": 3
          }
        ]
        """

        let parsed = AppleContainerService.parseContainersJSON(Data(containerJSON.utf8))
        XCTAssertEqual(parsed.count, 1)
        XCTAssertEqual(parsed[0].id, "agent-sbx-42")
        XCTAssertTrue(parsed[0].isRunning)
        XCTAssertTrue(parsed[0].isLimenManaged)
        XCTAssertEqual(parsed[0].ipAddress, "192.168.64.5")
        XCTAssertEqual(parsed[0].networkName, "limen-internal")
        XCTAssertEqual(parsed[0].preset, "workspace-ro")
        XCTAssertEqual(parsed[0].agentId, "reviewer")
        XCTAssertEqual(parsed[0].sessionId, "s-42")
        XCTAssertTrue(parsed[0].readOnlyRootFS)
        XCTAssertEqual(parsed[0].mounts.first, "/tmp/ws -> /workspace (ro)")
        XCTAssertEqual(parsed[0].publishedPorts.first, "127.0.0.1:8080->80/tcp")

        let merged = AppleContainerService.mergeStatsJSON(Data(statsJSON.utf8), into: parsed)
        XCTAssertEqual(merged[0].memoryUsageBytes, 52428800)
        XCTAssertEqual(merged[0].networkRxBytes, 4096)
        XCTAssertEqual(merged[0].numProcesses, 3)
    }

    func testTraceStorePersistenceFilteringAndClear() {
        let traceURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("limen-traces-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: traceURL) }

        let store = AppleContainerTraceStore(fileURL: traceURL)
        store.record(SandboxTraceEvent(sandboxName: "sbx-1", agentId: "a1", eventType: .started, summary: "started sbx-1"))
        store.record(SandboxTraceEvent(sandboxName: "sbx-2", agentId: "a2", eventType: .exec, summary: "exec ls", exitCode: 0, durationMs: 12.5))
        store.record(SandboxTraceEvent(sandboxName: "sbx-1", agentId: "a1", eventType: .exec, summary: "exec id", exitCode: 0, durationMs: 8.2))

        XCTAssertEqual(store.load(limit: 10).count, 3)
        XCTAssertEqual(store.load(sandboxName: "sbx-1", limit: 10).count, 2)
        XCTAssertEqual(store.load(agentId: "a2", limit: 10).count, 1)

        store.clear(sandboxName: "sbx-1")
        let remaining = store.load(limit: 10)
        XCTAssertEqual(remaining.count, 1)
        XCTAssertEqual(remaining.first?.sandboxName, "sbx-2")

        store.clear()
        XCTAssertTrue(store.load(limit: 10).isEmpty)
    }
}
