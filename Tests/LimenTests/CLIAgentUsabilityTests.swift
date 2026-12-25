//
//  CLIAgentUsabilityTests.swift
//  LimenTests
//
//  Tests categorized root/subcommand help screens, compact JSON output,
//  machine-readable capabilities manifest, and agent-friendly CLI parsing.
//

import Foundation
import XCTest
@testable import LimenCLICore
@testable import LimenCore

final class CLIAgentUsabilityTests: XCTestCase {
    func testRootAndSubcommandHelpMessagesRenderGroupsAndExamples() {
        let rootHelp = LimenRootCommand.helpMessage()
        let rootUpper = rootHelp.uppercased()
        XCTAssertTrue(rootUpper.contains("OVERVIEW & AGENT DISCOVERY"))
        XCTAssertTrue(rootUpper.contains("HOST & ACTIVE DEFENSE"))
        XCTAssertTrue(rootUpper.contains("AGENT SANDBOXES (APPLE CONTAINER)"))
        XCTAssertTrue(rootUpper.contains("NETWORK, WI-FI & PACKET ANALYSIS"))
        XCTAssertTrue(rootUpper.contains("PORTS & PROCESS CONTROL"))
        XCTAssertTrue(rootUpper.contains("SHELL INTEGRATION"))
        XCTAssertTrue(rootHelp.contains("QUICK EXAMPLES:"))
        XCTAssertTrue(rootHelp.contains("security"))
        XCTAssertTrue(rootHelp.contains("defense"))
        XCTAssertTrue(rootHelp.contains("capabilities"))

        for helpText in [
            SecurityCommand.helpMessage(),
            DefenseCommand.helpMessage(),
            SandboxCommand.helpMessage(),
            PacketCommand.helpMessage(),
            PortsCommand.helpMessage(),
            CapabilitiesCommand.helpMessage(),
        ] {
            XCTAssertFalse(helpText.isEmpty)
            XCTAssertTrue(helpText.contains("EXAMPLES:"), "Expected EXAMPLES block in help output.")
        }
    }

    func testCompactAndPrettyJSONOutput() throws {
        struct Sample: Encodable {
            let b: Int
            let a: String
        }
        let compact = try JSONOutput.encode(Sample(b: 2, a: "ok"), compact: true)
        XCTAssertFalse(compact.contains("\n"))
        XCTAssertEqual(compact, "{\"a\":\"ok\",\"b\":2}")

        let pretty = try JSONOutput.encode(Sample(b: 2, a: "ok"), compact: false)
        XCTAssertTrue(pretty.contains("\n"))
        XCTAssertTrue(pretty.contains("\"a\" : \"ok\""))
    }

    func testCapabilitiesManifestCompleteness() throws {
        let manifest = CapabilitiesCommand.buildManifest()
        XCTAssertEqual(manifest.version, "1.5.0")
        XCTAssertFalse(manifest.agentRules.isEmpty)
        XCTAssertNotNil(manifest.exitCodes["0"])
        XCTAssertNotNil(manifest.exitCodes["2"])
        XCTAssertTrue(manifest.displayFilterFields.contains("tls.handshake.ja3"))

        let names = Set(manifest.commands.map(\.name))
        for expected in ["status", "anomalies", "capabilities", "security", "defense", "sandbox", "ports", "ps", "net", "wifi", "pkt", "nm", "kp", "pk"] {
            XCTAssertTrue(names.contains(expected), "Missing command family '\(expected)' in manifest.")
        }

        let encoded = try JSONOutput.encode(manifest, compact: true)
        XCTAssertFalse(encoded.isEmpty)
    }

    func testCLIArgumentParsingForAgentCommands() throws {
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["status", "--json", "--compact", "--top", "5"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["ports", "list", "--lan-only", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["security", "hardening", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["security", "persistence", "--flagged-only", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["security", "baseline", "check", "--fail-on-drift", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["defense", "block-ip", "198.51.100.25", "--dry-run", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["defense", "shield-port", "8080", "--proto", "tcp", "--dry-run", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "presets", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "start", "sbx-1", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "run", "--preset", "airgapped", "--ttl", "30m", "--block-lan", "--egress", "https-only", "--dns-domain", "local.dev", "--dry-run", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "init", "--preset", "workspace-ro", "--ttl", "45m", "--block-lan", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "validate", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "up", "--dry-run", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "down", "--name", "sbx-1", "-y", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "reap", "--dry-run", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "diff", "sbx-1", "--path", "/workspace", "--baseline", ".", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "logs", "sbx-1", "-n", "50", "--grep", "warn", "--follow-seconds", "2", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "network", "list", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "network", "create", "agent-net", "--internal", "--subnet", "10.88.0.0/24", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "net-policy", "show", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "net-policy", "set", "sbx-1", "--mode", "allowlist", "--block-lan", "--allow", "api.github.com:443", "--dry-run", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "net-policy", "add", "sbx-1", "--action", "block", "--direction", "egress", "--target", "any", "--port", "22", "--proto", "tcp", "--dry-run", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "net-policy", "verify", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "net-policy", "refresh-dns", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "task", "--preset", "airgapped", "--block-executables", "--dry-run", "--json", "--", "uname", "-a"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "cp", "sbx-1:/tmp/a.txt", "./a.txt", "--block-executables", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "commit", "sbx-1", "agent-snap:v1", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "image", "list", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "profile", "list", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["sandbox", "traffic", "sbx-1", "--pcap", "/tmp/out.pcap", "--json"]))
        XCTAssertNoThrow(try LimenRootCommand.parseAsRoot(["capabilities", "--json"]))
    }
}
