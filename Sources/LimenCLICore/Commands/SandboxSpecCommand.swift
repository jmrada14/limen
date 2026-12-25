//
//  SandboxSpecCommand.swift
//  LimenCLICore
//
//  Declarative project sandbox specs (`limen-sandbox.json`) & TTL lease reaper:
//  - `limen sandbox init`
//  - `limen sandbox validate`
//  - `limen sandbox up`
//  - `limen sandbox down`
//  - `limen sandbox reap`
//

import ArgumentParser
import Foundation
import LimenCore

// MARK: - `limen sandbox init`

public struct SandboxInitCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "init",
        abstract: "Generate a declarative limen-sandbox.json project specification in the current directory.",
        discussion: """
        EXAMPLES:
          limen sandbox init --preset workspace-ro --image python:3.12-slim --ttl 30m --egress allowlist --block-lan --allow pypi.org:443 --json
          limen sandbox validate --json
          limen sandbox up --dry-run --json
        """,
        aliases: ["spec-init"]
    )

    @Option(name: [.short, .long], help: "Output file path (default: ./limen-sandbox.json).")
    var output: String = SandboxProjectSpec.defaultFileName

    @Option(name: .long, help: "Sandbox name (defaults to sanitized current directory name).")
    var name: String?

    @Option(name: .long, help: "Short description of the project sandbox.")
    var summary: String = "Declarative Limen Agent Sandbox"

    @Option(name: .long, help: "Base security preset: airgapped, workspace-ro, workspace-rw, or custom.")
    var preset: SandboxPresetArg = .workspaceRO

    @Option(name: .long, help: "OCI container image (default: alpine:latest).")
    var image: String = "alpine:latest"

    @Option(name: .long, help: "Auto-expire TTL lease (e.g. 30m, 2h, 1d).")
    var ttl: String?

    @Flag(name: .long, help: "Include a relative '.' -> /workspace bind mount.")
    var mountWorkspace: Bool = false

    @Option(name: .long, help: "Publish port as [host-ip:]host:container[/tcp|udp] (repeatable).")
    var publish: [String] = []

    @Option(name: .long, help: "PF egress mode: unrestricted, https-only, allowlist, quarantined.")
    var egress: SandboxEgressModeArg?

    @Flag(name: .long, help: "Enable Anti-SSRF private LAN block policy.")
    var blockLan: Bool = false

    @Option(name: .long, help: "Outbound ALLOW rule <target>[:port[/proto]] (repeatable).")
    var allow: [String] = []

    @Option(name: .long, help: "Outbound BLOCK rule <target>[:port[/proto]] (repeatable).")
    var block: [String] = []

    @Flag(name: [.short, .long], help: "Overwrite existing limen-sandbox.json.")
    var force: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let cwd = FileManager.default.currentDirectoryPath
        let dirSlug = SavedSandboxProfile.normalizeName((cwd as NSString).lastPathComponent)
        let sbxName = name?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
            ? SavedSandboxProfile.normalizeName(name!)
            : "\(dirSlug)-sbx"

        if let ttl {
            _ = try AppleContainerService.parseTTLDuration(ttl).get()
        }

        let wsRel: String? = (mountWorkspace || preset == .workspaceRO || preset == .workspaceRW) ? "." : nil
        var cfg = AgentSandboxConfig.fromPreset(preset.modelValue, name: sbxName, image: image, workspacePath: wsRel)
        for spec in publish {
            cfg.publishedPorts.append(try SandboxCLIHelpers.parsePublishSpec(spec))
        }

        var netPolicy: SandboxNetworkPolicy? = nil
        if egress != nil || blockLan || !allow.isEmpty || !block.isEmpty {
            var rules: [SandboxNetworkRule] = []
            for s in allow {
                rules.append(try SandboxNetworkRule.parseSpec(s, action: .allow, direction: .egress).get())
            }
            for s in block {
                rules.append(try SandboxNetworkRule.parseSpec(s, action: .block, direction: .egress).get())
            }
            netPolicy = SandboxNetworkPolicy(
                sandboxName: sbxName,
                egressMode: egress?.modelValue ?? .unrestricted,
                blockPrivateLAN: blockLan,
                allowDNS: !cfg.disableDNS,
                rules: rules
            )
        }

        let projectSpec = SandboxProjectSpec(
            name: sbxName,
            summary: summary,
            ttl: ttl,
            config: cfg,
            networkPolicy: netPolicy
        )
        let outPath = SandboxCopyCommand.resolveRelativeHostPath(output)
        switch AppleContainerService.saveProjectSpec(projectSpec, to: outPath, overwrite: force) {
        case .success(let savedPath):
            if json {
                struct InitPayload: Encodable {
                    let ok: Bool
                    let path: String
                    let specSHA256: String
                    let spec: SandboxProjectSpec
                }
                try JSONOutput.printJSON(InitPayload(ok: true, path: savedPath, specSHA256: projectSpec.specSHA256(), spec: projectSpec))
            } else {
                print("Created \(savedPath) (spec sha256:\(projectSpec.specSHA256().prefix(16))…)")
            }
        case .failure(let err):
            if json { try SandboxCLIHelpers.printErrorJSON(err.localizedDescription) } else { fputs("Error: \(err.localizedDescription)\n", stderr) }
            throw ExitCode.failure
        }
    }
}

// MARK: - `limen sandbox validate`

public struct SandboxValidateCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "validate",
        abstract: "Validate a declarative limen-sandbox.json against mount, port, PF, and TTL guardrails without starting a VM."
    )

    @Option(name: [.short, .long], help: "Path to spec file (defaults to ./limen-sandbox.json or ./.limen/sandbox.json).")
    var file: String?

    @Option(name: .long, help: "Override workspace folder path.")
    var workspace: String?

    @Option(name: .long, help: "Override TTL duration (e.g. 30m, 2h).")
    var ttl: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard let specPath = AppleContainerService.discoverProjectSpecPath(explicitPath: file) else {
            let msg = "No limen-sandbox.json or .limen/sandbox.json found in current directory."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        switch AppleContainerService.validateProjectSpec(at: specPath, overrideWorkspace: workspace, overrideTTL: ttl) {
        case .success(let report):
            if json {
                try JSONOutput.printJSON(report)
            } else if report.valid {
                let style = ANSIStyle.standard
                print(style.green("VALID") + " — \(report.specPath)")
                print("  Sandbox    : \(report.resolvedName)" + (report.ttlSeconds.map { " (TTL \(AppleContainerService.formatTTLDuration($0)))" } ?? ""))
                print("  Spec Hash  : sha256:\(report.specSHA256.prefix(24))…")
                print("  Config Hash: sha256:\(report.configSHA256.prefix(24))…")
                print("  Command    : \(report.commandPreview)")
            } else {
                fputs("INVALID — \(report.issues.joined(separator: "; "))\n", stderr)
            }
            if !report.valid {
                throw ExitCode(2)
            }
        case .failure(let err):
            if json { try SandboxCLIHelpers.printErrorJSON(err.localizedDescription) } else { fputs("Error: \(err.localizedDescription)\n", stderr) }
            throw ExitCode(2)
        }
    }
}

// MARK: - `limen sandbox up`

public struct SandboxUpCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "up",
        abstract: "Launch the sandbox defined in limen-sandbox.json (mounts, stage-in files, TTL lease, PF policy, and post-create command)."
    )

    @Option(name: [.short, .long], help: "Path to spec file (defaults to ./limen-sandbox.json or ./.limen/sandbox.json).")
    var file: String?

    @Option(name: .long, help: "Override sandbox name.")
    var name: String?

    @Option(name: .long, help: "Override workspace folder path.")
    var workspace: String?

    @Option(name: .long, help: "Override auto-expire TTL duration (e.g. 30m, 2h).")
    var ttl: String?

    @Flag(name: .long, help: "Validate spec and preview container command without starting a VM.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard let specPath = AppleContainerService.discoverProjectSpecPath(explicitPath: file) else {
            let msg = "No limen-sandbox.json or .limen/sandbox.json found. Run `limen sandbox init` first or pass -f <path>."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        switch AppleContainerService.launchProjectSpec(
            at: specPath,
            overrideWorkspace: workspace,
            overrideTTL: ttl,
            overrideName: name,
            dryRun: dryRun
        ) {
        case .success(let up):
            if json {
                try JSONOutput.printJSON(up)
            } else if up.launch.dryRun {
                print("DRY RUN SPEC UP — \(up.specPath) (spec sha256:\(up.specSHA256.prefix(16))…)")
                print(up.launch.commandPreview)
            } else {
                let ttlNote = up.ttlSeconds.map { " • TTL \(AppleContainerService.formatTTLDuration($0))" } ?? ""
                print("Sandbox '\(up.launch.name)' is UP from \((up.specPath as NSString).lastPathComponent)\(ttlNote).")
            }
        case .failure(let err):
            if json { try SandboxCLIHelpers.printErrorJSON(err.localizedDescription) } else { fputs("Error: \(err.localizedDescription)\n", stderr) }
            if case .validationFailed = err { throw ExitCode(2) }
            throw ExitCode.failure
        }
    }
}

// MARK: - `limen sandbox down`

public struct SandboxDownCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "down",
        abstract: "Stop and remove the sandbox defined in limen-sandbox.json and clear its PF network policy."
    )

    @Option(name: [.short, .long], help: "Path to spec file (defaults to ./limen-sandbox.json or ./.limen/sandbox.json).")
    var file: String?

    @Option(name: .long, help: "Explicit sandbox name override.")
    var name: String?

    @Flag(name: [.short, .long], help: "Skip confirmation in non-TTY mode.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if !yes && isatty(STDIN_FILENO) == 0 {
            let msg = "Pass -y/--yes to tear down sandbox in non-TTY mode."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        let specPath = AppleContainerService.discoverProjectSpecPath(explicitPath: file)
        let res = AppleContainerService.downProjectSpec(at: specPath, explicitName: name)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

// MARK: - `limen sandbox reap`

public struct SandboxReapCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "reap",
        abstract: "Find and tear down Limen-managed sandboxes whose --ttl lease has expired."
    )

    @Flag(name: .long, help: "List expired sandboxes without deleting them.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        switch AppleContainerService.reapExpiredSandboxes(dryRun: dryRun) {
        case .success(let report):
            if json {
                try JSONOutput.printJSON(report)
                return
            }
            if report.expiredSandboxes.isEmpty {
                print("No expired TTL sandboxes found.")
            } else if report.dryRun {
                print("Expired TTL sandboxes (dry-run): \(report.expiredSandboxes.joined(separator: ", "))")
            } else {
                print("Reaped \(report.reapedSandboxes.count) expired sandbox(es): \(report.reapedSandboxes.joined(separator: ", "))")
            }
        case .failure(let err):
            if json { try SandboxCLIHelpers.printErrorJSON(err.localizedDescription) } else { fputs("Error: \(err.localizedDescription)\n", stderr) }
            throw ExitCode.failure
        }
    }
}
