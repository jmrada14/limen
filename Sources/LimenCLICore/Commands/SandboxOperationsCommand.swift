//
//  SandboxOperationsCommand.swift
//  LimenCLICore
//
//  Advanced Apple Container sandbox operations:
//  - `limen sandbox cp` (policy-guarded file staging in/out)
//  - `limen sandbox commit` / `export` (filesystem snapshots)
//  - `limen sandbox task` (zero-mount ephemeral task runner with SHA-256 receipts)
//  - `limen sandbox image` (local OCI image list/pull/delete/prune)
//  - `limen sandbox profile` (saved reusable custom sandbox + PF profiles)
//  - `limen sandbox traffic` (PCAP traffic attribution, SNI/DNS/JA3 rule learning & auto-quarantine)
//

import ArgumentParser
import Foundation
import LimenCore

// MARK: - `limen sandbox cp`

public struct SandboxCopyCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "cp",
        abstract: "Copy files/folders between host and sandbox (<sandbox>:/path <-> ./host-path) with sensitive-path guardrails.",
        discussion: """
        EXAMPLES:
          limen sandbox cp ./input.txt agent-sbx-1:/tmp/input.txt --json
          limen sandbox cp agent-sbx-1:/tmp/report.json ./out/report.json --json
        """,
        aliases: ["copy"]
    )

    @Argument(help: "Source path (<host-path> or <sandbox>:<container-path>).")
    var source: String

    @Argument(help: "Destination path (<sandbox>:<container-path> or <host-path>).")
    var destination: String

    @Option(name: .long, help: "Agent identifier for trace logging.")
    var agent: String?

    @Option(name: .long, help: "Session identifier for trace logging.")
    var session: String?

    @Flag(name: .long, help: "Block copying executable binaries/scripts (+x, ELF, Mach-O, #!) out to the host.")
    var blockExecutables: Bool = false

    @Flag(name: .long, help: "Allow copying flagged NEON/IOC test samples out to the host (symlinks remain blocked).")
    var allowFlagged: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let srcRemote = Self.parseContainerEndpoint(source)
        let dstRemote = Self.parseContainerEndpoint(destination)

        if srcRemote != nil && dstRemote != nil {
            throw ValidationError("Cannot copy directly between two containers; stage via a host path.")
        }
        guard srcRemote != nil || dstRemote != nil else {
            throw ValidationError("One of <source> or <destination> must specify <sandbox>:/container/path.")
        }

        let res: Result<(message: String, audit: SandboxStageOutAuditReport?), SandboxServiceError>
        if let (sbx, cPath) = dstRemote {
            let expandedHost = Self.resolveRelativeHostPath(source)
            res = AppleContainerService.copyFilesAudited(
                sandboxName: sbx,
                direction: .hostToSandbox,
                hostPath: expandedHost,
                containerPath: cPath,
                agentId: agent,
                sessionId: session
            )
        } else if let (sbx, cPath) = srcRemote {
            let expandedHost = Self.resolveRelativeHostPath(destination)
            res = AppleContainerService.copyFilesAudited(
                sandboxName: sbx,
                direction: .sandboxToHost,
                hostPath: expandedHost,
                containerPath: cPath,
                blockExecutables: blockExecutables,
                allowFlaggedPayloads: allowFlagged,
                agentId: agent,
                sessionId: session
            )
        } else {
            throw ExitCode.failure
        }

        switch res {
        case .success(let (msg, audit)):
            if json {
                struct CopyJSONPayload: Encodable {
                    let ok: Bool
                    let message: String
                    let stageOutAudit: SandboxStageOutAuditReport?
                }
                try JSONOutput.printJSON(CopyJSONPayload(ok: true, message: msg, stageOutAudit: audit))
            } else {
                print(msg)
            }
        case .failure(let err):
            if json {
                try SandboxCLIHelpers.printErrorJSON(err.localizedDescription)
            } else {
                fputs("Error: \(err.localizedDescription)\n", stderr)
            }
            throw ExitCode.failure
        }
    }

    static func parseContainerEndpoint(_ raw: String) -> (sandbox: String, path: String)? {
        guard !raw.hasPrefix("/"), !raw.hasPrefix("./"), !raw.hasPrefix("../"), !raw.hasPrefix("~") else {
            return nil
        }
        guard let colon = raw.firstIndex(of: ":") else { return nil }
        let sbx = String(raw[..<colon])
        let path = String(raw[raw.index(after: colon)...])
        guard !sbx.isEmpty, path.hasPrefix("/") else { return nil }
        return (sbx, path)
    }

    static func resolveRelativeHostPath(_ raw: String) -> String {
        let expanded = (raw as NSString).expandingTildeInPath
        if expanded.hasPrefix("/") { return expanded }
        let cwd = FileManager.default.currentDirectoryPath
        return (cwd as NSString).appendingPathComponent(expanded)
    }
}

// MARK: - `limen sandbox commit` & `export`

public struct SandboxCommitCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "commit",
        abstract: "Snapshot a sandbox's filesystem into a reusable local OCI image."
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Argument(help: "Target image reference (e.g. agent-python:v1).")
    var imageReference: String

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = AppleContainerService.commitSandbox(name: name, imageReference: imageReference)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

public struct SandboxExportCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "export",
        abstract: "Export a sandbox's filesystem to a .tar archive."
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Option(name: [.short, .long], help: "Destination .tar file path.")
    var output: String

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let path = SandboxCopyCommand.resolveRelativeHostPath(output)
        let res = AppleContainerService.exportSandbox(name: name, outputPath: path)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

// MARK: - `limen sandbox task` (Zero-Mount Ephemeral Task Runner)

public struct SandboxTaskCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "task",
        abstract: "Run a one-shot ephemeral task in a zero-bind-mount VM (stages files via cp, executes, destroys VM, emits SHA-256 receipt).",
        discussion: """
        EXAMPLES:
          limen sandbox task --preset airgapped --image alpine:latest --dry-run --json -- uname -a
          limen sandbox task --image python:3.12-slim --stage-in ./script.py:/tmp/work/script.py --stage-out /tmp/work/out.json:./out.json --json -- python3 /tmp/work/script.py
        """
    )

    @Option(name: .long, help: "Optional sandbox name.")
    var name: String?

    @Option(name: .long, help: "OCI image reference (default: alpine:latest).")
    var image: String = "alpine:latest"

    @Option(name: .long, help: "Security preset: airgapped, workspace-ro, workspace-rw, or custom.")
    var preset: SandboxPresetArg = .airgapped

    @Option(name: .long, help: "Copy host file/folder into VM before running as <host-path>:<container-path> (repeatable).")
    var stageIn: [String] = []

    @Option(name: .long, help: "Copy container artifact back to host after running as <container-path>:<host-path> (repeatable).")
    var stageOut: [String] = []

    @Option(name: .long, help: "Working directory inside the container (default: /tmp/work).")
    var workdir: String = "/tmp/work"

    @Option(name: .long, help: "vCPU count (default: 2).")
    var cpus: Int = 2

    @Option(name: .long, help: "Memory in MiB (default: 2048).")
    var memoryMb: Int = 2048

    @Option(name: .long, help: "Execution timeout in seconds (default: 60).")
    var timeout: Double = 60.0

    @Option(name: .long, help: "Environment variable KEY=VALUE (repeatable).")
    var env: [String] = []

    @Option(name: .long, help: "Agent identifier for trace logging.")
    var agent: String = "agent"

    @Option(name: .long, help: "Session identifier for trace logging.")
    var session: String = ""

    @Flag(name: .long, help: "Block copying executable binaries/scripts (+x, ELF, Mach-O, #!) during --stage-out.")
    var blockExecutables: Bool = false

    @Flag(name: .long, help: "Validate paths/policy and emit dry-run receipt without launching a VM.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Output JSON receipt.")
    var json: Bool = false

    @Argument(parsing: .captureForPassthrough, help: "Command and arguments to execute inside the ephemeral VM.")
    var command: [String] = []

    public init() {}

    public func run() async throws {
        let cleanedCmd = command.first == "--" ? Array(command.dropFirst()) : command
        guard !cleanedCmd.isEmpty else {
            throw ValidationError("Provide a command after `--` (e.g. `limen sandbox task -- uname -a`).")
        }

        var parsedIn: [SandboxStageMapping] = []
        for raw in stageIn {
            let parts = raw.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 2, !parts[0].isEmpty, parts[1].hasPrefix("/") else {
                throw ValidationError("Invalid --stage-in '\(raw)'. Expected <host-path>:</container/path>.")
            }
            parsedIn.append(SandboxStageMapping(
                hostPath: SandboxCopyCommand.resolveRelativeHostPath(parts[0]),
                containerPath: parts[1]
            ))
        }

        var parsedOut: [SandboxStageMapping] = []
        for raw in stageOut {
            let parts = raw.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 2, parts[0].hasPrefix("/"), !parts[1].isEmpty else {
                throw ValidationError("Invalid --stage-out '\(raw)'. Expected </container/path>:<host-path>.")
            }
            parsedOut.append(SandboxStageMapping(
                hostPath: SandboxCopyCommand.resolveRelativeHostPath(parts[1]),
                containerPath: parts[0]
            ))
        }

        var envMap: [String: String] = [:]
        for item in env {
            let (k, v) = try SandboxCLIHelpers.parseEnvPair(item)
            envMap[k] = v
        }

        let spec = SandboxEphemeralTaskSpec(
            name: name,
            image: image,
            preset: preset.modelValue,
            command: cleanedCmd,
            stageIn: parsedIn,
            stageOut: parsedOut,
            workdir: workdir,
            cpus: cpus,
            memoryMB: memoryMb,
            timeoutSeconds: timeout,
            agentId: agent,
            sessionId: session,
            environment: envMap,
            blockExecutablesOnStageOut: blockExecutables
        )

        switch AppleContainerService.runEphemeralTask(spec, dryRun: dryRun) {
        case .success(let receipt):
            if json {
                try JSONOutput.printJSON(receipt)
            } else if receipt.dryRun {
                print("DRY RUN EPHEMERAL TASK — receipt sha256:\(receipt.receiptSHA256.prefix(16))…")
                print("  VM Launch : \(receipt.commandPreview)")
                print("  Task Cmd  : \(receipt.command.joined(separator: " "))")
                if !receipt.stagedInPaths.isEmpty {
                    print("  Stage In  : \(receipt.stagedInPaths.joined(separator: ", "))")
                }
                if !receipt.stagedOutPaths.isEmpty {
                    print("  Stage Out : \(receipt.stagedOutPaths.joined(separator: ", "))")
                }
            } else {
                if !receipt.stdout.isEmpty {
                    print(receipt.stdout, terminator: receipt.stdout.hasSuffix("\n") ? "" : "\n")
                }
                if !receipt.stderr.isEmpty {
                    fputs(receipt.stderr + (receipt.stderr.hasSuffix("\n") ? "" : "\n"), stderr)
                }
                fputs("[limen task] exit=\(receipt.exitCode) destroyed=\(receipt.destroyed) duration=\(String(format: "%.0f", receipt.durationMs))ms receipt=sha256:\(receipt.receiptSHA256.prefix(16))\n", stderr)
            }
            if !receipt.dryRun && receipt.exitCode != 0 {
                throw ExitCode(receipt.exitCode)
            }
        case .failure(let err):
            if json {
                try SandboxCLIHelpers.printErrorJSON(err.localizedDescription)
            } else {
                fputs("Error: \(err.localizedDescription)\n", stderr)
            }
            if case .validationFailed = err {
                throw ExitCode(2)
            }
            throw ExitCode.failure
        }
    }
}

// MARK: - `limen sandbox image`

public struct SandboxImageCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "image",
        abstract: "List, pull, delete, or prune local Apple Container OCI images.",
        subcommands: [
            SandboxImageListCommand.self,
            SandboxImagePullCommand.self,
            SandboxImageDeleteCommand.self,
            SandboxImagePruneCommand.self,
        ],
        defaultSubcommand: SandboxImageListCommand.self,
        aliases: ["img", "images"]
    )

    public init() {}
}

public struct SandboxImageListCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List cached local OCI container images.",
        aliases: ["ls"]
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        switch AppleContainerService.listImages() {
        case .success(let images):
            if json {
                try JSONOutput.printJSON(images)
                return
            }
            guard !images.isEmpty else {
                print(style.dim("No local container images cached."))
                return
            }
            let cols = [
                TableColumn("REFERENCE", minWidth: 24),
                TableColumn("ARCH", minWidth: 8),
                TableColumn("SIZE", alignment: .right, minWidth: 10),
                TableColumn("DIGEST", minWidth: 18),
            ]
            let rows = images.map { img in
                [
                    img.reference,
                    img.architecture ?? "-",
                    img.sizeBytes.map { LimenCore.formatBytes($0) } ?? "-",
                    img.digest.map { String($0.prefix(19)) } ?? "-",
                ]
            }
            print(TableFormatter.render(columns: cols, rows: rows, style: style))
        case .failure(let err):
            if json { try SandboxCLIHelpers.printErrorJSON(err.localizedDescription) } else { fputs("Error: \(err.localizedDescription)\n", stderr) }
            throw ExitCode.failure
        }
    }
}

public struct SandboxImagePullCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "pull",
        abstract: "Pull an OCI container image."
    )

    @Argument(help: "Image reference (e.g. alpine:latest, python:3.12-slim).")
    var reference: String

    @Option(name: .long, help: "Optional target platform (e.g. linux/arm64).")
    var platform: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = AppleContainerService.pullImage(reference: reference, platform: platform)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

public struct SandboxImageDeleteCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "delete",
        abstract: "Delete a cached local OCI container image.",
        aliases: ["rm"]
    )

    @Argument(help: "Image reference.")
    var reference: String

    @Flag(name: [.short, .long], help: "Force delete.")
    var force: Bool = false

    @Flag(name: [.short, .long], help: "Skip confirmation prompt.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if !yes && isatty(STDIN_FILENO) == 0 {
            let msg = "Pass -y/--yes to delete image '\(reference)' in non-TTY mode."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        let res = AppleContainerService.deleteImage(reference: reference, force: force)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

public struct SandboxImagePruneCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "prune",
        abstract: "Remove dangling or unused local OCI container images."
    )

    @Flag(name: [.short, .long], help: "Remove all unused images, not only dangling ones.")
    var all: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = AppleContainerService.pruneImages(allUnused: all)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

// MARK: - `limen sandbox profile`

public struct SandboxProfileCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "profile",
        abstract: "Save, list, inspect, or delete reusable custom Agent Sandbox profiles (config + PF firewall policy).",
        discussion: """
        EXAMPLES:
          limen sandbox profile list --json
          limen sandbox profile save python-reviewer --image python:3.12-slim --preset workspace-ro --egress allowlist --block-lan --allow pypi.org:443 --json
          limen sandbox run --profile python-reviewer --workspace . --dry-run --json
          limen sandbox profile delete python-reviewer -y --json
        """,
        subcommands: [
            SandboxProfileListCommand.self,
            SandboxProfileShowCommand.self,
            SandboxProfileSaveCommand.self,
            SandboxProfileDeleteCommand.self,
        ],
        defaultSubcommand: SandboxProfileListCommand.self,
        aliases: ["prof", "profiles"]
    )

    public init() {}
}

public struct SandboxProfileListCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List saved custom sandbox profiles.",
        aliases: ["ls"]
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let profiles = SandboxProfileStore.shared.loadAll()
        if json {
            try JSONOutput.printJSON(profiles)
            return
        }
        let style = ANSIStyle.standard
        guard !profiles.isEmpty else {
            print(style.dim("No custom sandbox profiles saved yet (\(SandboxProfileStore.shared.path))."))
            return
        }
        for p in profiles {
            let polTag = p.networkPolicy.map { " • pf=\($0.egressMode.rawValue)(lanBlock=\($0.blockPrivateLAN),rules=\($0.rules.count))" } ?? ""
            print("  \(style.bold(style.cyan(p.name)))  —  \(p.config.image) [\(p.config.preset.rawValue)] (\(p.config.cpus) vCPU, \(p.config.memoryMB) MB\(polTag))")
            if !p.summary.isEmpty {
                print("    \(style.dim(p.summary))")
            }
        }
    }
}

public struct SandboxProfileShowCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "show",
        abstract: "Inspect a saved custom sandbox profile."
    )

    @Argument(help: "Profile name.")
    var name: String

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard let profile = SandboxProfileStore.shared.profile(named: name) else {
            let msg = "Profile '\(name)' not found."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        try JSONOutput.printJSON(profile)
    }
}

public struct SandboxProfileSaveCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "save",
        abstract: "Save a reusable custom sandbox profile."
    )

    @Argument(help: "Profile name (e.g. python-reviewer, web-preview).")
    var profileName: String

    @Option(name: .long, help: "Short human-readable description.")
    var summary: String = ""

    @Option(name: .long, help: "Base security preset.")
    var preset: SandboxPresetArg = .workspaceRO

    @Option(name: .long, help: "OCI image reference.")
    var image: String = "alpine:latest"

    @Option(name: .long, help: "vCPU count.")
    var cpus: Int?

    @Option(name: .long, help: "Memory in MiB.")
    var memoryMb: Int?

    @Option(name: .long, help: "Publish port as [host-ip:]host:container[/tcp|udp] (repeatable).")
    var publish: [String] = []

    @Option(name: .long, help: "DNS server IP (repeatable).")
    var dns: [String] = []

    @Option(name: .long, help: "PF egress mode: unrestricted, https-only, allowlist, quarantined.")
    var egress: SandboxEgressModeArg?

    @Flag(name: .long, help: "Enable Anti-SSRF private LAN blocking.")
    var blockLan: Bool = false

    @Option(name: .long, help: "Outbound ALLOW rule <target>[:port[/proto]] (repeatable).")
    var allow: [String] = []

    @Option(name: .long, help: "Outbound BLOCK rule <target>[:port[/proto]] (repeatable).")
    var block: [String] = []

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let normalized = SavedSandboxProfile.normalizeName(profileName)
        var cfg = AgentSandboxConfig.fromPreset(preset.modelValue, name: normalized, image: image)
        if let cpus { cfg.cpus = cpus }
        if let memoryMb { cfg.memoryMB = memoryMb }
        if !dns.isEmpty {
            cfg.disableDNS = false
            cfg.dnsServers = dns
        }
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
                sandboxName: normalized,
                egressMode: egress?.modelValue ?? .unrestricted,
                blockPrivateLAN: blockLan,
                allowDNS: !cfg.disableDNS,
                rules: rules
            )
        }

        let profile = SavedSandboxProfile(
            name: normalized,
            summary: summary,
            config: cfg,
            networkPolicy: netPolicy
        )
        switch SandboxProfileStore.shared.save(profile) {
        case .success(let saved):
            if json {
                try JSONOutput.printJSON(saved)
            } else {
                print("Saved sandbox profile '\(saved.name)' (\(SandboxProfileStore.shared.path)).")
            }
        case .failure(let err):
            if json { try SandboxCLIHelpers.printErrorJSON(err.localizedDescription) } else { fputs("Error: \(err.localizedDescription)\n", stderr) }
            throw ExitCode(2)
        }
    }
}

public struct SandboxProfileDeleteCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "delete",
        abstract: "Delete a saved sandbox profile.",
        aliases: ["rm"]
    )

    @Argument(help: "Profile name.")
    var name: String

    @Flag(name: [.short, .long], help: "Skip confirmation.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if !yes && isatty(STDIN_FILENO) == 0 {
            let msg = "Pass -y/--yes to delete profile '\(name)' in non-TTY mode."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        guard SandboxProfileStore.shared.delete(name: name) else {
            let msg = "Profile '\(name)' not found."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        try SandboxCLIHelpers.emitActionResult(.success("Deleted sandbox profile '\(name)'."), json: json)
    }
}

// MARK: - `limen sandbox traffic` (Glass-Box PCAP Attribution & Rule Learner)

public struct SandboxTrafficCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "traffic",
        abstract: "Analyze a PCAP for a sandbox VM IP: extract DNS/TLS-SNI/JA3/HTTP destinations, suggest allowlist rules, and check auto-quarantine triggers.",
        discussion: """
        EXAMPLES:
          limen sandbox traffic agent-sbx-1 --pcap trace.pcap --json
          limen sandbox traffic --vm-ip 192.168.64.5 --pcap trace.pcap --json
        """
    )

    @Argument(help: "Optional sandbox name (used to look up VM IP if --vm-ip is omitted).")
    var name: String?

    @Option(name: .long, help: "Path to a .pcap or .pcapng capture file.")
    var pcap: String

    @Option(name: .long, help: "Explicit sandbox VM IP (overrides live inspect lookup).")
    var vmIp: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        var resolvedIP = vmIp?.trimmingCharacters(in: .whitespacesAndNewlines)
        var gateway: String? = nil

        if (resolvedIP == nil || resolvedIP?.isEmpty == true), let name {
            if case .success(let inst) = AppleContainerService.inspectSandbox(name: name) {
                resolvedIP = inst.ipAddress
                gateway = inst.gateway
            } else if let saved = SandboxNetworkPolicyStore.shared.policy(for: name) {
                resolvedIP = saved.vmIPAddress
                gateway = saved.gatewayIP
            }
        }

        guard let targetIP = resolvedIP, !targetIP.isEmpty else {
            let msg = "Unable to resolve VM IP. Provide a running sandbox <name> or pass --vm-ip <ip>."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }

        let url = URL(fileURLWithPath: SandboxCopyCommand.resolveRelativeHostPath(pcap))
        let (_, rawPackets) = try PCAPFileReader.read(url: url)
        let dissected = PacketParallelEngine.dissectBatch(rawPackets)
        let summary = SandboxTrafficInspector.analyze(
            packets: dissected,
            forVMIP: targetIP,
            gatewayIP: gateway
        )

        if json {
            try JSONOutput.printJSON(summary)
            return
        }

        let style = ANSIStyle.standard
        print(style.bold(style.cyan("SANDBOX TRAFFIC SUMMARY — VM \(summary.vmIP)")))
        print("  Packets / Bytes : \(summary.totalPackets) pkts  •  \(LimenCore.formatBytes(UInt64(max(0, summary.totalBytes))))")
        if summary.shouldAutoQuarantine, let reason = summary.autoQuarantineReason {
            print("  \(style.red("AUTO-QUARANTINE TRIGGER")): \(reason)")
        }
        guard !summary.destinations.isEmpty else {
            print(style.dim("  No external destinations observed for \(summary.vmIP)."))
            return
        }
        print("\n  Observed Destinations (1-click allowlist candidates):")
        for d in summary.destinations {
            let flag = d.isThreatFlagged ? style.red(" [THREAT: \(d.threatReason ?? "flagged")]") : ""
            let ruleSpec = d.port.map { "\(d.suggestedRuleTarget):\($0)/\(d.proto)" } ?? d.suggestedRuleTarget
            print("    • [\(d.appProtocol)] \(d.displayEndpoint)  —  \(d.packetCount) pkts (\(LimenCore.formatBytes(UInt64(max(0, d.totalBytes)))))  ->  --allow \(ruleSpec)\(flag)")
        }
    }
}

// MARK: - `limen sandbox diff` (Container Directory Manifest & Host Baseline Diff)

public struct SandboxDiffCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "diff",
        abstract: "Inspect files/hashes inside a running sandbox directory or diff them against a host baseline folder.",
        discussion: """
        EXAMPLES:
          limen sandbox diff agent-sbx-1 --path /tmp/work --json
          limen sandbox diff agent-sbx-1 --path /workspace --baseline . --json
        """
    )

    @Argument(help: "Running sandbox name/ID.")
    var name: String

    @Option(name: .long, help: "Directory or file path inside the container (default: /workspace).")
    var path: String = "/workspace"

    @Option(name: .long, help: "Optional host folder to compare against for added/modified/deleted SHA-256 diffing.")
    var baseline: String?

    @Option(name: .long, help: "Maximum files to inspect (default: 300).")
    var maxEntries: Int = 300

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let resolvedBaseline = baseline.map { SandboxCopyCommand.resolveRelativeHostPath($0) }
        switch AppleContainerService.diffSandboxDirectory(
            name: name,
            containerPath: path,
            hostBaselinePath: resolvedBaseline,
            maxEntries: maxEntries
        ) {
        case .success(let report):
            if json {
                try JSONOutput.printJSON(report)
                return
            }
            let style = ANSIStyle.standard
            print(style.bold(style.cyan("SANDBOX DIRECTORY DIFF — \(report.sandboxName):\(report.containerPath)")))
            if let host = report.hostBaselinePath {
                print("  Baseline : \(host)")
                print("  Summary  : +\(report.addedCount) added  ~\(report.modifiedCount) modified  -\(report.deletedCount) deleted  =\(report.unchangedCount) unchanged  (symlinks=\(report.symlinkCount), exec=\(report.executableCount))")
            } else {
                print("  Entries  : \(report.entries.count) file(s)  (symlinks=\(report.symlinkCount), exec=\(report.executableCount))")
            }
            for e in report.entries where e.changeKind != .unchanged {
                let prefix: String
                switch e.changeKind {
                case .added: prefix = style.green("+")
                case .modified: prefix = style.yellow("~")
                case .deleted: prefix = style.red("-")
                case .unchanged: prefix = " "
                case .containerOnly: prefix = "•"
                }
                let flags = [
                    e.isSymlink ? style.red("[SYMLINK]") : nil,
                    e.isExecutable ? style.yellow("[EXEC]") : nil,
                ].compactMap { $0 }.joined(separator: " ")
                let sha = e.containerSHA256.map { " sha256:\($0.prefix(12))" } ?? ""
                let sz = e.sizeBytes.map { " (\(LimenCore.formatBytes($0)))" } ?? ""
                print("  \(prefix) \(e.relativePath)\(sz)\(sha) \(flags)")
            }
        case .failure(let err):
            if json { try SandboxCLIHelpers.printErrorJSON(err.localizedDescription) } else { fputs("Error: \(err.localizedDescription)\n", stderr) }
            throw ExitCode.failure
        }
    }
}
