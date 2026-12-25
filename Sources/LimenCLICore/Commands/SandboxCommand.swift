//
//  SandboxCommand.swift
//  LimenCLICore
//
//  `limen sandbox` (aliases `sbx`, `container`): create, configure, inspect, exec,
//  trace, and PF-quarantine native Apple Container VMs as controllable, traceable
//  AI agent sandboxes.
//

import ArgumentParser
import Foundation
import LimenCore

public struct SandboxCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "sandbox",
        abstract: "Manage native Apple Container VMs as controllable, traceable agent sandboxes.",
        discussion: """
        EXAMPLES:
          limen sandbox system status --json
          limen sandbox system start
          limen sandbox presets --json
          limen sandbox run --preset airgapped --name agent-sbx-demo --dry-run --json
          limen sandbox run --preset workspace-ro --workspace . --agent coder --session s1
          limen sandbox list --managed-only --json
          limen sandbox exec agent-sbx-demo --agent coder -- uname -a
          limen sandbox logs agent-sbx-demo --tail 50
          limen sandbox quarantine agent-sbx-demo --dry-run --json
          limen sandbox network list --json
          limen sandbox net-policy set agent-sbx-demo --mode https-only --block-lan --dry-run --json
          limen sandbox task --preset airgapped --dry-run --json -- uname -a
          limen sandbox profile list --json
          limen sandbox image list --json
          limen sandbox trace --limit 20 --json
          limen sandbox rm agent-sbx-demo --force -y --json

        SAFETY:
          • Mounts of /, /etc, ~, ~/.ssh, ~/Library/Keychains, ~/.aws, ~/.gnupg,
            ~/.config/gcloud, ~/.kube, and Limen app data are hard-blocked (including symlinks).
          • Network isolation uses internal vmnet (`limen-internal`) + `--no-dns`.
          • Sensitive `-e KEY=...` values are redacted in previews and trace logs.
        """,
        subcommands: [
            SandboxSystemCommand.self,
            SandboxPresetsCommand.self,
            SandboxInitCommand.self,
            SandboxValidateCommand.self,
            SandboxUpCommand.self,
            SandboxDownCommand.self,
            SandboxRunCommand.self,
            SandboxListCommand.self,
            SandboxInspectCommand.self,
            SandboxExecCommand.self,
            SandboxLogsCommand.self,
            SandboxStatsCommand.self,
            SandboxStartCommand.self,
            SandboxStopCommand.self,
            SandboxRemoveCommand.self,
            SandboxReapCommand.self,
            SandboxQuarantineCommand.self,
            SandboxCopyCommand.self,
            SandboxDiffCommand.self,
            SandboxCommitCommand.self,
            SandboxExportCommand.self,
            SandboxTaskCommand.self,
            SandboxImageCommand.self,
            SandboxProfileCommand.self,
            SandboxTrafficCommand.self,
            SandboxNetworkCommand.self,
            SandboxNetPolicyCommand.self,
            SandboxTraceCommand.self,
        ],
        defaultSubcommand: SandboxListCommand.self,
        aliases: ["sbx", "container"]
    )

    public init() {}
}

// MARK: - `limen sandbox system`

public struct SandboxSystemCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "system",
        abstract: "Check status, start, or stop the native Apple Container service.",
        subcommands: [
            SandboxSystemStatusCommand.self,
            SandboxSystemStartCommand.self,
            SandboxSystemStopCommand.self,
        ],
        defaultSubcommand: SandboxSystemStatusCommand.self
    )

    public init() {}
}

public struct SandboxSystemStatusCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "status",
        abstract: "Report Apple Container CLI and API server availability."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let state = AppleContainerService.detectRuntime()
        if json {
            try JSONOutput.printJSON(state)
            return
        }
        let statusColor: String
        switch state.status {
        case .ready: statusColor = style.green("READY")
        case .serviceStopped: statusColor = style.yellow("SERVICE STOPPED")
        case .notInstalled: statusColor = style.red("NOT INSTALLED")
        case .unsupportedPlatform: statusColor = style.dim("UNSUPPORTED")
        }
        print(style.bold("Apple Container Runtime: ") + statusColor)
        if let version = state.version { print("  Version : \(version)") }
        if let path = state.binaryPath { print("  Binary  : \(path)") }
        print("  Detail  : \(state.detail)")
        if let hint = state.installHint {
            print("  Hint    : \(style.cyan(hint))")
        }
    }
}

public struct SandboxSystemStartCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "start",
        abstract: "Start the Apple Container API server (passes --enable-kernel-install by default)."
    )

    @Flag(name: .long, help: "Pass --disable-kernel-install instead of auto-installing the default kernel.")
    var noKernelInstall: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = AppleContainerService.startSystemService(enableKernelInstall: !noKernelInstall)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

public struct SandboxSystemStopCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "stop",
        abstract: "Stop the Apple Container API server."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = AppleContainerService.stopSystemService()
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

// MARK: - `limen sandbox presets`

public struct SandboxPresetsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "presets",
        abstract: "List built-in security presets and their default resource/isolation controls."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    struct PresetDescriptor: Encodable {
        let id: String
        let title: String
        let summary: String
        let cpus: Int
        let memoryMB: Int
        let readOnlyRootFS: Bool
        let networkMode: String
        let disableDNS: Bool
        let dropCapabilities: [String]
        let defaultWorkspaceReadOnly: Bool?
    }

    public func run() async throws {
        let items = SandboxSecurityPreset.allCases.map { preset -> PresetDescriptor in
            let sample = AgentSandboxConfig.fromPreset(preset, name: "example", workspacePath: "/path/to/repo")
            let wsRO = sample.mounts.first?.readOnly
            return PresetDescriptor(
                id: preset.rawValue,
                title: preset.title,
                summary: preset.summary,
                cpus: sample.cpus,
                memoryMB: sample.memoryMB,
                readOnlyRootFS: sample.readOnlyRootFS,
                networkMode: sample.networkMode.rawValue,
                disableDNS: sample.disableDNS,
                dropCapabilities: sample.dropCapabilities,
                defaultWorkspaceReadOnly: wsRO
            )
        }
        if json {
            try JSONOutput.printJSON(items)
            return
        }
        let style = ANSIStyle.standard
        print(style.bold(style.cyan("LIMEN AGENT SANDBOX PRESETS")))
        for p in items {
            print("  \(style.bold(p.id))  —  \(p.title) (\(p.cpus) vCPU, \(p.memoryMB) MB, net=\(p.networkMode), ro=\(p.readOnlyRootFS), no-dns=\(p.disableDNS))")
            print("    \(style.dim(p.summary))")
        }
    }
}

// MARK: - `limen sandbox run`

enum SandboxPresetArg: String, ExpressibleByArgument, CaseIterable {
    case airgapped
    case workspaceRO = "workspace-ro"
    case workspaceRW = "workspace-rw"
    case custom

    var modelValue: SandboxSecurityPreset {
        switch self {
        case .airgapped: return .airgapped
        case .workspaceRO: return .workspaceRO
        case .workspaceRW: return .workspaceRW
        case .custom: return .custom
        }
    }
}

public struct SandboxRunCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "run",
        abstract: "Create and start (or dry-run preview) a policy-validated agent sandbox VM."
    )

    @Option(name: .long, help: "Load a saved custom sandbox profile (<name>) as the starting configuration & PF policy.")
    var profile: String?

    @Option(name: .long, help: "Save the resulting configuration & PF policy as a reusable profile (<name>).")
    var saveProfile: String?

    @Option(name: .long, help: "Security preset: airgapped, workspace-ro, workspace-rw, or custom.")
    var preset: SandboxPresetArg = .airgapped

    @Option(name: .long, help: "Sandbox name/ID (defaults to an auto-generated timestamped ID).")
    var name: String?

    @Option(name: .long, help: "OCI image reference (default: alpine:latest).")
    var image: String = "alpine:latest"

    @Option(name: .long, help: "Agent identifier stored in provenance labels & trace ledger.")
    var agent: String = "agent"

    @Option(name: .long, help: "Session identifier for trace correlation.")
    var session: String = ""

    @Option(name: .long, help: "Short description of the sandbox purpose.")
    var purpose: String = ""

    @Option(name: .long, help: "Override CPU count (1-32).")
    var cpus: Int?

    @Option(name: .long, help: "Override memory in MiB (256-65536).")
    var memoryMb: Int?

    @Option(name: .long, help: "Host workspace path to bind-mount at /workspace.")
    var workspace: String?

    @Option(name: .long, help: "Extra bind mount as <host>:<container>[:ro|rw] (repeatable).")
    var mount: [String] = []

    @Flag(name: .long, help: "Mount root filesystem read-only.")
    var readOnly: Bool = false

    @Flag(name: .long, help: "Allow writable root filesystem (overrides read-only preset).")
    var writableRootfs: Bool = false

    @Option(name: .long, help: "Network mode: internal, default, or a custom network name.")
    var network: String?

    @Flag(name: .long, help: "Disable DNS resolution inside the sandbox (--no-dns).")
    var noDns: Bool = false

    @Option(name: .long, help: "DNS nameserver IP (repeatable).")
    var dns: [String] = []

    @Option(name: .long, help: "Default DNS domain inside the sandbox (--dns-domain).")
    var dnsDomain: String?

    @Option(name: .long, help: "DNS search domain (repeatable, --dns-search).")
    var dnsSearch: [String] = []

    @Option(name: .long, help: "Publish port as [host-ip:]host:container[/tcp|udp] (repeatable, default host-ip 127.0.0.1).")
    var publish: [String] = []

    @Option(name: .long, help: "Publish host Unix socket into container as <host-path>:<container-path> (repeatable).")
    var publishSocket: [String] = []

    @Option(name: .long, help: "Initial PF egress mode saved for this sandbox: unrestricted, https-only, allowlist, quarantined.")
    var egress: SandboxEgressModeArg?

    @Flag(name: .long, help: "Attach Anti-SSRF private LAN block policy (10/8, 172.16/12, 192.168/16, 169.254/16).")
    var blockLan: Bool = false

    @Option(name: .long, help: "Attach an initial outbound ALLOW rule as <target>[:port[/proto]] (repeatable).")
    var allowEgress: [String] = []

    @Option(name: .long, help: "Attach an initial outbound BLOCK rule as <target>[:port[/proto]] (repeatable).")
    var blockEgress: [String] = []

    @Option(name: .long, help: "Linux capability to drop (repeatable, e.g. ALL, CAP_NET_RAW).")
    var capDrop: [String] = []

    @Option(name: .long, help: "Linux capability to add (repeatable).")
    var capAdd: [String] = []

    @Option(name: .long, help: "Environment variable KEY=VALUE (repeatable; sensitive values are redacted in logs).")
    var env: [String] = []

    @Option(name: .long, help: "Initial working directory inside the container.")
    var workdir: String?

    @Option(name: .long, help: "User (name|uid[:gid]) inside the container.")
    var user: String?

    @Flag(name: .long, help: "Enable Rosetta x86_64 emulation inside the container.")
    var rosetta: Bool = false

    @Flag(name: .long, help: "Forward host SSH agent socket into the container.")
    var ssh: Bool = false

    @Flag(name: .long, help: "Remove container automatically after stop (--rm).")
    var rm: Bool = false

    @Option(name: .long, help: "Auto-expire TTL lease after which the sandbox is reaped (e.g. 30m, 2h, 900s).")
    var ttl: String?

    @Flag(name: .long, help: "Create the container without starting it immediately.")
    var createOnly: Bool = false

    @Flag(name: .long, help: "Validate policy and print generated `container` arguments without launching.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    @Argument(parsing: .captureForPassthrough, help: "Optional init command overriding the default idle loop.")
    var command: [String] = []

    public init() {}

    public func run() async throws {
        let resolvedName = name?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            ?? "agent-sbx-\(Int(Date().timeIntervalSince1970) % 1_000_000)"

        var config: AgentSandboxConfig
        var loadedProfilePolicy: SandboxNetworkPolicy? = nil

        if let profileName = profile?.trimmingCharacters(in: .whitespacesAndNewlines), !profileName.isEmpty {
            guard let saved = SandboxProfileStore.shared.profile(named: profileName) else {
                throw ValidationError("Saved sandbox profile '\(profileName)' not found. Run `limen sandbox profile list`.")
            }
            config = saved.config
            config.name = resolvedName
            if agent != "agent" { config.agentId = agent }
            if !session.isEmpty { config.sessionId = session }
            if !purpose.isEmpty { config.purpose = purpose }
            if image != "alpine:latest" { config.image = image }
            if let ws = workspace?.trimmingCharacters(in: .whitespacesAndNewlines), !ws.isEmpty {
                config.mounts.removeAll { $0.containerPath == "/workspace" }
                let ro = (config.preset != .workspaceRW)
                config.mounts.insert(SandboxMount(hostPath: ws, containerPath: "/workspace", readOnly: ro), at: 0)
                if config.workdir == "/" { config.workdir = "/workspace" }
            }
            loadedProfilePolicy = saved.networkPolicy
            loadedProfilePolicy?.sandboxName = resolvedName
        } else {
            config = AgentSandboxConfig.fromPreset(
                preset.modelValue,
                name: resolvedName,
                image: image,
                workspacePath: workspace,
                agentId: agent,
                sessionId: session,
                purpose: purpose
            )
        }

        if let cpus { config.cpus = cpus }
        if let memoryMb { config.memoryMB = memoryMb }
        if readOnly { config.readOnlyRootFS = true }
        if writableRootfs { config.readOnlyRootFS = false }

        if let net = network?.trimmingCharacters(in: .whitespacesAndNewlines), !net.isEmpty {
            switch net.lowercased() {
            case "internal":
                config.networkMode = .internalOnly
            case "default":
                config.networkMode = .defaultVMNet
            default:
                config.networkMode = .custom
                config.customNetworkName = net
            }
        }

        if noDns { config.disableDNS = true }
        if !dns.isEmpty {
            config.disableDNS = false
            config.dnsServers = dns
        }
        if let dnsDomain, !dnsDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            config.disableDNS = false
            config.dnsDomain = dnsDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if !dnsSearch.isEmpty {
            config.disableDNS = false
            config.dnsSearchDomains = dnsSearch
        }

        for spec in mount {
            let parsed = try SandboxCLIHelpers.parseMountSpec(spec)
            config.mounts.append(parsed)
        }
        for spec in publish {
            let parsed = try SandboxCLIHelpers.parsePublishSpec(spec)
            config.publishedPorts.append(parsed)
        }
        for spec in publishSocket {
            let parts = spec.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else {
                throw ValidationError("Invalid --publish-socket '\(spec)'. Expected <host-path>:<container-path>.")
            }
            config.publishedSockets.append(SandboxSocketPublish(hostPath: parts[0], containerPath: parts[1]))
        }

        var initialPolicy: SandboxNetworkPolicy? = loadedProfilePolicy
        if egress != nil || blockLan || !allowEgress.isEmpty || !blockEgress.isEmpty {
            var pol = initialPolicy ?? SandboxNetworkPolicy(
                sandboxName: resolvedName,
                egressMode: .unrestricted,
                blockPrivateLAN: false,
                allowDNS: !config.disableDNS
            )
            if let egress { pol.egressMode = egress.modelValue }
            if blockLan { pol.blockPrivateLAN = true }
            for spec in allowEgress {
                pol.rules.append(try SandboxNetworkRule.parseSpec(spec, action: .allow, direction: .egress).get())
            }
            for spec in blockEgress {
                pol.rules.append(try SandboxNetworkRule.parseSpec(spec, action: .block, direction: .egress).get())
            }
            initialPolicy = pol.resolvingHostTargets()
        } else if let pol = initialPolicy {
            initialPolicy = pol.resolvingHostTargets()
        }

        if let saveName = saveProfile?.trimmingCharacters(in: .whitespacesAndNewlines), !saveName.isEmpty {
            let prof = SavedSandboxProfile(name: saveName, summary: purpose, config: config, networkPolicy: initialPolicy)
            if case .failure(let err) = SandboxProfileStore.shared.save(prof) {
                throw ValidationError(err.localizedDescription)
            }
        }
        if !capDrop.isEmpty { config.dropCapabilities = capDrop }
        if !capAdd.isEmpty { config.addCapabilities = capAdd }
        for item in env {
            let (k, v) = try SandboxCLIHelpers.parseEnvPair(item)
            config.environment[k] = v
        }
        if let workdir { config.workdir = workdir }
        if let user { config.user = user }
        if rosetta { config.rosetta = true }
        if ssh { config.forwardSSHAgent = true }
        if rm { config.autoRemove = true }
        if let ttl {
            config.ttlSeconds = try AppleContainerService.parseTTLDuration(ttl).get()
        }

        let cleanedCmd = command.first == "--" ? Array(command.dropFirst()) : command
        if !cleanedCmd.isEmpty {
            config.command = cleanedCmd
        }

        let res = AppleContainerService.launchSandbox(
            config: config,
            startImmediately: !createOnly,
            dryRun: dryRun
        )
        switch res {
        case .success(let launch):
            if !launch.dryRun, var pol = initialPolicy {
                if case .success(let inst) = AppleContainerService.inspectSandbox(name: launch.name) {
                    pol.vmIPAddress = inst.ipAddress
                    pol.gatewayIP = inst.gateway
                }
                SandboxNetworkPolicyStore.shared.upsert(pol)
            }
            if json {
                try JSONOutput.printJSON(launch)
            } else if launch.dryRun {
                print("DRY RUN — policy valid (sha256: \(launch.configSHA256.prefix(16))…)")
                print(launch.commandPreview)
                if let pol = initialPolicy {
                    let previewPF = pol.renderPFRules(overrideVMIP: "192.168.64.2", overrideGateway: "192.168.64.1")
                    if !previewPF.isEmpty {
                        print("\nPF POLICY PREVIEW (sample VM IP 192.168.64.2):")
                        print(previewPF.joined(separator: "\n"))
                    }
                }
            } else {
                print("Launched sandbox '\(launch.name)' [\(launch.preset.rawValue)] on network '\(launch.network)' (sha256: \(launch.configSHA256.prefix(16))…)")
                if let out = launch.output, !out.isEmpty {
                    print(out)
                }
                if initialPolicy != nil {
                    print("Saved per-sandbox PF network policy. Run `limen sandbox net-policy show \(launch.name)` or pass `--apply` with sudo to enforce.")
                }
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

// MARK: - `limen sandbox list`

public struct SandboxListCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List Apple Container sandboxes with provenance labels, vmnet IP, and resource stats.",
        aliases: ["ls"]
    )

    @Flag(name: [.short, .long], help: "Include stopped containers.")
    var all: Bool = false

    @Flag(name: .long, help: "Show only Limen-managed agent sandboxes.")
    var managedOnly: Bool = false

    @Flag(name: .long, help: "Skip live `container stats` collection.")
    var noStats: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let res = AppleContainerService.listSandboxes(
            includeStopped: all,
            managedOnly: managedOnly,
            includeStats: !noStats
        )
        switch res {
        case .success(let items):
            if json {
                try JSONOutput.printJSON(items)
                return
            }
            guard !items.isEmpty else {
                print(style.dim("No containers found."))
                return
            }
            let cols = [
                TableColumn("NAME", minWidth: 12, maxWidth: 26),
                TableColumn("STATUS", minWidth: 8),
                TableColumn("PRESET", minWidth: 10, maxWidth: 14),
                TableColumn("AGENT", minWidth: 8, maxWidth: 14),
                TableColumn("NETWORK/IP", minWidth: 14, maxWidth: 24),
                TableColumn("RESOURCES", minWidth: 12, maxWidth: 18),
                TableColumn("IMAGE"),
            ]
            let rows = items.map { s -> [String] in
                let netStr = [s.networkName, s.ipAddress].compactMap { $0 }.joined(separator: " ")
                let memMB = s.memoryBytes > 0 ? "\(s.memoryBytes / (1024 * 1024))M" : "-"
                let resStr = "\(s.cpus)c / \(memMB)"
                let st = s.isRunning ? style.green(s.status) : style.dim(s.status)
                return [s.id, st, s.preset ?? (s.isLimenManaged ? "managed" : "-"), s.agentId ?? "-", netStr.isEmpty ? "-" : netStr, resStr, s.image]
            }
            print(TableFormatter.render(columns: cols, rows: rows, style: style))
        case .failure(let err):
            if json {
                try SandboxCLIHelpers.printErrorJSON(err.localizedDescription)
            } else {
                fputs("Error: \(err.localizedDescription)\n", stderr)
            }
            throw ExitCode.failure
        }
    }
}

// MARK: - `limen sandbox inspect`

public struct SandboxInspectCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "inspect",
        abstract: "Inspect a sandbox's resources, mounts, vmnet IP, and provenance labels."
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        switch AppleContainerService.inspectSandbox(name: name) {
        case .success(let s):
            if json {
                try JSONOutput.printJSON(s)
                return
            }
            print(style.bold(s.id) + "  [\(s.isRunning ? style.green(s.status) : style.dim(s.status))]")
            print("  Image    : \(s.image)")
            print("  Managed  : \(s.isLimenManaged ? "yes" : "no")" + (s.preset.map { " (\($0))" } ?? ""))
            if let agent = s.agentId { print("  Agent    : \(agent)" + (s.sessionId.map { " (session: \($0))" } ?? "")) }
            if let purpose = s.purpose, !purpose.isEmpty { print("  Purpose  : \(purpose)") }
            print("  Limits   : \(s.cpus) vCPU • \(s.memoryBytes / (1024 * 1024)) MB RAM • rootfs=\(s.readOnlyRootFS ? "ro" : "rw")")
            print("  Network  : \(s.networkName ?? "-") • IP=\(s.ipAddress ?? "-") • GW=\(s.gateway ?? "-")")
            if let sha = s.configSHA256 { print("  Policy   : sha256:\(sha)") }
            if !s.mounts.isEmpty {
                print("  Mounts   :")
                for m in s.mounts { print("    • \(m)") }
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
}

// MARK: - `limen sandbox exec`

public struct SandboxExecCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "exec",
        abstract: "Execute a command inside a running sandbox and append an immutable trace entry."
    )

    @Argument(help: "Running sandbox name/ID.")
    var name: String

    @Option(name: .long, help: "Working directory inside the sandbox.")
    var workdir: String?

    @Option(name: .long, help: "User (name|uid[:gid]) inside the sandbox.")
    var user: String?

    @Option(name: .long, help: "Environment variable KEY=VALUE (repeatable).")
    var env: [String] = []

    @Option(name: .long, help: "Agent ID to record on the trace event.")
    var agent: String?

    @Option(name: .long, help: "Session ID to record on the trace event.")
    var session: String?

    @Option(name: .long, help: "Command timeout in seconds (default: 60).")
    var timeout: Double = 60.0

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    @Argument(parsing: .captureForPassthrough, help: "Command and arguments to execute (prefix with `--`).")
    var command: [String] = []

    public init() {}

    public func run() async throws {
        let cleaned = command.first == "--" ? Array(command.dropFirst()) : command
        var envMap: [String: String] = [:]
        for item in env {
            let (k, v) = try SandboxCLIHelpers.parseEnvPair(item)
            envMap[k] = v
        }

        let res = AppleContainerService.execInSandbox(
            name: name,
            command: cleaned,
            workdir: workdir,
            user: user,
            env: envMap,
            agentId: agent,
            sessionId: session,
            timeoutSeconds: max(1.0, timeout)
        )

        switch res {
        case .success(let execResult):
            if json {
                try JSONOutput.printJSON(execResult)
                return
            }
            if !execResult.stdout.isEmpty {
                print(execResult.stdout, terminator: execResult.stdout.hasSuffix("\n") ? "" : "\n")
            }
            if !execResult.stderr.isEmpty {
                fputs(execResult.stderr + (execResult.stderr.hasSuffix("\n") ? "" : "\n"), stderr)
            }
            if execResult.exitCode != 0 {
                throw ExitCode(execResult.exitCode)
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
}

// MARK: - `limen sandbox logs` & `stats`

public struct SandboxLogsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "logs",
        abstract: "Fetch or tail stdio or VM boot logs from a sandbox."
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Option(name: [.customShort("n"), .long], help: "Number of trailing log lines (default: 200; 0 for all).")
    var tail: Int = 200

    @Option(name: .long, help: "Case-insensitive substring filter applied to log lines.")
    var grep: String?

    @Option(name: .long, help: "Bounded live follow duration in seconds (0 = instant snapshot, max 120).")
    var followSeconds: Int = 0

    @Flag(name: .long, help: "Fetch VM boot log instead of stdio.")
    var boot: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let boundedFollow = max(0, min(120, followSeconds))
        let filterNeedle = grep?.trimmingCharacters(in: .whitespacesAndNewlines)

        func applyFilter(_ raw: String) -> String {
            guard let filterNeedle, !filterNeedle.isEmpty else { return raw }
            return raw
                .split(whereSeparator: \.isNewline)
                .filter { $0.localizedCaseInsensitiveContains(filterNeedle) }
                .joined(separator: "\n")
        }

        if boundedFollow > 0 && !json {
            let deadline = Date().addingTimeInterval(TimeInterval(boundedFollow))
            var previousLinesCount = 0
            var firstPass = true
            while true {
                if case .success(let text) = AppleContainerService.fetchLogs(name: name, tail: firstPass ? tail : 0, bootLog: boot) {
                    let allLines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
                    if firstPass {
                        let filtered = applyFilter(text)
                        if !filtered.isEmpty {
                            print(filtered, terminator: filtered.hasSuffix("\n") ? "" : "\n")
                        }
                        if case .success(let fullText) = AppleContainerService.fetchLogs(name: name, tail: 0, bootLog: boot) {
                            previousLinesCount = fullText.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).count
                        } else {
                            previousLinesCount = allLines.count
                        }
                        firstPass = false
                    } else if allLines.count > previousLinesCount {
                        let delta = allLines.dropFirst(max(0, previousLinesCount - 1)).joined(separator: "\n")
                        let filtered = applyFilter(delta)
                        if !filtered.isEmpty {
                            print(filtered, terminator: filtered.hasSuffix("\n") ? "" : "\n")
                        }
                        previousLinesCount = allLines.count
                    }
                }
                if Date() >= deadline { break }
                try await Task.sleep(nanoseconds: 1_000_000_000)
            }
            return
        }

        if boundedFollow > 0 && json {
            try await Task.sleep(nanoseconds: UInt64(boundedFollow) * 1_000_000_000)
        }

        switch AppleContainerService.fetchLogs(name: name, tail: tail, bootLog: boot) {
        case .success(let rawText):
            let text = applyFilter(rawText)
            if json {
                struct LogsPayload: Encodable {
                    let name: String
                    let bootLog: Bool
                    let lineCount: Int
                    let logs: String
                }
                let lineCount = text.isEmpty ? 0 : text.split(whereSeparator: \.isNewline).count
                try JSONOutput.printJSON(LogsPayload(name: name, bootLog: boot, lineCount: lineCount, logs: text))
            } else {
                if !text.isEmpty {
                    print(text, terminator: text.hasSuffix("\n") ? "" : "\n")
                }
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
}

public struct SandboxStatsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "stats",
        abstract: "Show live CPU, memory, and network stats for running sandboxes."
    )

    @Argument(help: "Optional sandbox name filter.")
    var name: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        switch AppleContainerService.listSandboxes(includeStopped: false, managedOnly: false, includeStats: true) {
        case .success(let items):
            let filtered = name.map { n in items.filter { $0.id == n } } ?? items
            if json {
                try JSONOutput.printJSON(filtered)
                return
            }
            guard !filtered.isEmpty else {
                print("No running sandboxes.")
                return
            }
            for s in filtered {
                let memUsed = s.memoryUsageBytes.map { LimenCore.formatBytes($0) } ?? "-"
                let memLim = s.memoryBytes > 0 ? LimenCore.formatBytes(s.memoryBytes) : "-"
                let rx = s.networkRxBytes.map { LimenCore.formatBytes($0) } ?? "-"
                let tx = s.networkTxBytes.map { LimenCore.formatBytes($0) } ?? "-"
                print("  \(s.id): mem=\(memUsed)/\(memLim)  rx=\(rx)  tx=\(tx)  procs=\(s.numProcesses.map(String.init) ?? "-")")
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
}

// MARK: - `limen sandbox start`

public struct SandboxStartCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "start",
        abstract: "Start an existing stopped or created sandbox."
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = AppleContainerService.startSandbox(name: name)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

// MARK: - `limen sandbox stop` & `rm`

public struct SandboxStopCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "stop",
        abstract: "Stop a running sandbox."
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Option(name: [.short, .long], help: "Seconds to wait before force-killing (default: 5).")
    var time: Int = 5

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        try SandboxCLIHelpers.emitActionResult(AppleContainerService.stopSandbox(name: name, timeoutSeconds: time), json: json)
    }
}

public struct SandboxRemoveCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "rm",
        abstract: "Delete a sandbox.",
        aliases: ["delete"]
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Flag(name: [.short, .long], help: "Force delete even if running.")
    var force: Bool = false

    @Flag(name: .shortAndLong, help: "Skip confirmation prompt.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if !yes && !json {
            guard try SharedHelpers.confirmOrFailNonInteractive("Delete sandbox '\(name)'\(force ? " (force)" : "")?") else {
                print("Cancelled.")
                return
            }
        }
        try SandboxCLIHelpers.emitActionResult(AppleContainerService.deleteSandbox(name: name, force: force), json: json)
    }
}

// MARK: - `limen sandbox quarantine` (PF Anchor Integration)

public struct SandboxQuarantineCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "quarantine",
        abstract: "Block a sandbox VM's vmnet IP inside PF anchor com.apple/limen.defense."
    )

    @Argument(help: "Sandbox name/ID.")
    var name: String

    @Flag(name: .long, help: "Preview the PF quarantine rule without invoking sudo pfctl.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard case .success(let instance) = AppleContainerService.inspectSandbox(name: name) else {
            let msg = "Could not inspect sandbox '\(name)'."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        guard let ip = instance.ipAddress, let validIP = FirewallContainmentService.validateIPOrCIDR(ip) else {
            let msg = "Sandbox '\(name)' has no valid blockable vmnet IP address (state: \(instance.status))."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }

        let rule = FirewallBlockRule(
            kind: .blockIP,
            target: validIP,
            proto: "any",
            reason: "Quarantined agent sandbox '\(name)'"
        )
        let pfText = FirewallContainmentService.renderPFAnchorRules(rules: [rule], lockdownEnabled: false)

        if dryRun {
            if json {
                struct QuarantineDryRun: Encodable {
                    let dryRun: Bool
                    let sandbox: String
                    let vmIP: String
                    let anchor: String
                    let rules: String
                }
                try JSONOutput.printJSON(QuarantineDryRun(
                    dryRun: true,
                    sandbox: name,
                    vmIP: validIP,
                    anchor: FirewallContainmentService.pfAnchorName,
                    rules: pfText
                ))
            } else {
                print(pfText, terminator: "")
            }
            return
        }

        let res = FirewallContainmentService.applyAnchorRules(rules: [rule], lockdownEnabled: false, password: nil)
        if case .success = res {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: name,
                agentId: instance.agentId,
                sessionId: instance.sessionId,
                eventType: .pfQuarantined,
                summary: "Quarantined sandbox VM IP \(validIP) in PF anchor \(FirewallContainmentService.pfAnchorName)",
                vmIPAddress: validIP
            ))
        }
        try DefenseHelpers.handlePFResult(res, json: json)
    }
}

// MARK: - `limen sandbox trace`

public struct SandboxTraceCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "trace",
        abstract: "View or clear the persistent sandbox action & exec trace ledger (NDJSON)."
    )

    @Argument(help: "Optional sandbox name filter.")
    var name: String?

    @Option(name: .long, help: "Filter by agent ID.")
    var agent: String?

    @Option(name: .shortAndLong, help: "Maximum trace entries to return (default: 50, 0 = all).")
    var limit: Int = 50

    @Flag(name: .long, help: "Clear trace events (scoped to <name> if provided).")
    var clear: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if clear {
            AppleContainerTraceStore.shared.clear(sandboxName: name)
            if json {
                struct ClearedPayload: Encodable {
                    let cleared: Bool
                    let sandbox: String?
                    let path: String
                }
                try JSONOutput.printJSON(ClearedPayload(cleared: true, sandbox: name, path: AppleContainerTraceStore.shared.path))
            } else {
                print("Cleared sandbox trace ledger\(name.map { " for '\($0)'" } ?? "").")
            }
            return
        }

        let events = AppleContainerTraceStore.shared.load(sandboxName: name, agentId: agent, limit: limit)
        if json {
            try JSONOutput.printJSON(events)
            return
        }
        let style = ANSIStyle.standard
        guard !events.isEmpty else {
            print(style.dim("No sandbox trace entries found (\(AppleContainerTraceStore.shared.path))."))
            return
        }
        let fmt = ISO8601DateFormatter()
        for ev in events {
            let ts = fmt.string(from: ev.timestamp)
            let code = ev.exitCode.map { " exit=\($0)" } ?? ""
            let dur = ev.durationMs.map { String(format: " %.0fms", $0) } ?? ""
            let agentTag = ev.agentId.map { " [\($0)]" } ?? ""
            print("  \(style.dim(ts))  [\(style.cyan(ev.eventType.rawValue.uppercased()))]  \(style.bold(ev.sandboxName))\(agentTag)\(code)\(dur)  —  \(ev.summary)")
        }
    }
}

// MARK: - Helpers

enum SandboxCLIHelpers {
    private struct OKPayload: Encodable {
        let ok: Bool
        let message: String
    }

    private struct ErrPayload: Encodable {
        let ok: Bool
        let error: String
    }

    static func emitActionResult(_ result: Result<String, SandboxServiceError>, json: Bool) throws {
        switch result {
        case .success(let msg):
            if json {
                try JSONOutput.printJSON(OKPayload(ok: true, message: msg))
            } else {
                print(msg)
            }
        case .failure(let err):
            if json {
                try printErrorJSON(err.localizedDescription)
            } else {
                fputs("Error: \(err.localizedDescription)\n", stderr)
            }
            throw ExitCode.failure
        }
    }

    static func printErrorJSON(_ message: String) throws {
        try JSONOutput.printJSON(ErrPayload(ok: false, error: message))
    }

    static func parseMountSpec(_ spec: String) throws -> SandboxMount {
        let parts = spec.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2 || parts.count == 3 else {
            throw ValidationError("Invalid --mount '\(spec)'. Expected <host-path>:<container-path>[:ro|rw].")
        }
        var readOnly = true
        if parts.count == 3 {
            let mode = parts[2].lowercased()
            if mode == "ro" || mode == "readonly" {
                readOnly = true
            } else if mode == "rw" || mode == "readwrite" {
                readOnly = false
            } else {
                throw ValidationError("Invalid mount mode '\(parts[2])' in '\(spec)'. Use 'ro' or 'rw'.")
            }
        }
        return SandboxMount(hostPath: parts[0], containerPath: parts[1], readOnly: readOnly)
    }

    static func parsePublishSpec(_ spec: String) throws -> SandboxPortPublish {
        let protoParts = spec.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard protoParts.count == 1 || protoParts.count == 2 else {
            throw ValidationError("Invalid --publish '\(spec)'.")
        }
        let proto = protoParts.count == 2 ? protoParts[1].lowercased() : "tcp"
        let addrParts = protoParts[0].split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        let hostAddr: String
        let hostPortStr: String
        let containerPortStr: String
        if addrParts.count == 2 {
            hostAddr = "127.0.0.1"
            hostPortStr = addrParts[0]
            containerPortStr = addrParts[1]
        } else if addrParts.count == 3 {
            hostAddr = addrParts[0]
            hostPortStr = addrParts[1]
            containerPortStr = addrParts[2]
        } else {
            throw ValidationError("Invalid --publish '\(spec)'. Expected [host-ip:]host-port:container-port[/tcp|udp].")
        }
        guard let hp = UInt16(hostPortStr), let cp = UInt16(containerPortStr), hp > 0, cp > 0 else {
            throw ValidationError("Invalid port numbers in --publish '\(spec)'.")
        }
        return SandboxPortPublish(hostAddress: hostAddr, hostPort: hp, containerPort: cp, proto: proto)
    }

    static func parseEnvPair(_ raw: String) throws -> (String, String) {
        guard let eq = raw.firstIndex(of: "=") else {
            throw ValidationError("Invalid --env '\(raw)'. Expected KEY=VALUE.")
        }
        let key = String(raw[..<eq])
        let val = String(raw[raw.index(after: eq)...])
        guard !key.isEmpty else {
            throw ValidationError("Environment key cannot be empty in '\(raw)'.")
        }
        return (key, val)
    }
}

private extension String {
    var nonEmpty: String? {
        isEmpty ? nil : self
    }
}
