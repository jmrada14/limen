//
//  SandboxProjectSpecService.swift
//  limen
//
//  Declarative repo-level Agent Sandbox specification (`limen-sandbox.json` / `.limen/sandbox.json`)
//  and automatic TTL lease reaper (`limen sandbox reap` + Desktop background reaper).
//

import Foundation

// MARK: - Declarative Project Spec Models

public struct SandboxProjectSpec: Codable, Equatable, Sendable {
    public static let defaultFileName = "limen-sandbox.json"
    public static let alternateRelativePath = ".limen/sandbox.json"

    public var schemaVersion: Int
    public var name: String
    public var summary: String
    public var ttl: String?
    public var config: AgentSandboxConfig
    public var networkPolicy: SandboxNetworkPolicy?
    public var stageIn: [SandboxStageMapping]
    public var postCreateCommand: [String]?

    nonisolated public init(
        schemaVersion: Int = 1,
        name: String,
        summary: String = "",
        ttl: String? = nil,
        config: AgentSandboxConfig,
        networkPolicy: SandboxNetworkPolicy? = nil,
        stageIn: [SandboxStageMapping] = [],
        postCreateCommand: [String]? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.name = name
        self.summary = summary
        self.ttl = ttl
        self.config = config
        self.networkPolicy = networkPolicy
        self.stageIn = stageIn
        self.postCreateCommand = postCreateCommand
    }

    nonisolated public func specSHA256() -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        let data = (try? enc.encode(self)) ?? Data()
        return HostSecurityAuditor.sha256Hex(data: data)
    }
}

public struct SandboxSpecValidationReport: Codable, Equatable, Sendable {
    public let valid: Bool
    public let specPath: String
    public let resolvedName: String
    public let specSHA256: String
    public let configSHA256: String
    public let ttlSeconds: Int?
    public let resolvedMounts: [String]
    public let stagedInCount: Int
    public let pfRulesPreview: [String]
    public let commandPreview: String
    public let issues: [String]

    nonisolated public init(
        valid: Bool,
        specPath: String,
        resolvedName: String,
        specSHA256: String,
        configSHA256: String,
        ttlSeconds: Int?,
        resolvedMounts: [String],
        stagedInCount: Int,
        pfRulesPreview: [String],
        commandPreview: String,
        issues: [String]
    ) {
        self.valid = valid
        self.specPath = specPath
        self.resolvedName = resolvedName
        self.specSHA256 = specSHA256
        self.configSHA256 = configSHA256
        self.ttlSeconds = ttlSeconds
        self.resolvedMounts = resolvedMounts
        self.stagedInCount = stagedInCount
        self.pfRulesPreview = pfRulesPreview
        self.commandPreview = commandPreview
        self.issues = issues
    }
}

public struct SandboxSpecUpResult: Codable, Equatable, Sendable {
    public let specPath: String
    public let specSHA256: String
    public let launch: SandboxLaunchResult
    public let ttlSeconds: Int?
    public let stagedInPaths: [String]
    public let networkPolicySaved: Bool
    public let postCreateExitCode: Int32?

    nonisolated public init(
        specPath: String,
        specSHA256: String,
        launch: SandboxLaunchResult,
        ttlSeconds: Int?,
        stagedInPaths: [String],
        networkPolicySaved: Bool,
        postCreateExitCode: Int32?
    ) {
        self.specPath = specPath
        self.specSHA256 = specSHA256
        self.launch = launch
        self.ttlSeconds = ttlSeconds
        self.stagedInPaths = stagedInPaths
        self.networkPolicySaved = networkPolicySaved
        self.postCreateExitCode = postCreateExitCode
    }
}

public struct SandboxReapReport: Codable, Equatable, Sendable {
    public let dryRun: Bool
    public let checkedAt: Date
    public let expiredSandboxes: [String]
    public let reapedSandboxes: [String]
    public let errors: [String]

    nonisolated public init(
        dryRun: Bool,
        checkedAt: Date = Date(),
        expiredSandboxes: [String],
        reapedSandboxes: [String],
        errors: [String]
    ) {
        self.dryRun = dryRun
        self.checkedAt = checkedAt
        self.expiredSandboxes = expiredSandboxes
        self.reapedSandboxes = reapedSandboxes
        self.errors = errors
    }
}

// MARK: - AppleContainerService Extensions (TTL Parsing, Project Spec & Auto-Reaper)

extension AppleContainerService {
    /// Parses a human-readable TTL lease string (`"90s"`, `"15m"`, `"30m"`, `"2h"`, `"1d"`, or integer seconds)
    /// into validated seconds (`30 ... 604800`).
    nonisolated public static func parseTTLDuration(_ raw: String) -> Result<Int, SandboxServiceError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else {
            return .failure(.validationFailed("TTL duration cannot be empty (examples: 15m, 2h, 900s)."))
        }

        let multiplier: Int
        let numericPart: String
        if trimmed.hasSuffix("s") {
            multiplier = 1
            numericPart = String(trimmed.dropLast())
        } else if trimmed.hasSuffix("m") {
            multiplier = 60
            numericPart = String(trimmed.dropLast())
        } else if trimmed.hasSuffix("h") {
            multiplier = 3600
            numericPart = String(trimmed.dropLast())
        } else if trimmed.hasSuffix("d") {
            multiplier = 86_400
            numericPart = String(trimmed.dropLast())
        } else {
            multiplier = 1
            numericPart = trimmed
        }

        guard let value = Int(numericPart), value > 0 else {
            return .failure(.validationFailed("Invalid TTL '\(raw)'. Expected positive duration such as 15m, 2h, 1d, or 900s."))
        }
        let seconds = value * multiplier
        guard (30...(7 * 86_400)).contains(seconds) else {
            return .failure(.validationFailed("TTL '\(raw)' (\(seconds)s) must be between 30s and 7d (604800s)."))
        }
        return .success(seconds)
    }

    nonisolated public static func formatTTLDuration(_ seconds: Int) -> String {
        if seconds <= 0 { return "expired" }
        if seconds >= 86_400 {
            let d = seconds / 86_400
            let h = (seconds % 86_400) / 3600
            return h > 0 ? "\(d)d \(h)h" : "\(d)d"
        }
        if seconds >= 3600 {
            let h = seconds / 3600
            let m = (seconds % 3600) / 60
            return m > 0 ? "\(h)h \(m)m" : "\(h)h"
        }
        if seconds >= 60 {
            let m = seconds / 60
            let s = seconds % 60
            return s > 0 && m < 10 ? "\(m)m \(s)s" : "\(m)m"
        }
        return "\(seconds)s"
    }

    // MARK: - Project Spec Discovery, IO & Resolution

    nonisolated public static func discoverProjectSpecPath(
        explicitPath: String? = nil,
        inDirectory dir: String = FileManager.default.currentDirectoryPath
    ) -> String? {
        let fm = FileManager.default
        if let explicitPath, !explicitPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let expanded = (explicitPath.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
            if expanded.hasPrefix("/") {
                return expanded
            }
            return (dir as NSString).appendingPathComponent(expanded)
        }

        let primary = (dir as NSString).appendingPathComponent(SandboxProjectSpec.defaultFileName)
        if fm.fileExists(atPath: primary) { return primary }
        let alt = (dir as NSString).appendingPathComponent(SandboxProjectSpec.alternateRelativePath)
        if fm.fileExists(atPath: alt) { return alt }
        return nil
    }

    nonisolated public static func loadProjectSpec(at path: String) -> Result<SandboxProjectSpec, SandboxServiceError> {
        let expanded = (path.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        guard FileManager.default.fileExists(atPath: expanded) else {
            return .failure(.validationFailed("Sandbox spec file not found at '\(expanded)'. Run `limen sandbox init` to create one."))
        }
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: expanded))
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601
            let spec = try dec.decode(SandboxProjectSpec.self, from: data)
            return .success(spec)
        } catch {
            return .failure(.validationFailed("Failed to decode sandbox spec '\(expanded)': \(error.localizedDescription)"))
        }
    }

    nonisolated public static func saveProjectSpec(
        _ spec: SandboxProjectSpec,
        to path: String,
        overwrite: Bool = false
    ) -> Result<String, SandboxServiceError> {
        let expanded = (path.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        let parentDir = (expanded as NSString).deletingLastPathComponent
        if case .failure(let err) = validateHostMountPath(parentDir.isEmpty ? expanded : parentDir) {
            return .failure(err)
        }
        let fm = FileManager.default
        if fm.fileExists(atPath: expanded) && !overwrite {
            return .failure(.validationFailed("Spec file '\(expanded)' already exists. Pass --force to overwrite."))
        }
        do {
            if !parentDir.isEmpty && !fm.fileExists(atPath: parentDir) {
                try fm.createDirectory(atPath: parentDir, withIntermediateDirectories: true)
            }
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            enc.dateEncodingStrategy = .iso8601
            let data = try enc.encode(spec)
            try data.write(to: URL(fileURLWithPath: expanded), options: .atomic)
            return .success(expanded)
        } catch {
            return .failure(.commandFailed("Failed to write spec file '\(expanded)': \(error.localizedDescription)"))
        }
    }

    /// Resolves relative host paths in a `SandboxProjectSpec` against `baseDirectory` and validates
    /// every mount, socket, stage-in path, TTL, and PF rule against Limen's security guardrails.
    nonisolated public static func resolveProjectSpec(
        _ spec: SandboxProjectSpec,
        baseDirectory: String,
        overrideWorkspace: String? = nil,
        overrideTTL: String? = nil,
        overrideName: String? = nil
    ) -> Result<(config: AgentSandboxConfig, policy: SandboxNetworkPolicy?, stageIn: [SandboxStageMapping]), SandboxServiceError> {
        func resolveRelativeToBase(_ raw: String) -> String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            let expanded = (trimmed as NSString).expandingTildeInPath
            if expanded.hasPrefix("/") {
                return (expanded as NSString).standardizingPath
            }
            if trimmed == "." {
                return (baseDirectory as NSString).standardizingPath
            }
            return ((baseDirectory as NSString).appendingPathComponent(trimmed) as NSString).standardizingPath
        }

        var cfg = spec.config
        if let overrideName, !overrideName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            cfg.name = overrideName.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if cfg.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            cfg.name = spec.name.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        // Resolve relative mounts safely against spec directory (never allowing symlink/.. escape into ~/.ssh or /etc).
        cfg.mounts = cfg.mounts.map { m in
            SandboxMount(
                id: m.id,
                hostPath: resolveRelativeToBase(m.hostPath),
                containerPath: m.containerPath,
                readOnly: m.readOnly
            )
        }

        if let overrideWorkspace, !overrideWorkspace.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let resolvedWS = resolveRelativeToBase(overrideWorkspace)
            cfg.mounts.removeAll { $0.containerPath == "/workspace" }
            let ro = (cfg.preset != .workspaceRW)
            cfg.mounts.insert(SandboxMount(hostPath: resolvedWS, containerPath: "/workspace", readOnly: ro), at: 0)
            if cfg.workdir == "/" { cfg.workdir = "/workspace" }
        }

        cfg.publishedSockets = cfg.publishedSockets.map { s in
            SandboxSocketPublish(
                id: s.id,
                hostPath: resolveRelativeToBase(s.hostPath),
                containerPath: s.containerPath
            )
        }

        let effectiveTTLString = overrideTTL ?? spec.ttl
        if let ttlStr = effectiveTTLString?.trimmingCharacters(in: .whitespacesAndNewlines), !ttlStr.isEmpty {
            switch parseTTLDuration(ttlStr) {
            case .success(let secs):
                cfg.ttlSeconds = secs
            case .failure(let err):
                return .failure(err)
            }
        }

        if case .failure(let err) = validateConfig(cfg) {
            return .failure(err)
        }

        var resolvedStageIn: [SandboxStageMapping] = []
        for item in spec.stageIn {
            let host = resolveRelativeToBase(item.hostPath)
            switch validateHostMountPath(host) {
            case .success(let validatedHost):
                guard item.containerPath.hasPrefix("/") else {
                    return .failure(.validationFailed("Spec stageIn containerPath '\(item.containerPath)' must start with '/'."))
                }
                resolvedStageIn.append(SandboxStageMapping(id: item.id, hostPath: validatedHost, containerPath: item.containerPath))
            case .failure(let err):
                return .failure(err)
            }
        }

        var policy = spec.networkPolicy
        policy?.sandboxName = cfg.name
        if let pol = policy {
            for rule in pol.rules {
                let trimmedTarget = rule.target.trimmingCharacters(in: .whitespacesAndNewlines)
                let isValid = rule.isAnyTarget
                    || FirewallContainmentService.validateIPOrCIDR(trimmedTarget) != nil
                    || SandboxNetworkPolicy.isValidHostname(trimmedTarget)
                guard isValid else {
                    return .failure(.validationFailed("Spec networkPolicy contains invalid target '\(rule.target)'."))
                }
            }
        }

        return .success((cfg, policy, resolvedStageIn))
    }

    nonisolated public static func validateProjectSpec(
        at path: String,
        overrideWorkspace: String? = nil,
        overrideTTL: String? = nil,
        overrideName: String? = nil
    ) -> Result<SandboxSpecValidationReport, SandboxServiceError> {
        let expanded = (path.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        let baseDir = (expanded as NSString).deletingLastPathComponent
        switch loadProjectSpec(at: expanded) {
        case .failure(let err):
            return .failure(err)
        case .success(let spec):
            switch resolveProjectSpec(
                spec,
                baseDirectory: baseDir.isEmpty ? FileManager.default.currentDirectoryPath : baseDir,
                overrideWorkspace: overrideWorkspace,
                overrideTTL: overrideTTL,
                overrideName: overrideName
            ) {
            case .failure(let err):
                return .success(SandboxSpecValidationReport(
                    valid: false,
                    specPath: expanded,
                    resolvedName: spec.name,
                    specSHA256: spec.specSHA256(),
                    configSHA256: "",
                    ttlSeconds: nil,
                    resolvedMounts: [],
                    stagedInCount: spec.stageIn.count,
                    pfRulesPreview: [],
                    commandPreview: "",
                    issues: [err.localizedDescription]
                ))
            case .success(let (cfg, policy, stageIn)):
                let args = (try? buildContainerArguments(for: cfg, startImmediately: true)) ?? []
                let preview = renderShellPreview(binaryPath: locateBinary() ?? "container", arguments: args)
                let pfPreview = policy?.renderPFRules(overrideVMIP: "192.168.64.2", overrideGateway: "192.168.64.1") ?? []
                let mounts = cfg.mounts.map { "\($0.hostPath):\($0.containerPath):\($0.readOnly ? "ro" : "rw")" }
                return .success(SandboxSpecValidationReport(
                    valid: true,
                    specPath: expanded,
                    resolvedName: cfg.name,
                    specSHA256: spec.specSHA256(),
                    configSHA256: cfg.configSHA256(),
                    ttlSeconds: cfg.ttlSeconds,
                    resolvedMounts: mounts,
                    stagedInCount: stageIn.count,
                    pfRulesPreview: pfPreview,
                    commandPreview: preview,
                    issues: []
                ))
            }
        }
    }

    nonisolated public static func launchProjectSpec(
        at path: String,
        overrideWorkspace: String? = nil,
        overrideTTL: String? = nil,
        overrideName: String? = nil,
        dryRun: Bool = false
    ) -> Result<SandboxSpecUpResult, SandboxServiceError> {
        let expanded = (path.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        let baseDir = (expanded as NSString).deletingLastPathComponent
        let spec: SandboxProjectSpec
        switch loadProjectSpec(at: expanded) {
        case .success(let s): spec = s
        case .failure(let err): return .failure(err)
        }

        let resolved: (config: AgentSandboxConfig, policy: SandboxNetworkPolicy?, stageIn: [SandboxStageMapping])
        switch resolveProjectSpec(
            spec,
            baseDirectory: baseDir.isEmpty ? FileManager.default.currentDirectoryPath : baseDir,
            overrideWorkspace: overrideWorkspace,
            overrideTTL: overrideTTL,
            overrideName: overrideName
        ) {
        case .success(let r): resolved = r
        case .failure(let err): return .failure(err)
        }

        var cfg = resolved.config
        let specHash = spec.specSHA256()
        cfg.labels["com.limen.spec_sha256"] = specHash

        let launch: SandboxLaunchResult
        switch launchSandbox(config: cfg, startImmediately: true, dryRun: dryRun) {
        case .success(let l): launch = l
        case .failure(let err): return .failure(err)
        }

        if dryRun {
            return .success(SandboxSpecUpResult(
                specPath: expanded,
                specSHA256: specHash,
                launch: launch,
                ttlSeconds: cfg.ttlSeconds,
                stagedInPaths: resolved.stageIn.map { "\($0.hostPath) -> \($0.containerPath)" },
                networkPolicySaved: resolved.policy != nil,
                postCreateExitCode: nil
            ))
        }

        var savedPolicy = false
        if var pol = resolved.policy, pol.hasActiveRestrictions {
            pol = pol.resolvingHostTargets()
            if case .success(let inst) = inspectSandbox(name: launch.name) {
                pol.vmIPAddress = inst.ipAddress
                pol.gatewayIP = inst.gateway
            }
            SandboxNetworkPolicyStore.shared.upsert(pol)
            savedPolicy = true
        }

        var stagedPaths: [String] = []
        for item in resolved.stageIn {
            switch copyFiles(
                sandboxName: launch.name,
                direction: .hostToSandbox,
                hostPath: item.hostPath,
                containerPath: item.containerPath,
                agentId: cfg.agentId,
                sessionId: cfg.sessionId
            ) {
            case .success:
                stagedPaths.append("\(item.hostPath) -> \(item.containerPath)")
            case .failure(let err):
                return .failure(err)
            }
        }

        var postExit: Int32? = nil
        if let postCmd = spec.postCreateCommand, !postCmd.isEmpty {
            if case .success(let execRes) = execInSandbox(
                name: launch.name,
                command: postCmd,
                workdir: cfg.workdir,
                agentId: cfg.agentId,
                sessionId: cfg.sessionId
            ) {
                postExit = execRes.exitCode
            }
        }

        AppleContainerTraceStore.shared.record(SandboxTraceEvent(
            sandboxName: launch.name,
            agentId: cfg.agentId,
            sessionId: cfg.sessionId.isEmpty ? nil : cfg.sessionId,
            eventType: .specAction,
            summary: "Launched from declarative spec '\((expanded as NSString).lastPathComponent)' (spec_sha256:\(specHash.prefix(12)))",
            configSHA256: launch.configSHA256
        ))

        return .success(SandboxSpecUpResult(
            specPath: expanded,
            specSHA256: specHash,
            launch: launch,
            ttlSeconds: cfg.ttlSeconds,
            stagedInPaths: stagedPaths,
            networkPolicySaved: savedPolicy,
            postCreateExitCode: postExit
        ))
    }

    nonisolated public static func downProjectSpec(
        at path: String?,
        explicitName: String? = nil
    ) -> Result<String, SandboxServiceError> {
        let targetName: String
        if let explicitName, !explicitName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            targetName = explicitName.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if let path {
            switch loadProjectSpec(at: path) {
            case .success(let spec):
                let candidate = spec.config.name.trimmingCharacters(in: .whitespacesAndNewlines)
                targetName = candidate.isEmpty ? spec.name.trimmingCharacters(in: .whitespacesAndNewlines) : candidate
            case .failure(let err):
                return .failure(err)
            }
        } else {
            return .failure(.validationFailed("No limen-sandbox.json found in current directory and no --name specified."))
        }

        return deleteSandbox(name: targetName, force: true)
    }

    // MARK: - Automatic TTL Lease Reaper

    /// Finds all Limen-managed sandboxes whose `com.limen.expires_at_epoch` lease has elapsed
    /// and destroys them (also removing their persisted PF network policy).
    nonisolated public static func reapExpiredSandboxes(
        now: Date = Date(),
        dryRun: Bool = false
    ) -> Result<SandboxReapReport, SandboxServiceError> {
        switch listSandboxes(includeStopped: true, managedOnly: true, includeStats: false) {
        case .failure(let err):
            return .failure(err)
        case .success(let instances):
            let expired = instances.filter { $0.isTTLExpired(at: now) }
            let expiredNames = expired.map(\.id)
            if dryRun || expired.isEmpty {
                return .success(SandboxReapReport(
                    dryRun: dryRun,
                    checkedAt: now,
                    expiredSandboxes: expiredNames,
                    reapedSandboxes: [],
                    errors: []
                ))
            }

            var reaped: [String] = []
            var errors: [String] = []
            for inst in expired {
                switch deleteSandbox(name: inst.id, force: true) {
                case .success:
                    reaped.append(inst.id)
                    AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                        sandboxName: inst.id,
                        agentId: inst.agentId,
                        sessionId: inst.sessionId,
                        eventType: .ttlExpired,
                        summary: "Auto-reaped expired sandbox '\(inst.id)' (TTL \(inst.ttlSeconds.map(formatTTLDuration) ?? "lease") elapsed)",
                        vmIPAddress: inst.ipAddress
                    ))
                case .failure(let err):
                    errors.append("\(inst.id): \(err.localizedDescription)")
                }
            }
            return .success(SandboxReapReport(
                dryRun: false,
                checkedAt: now,
                expiredSandboxes: expiredNames,
                reapedSandboxes: reaped,
                errors: errors
            ))
        }
    }
}
