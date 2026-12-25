//
//  SandboxTaskAndImageService.swift
//  limen
//
//  Zero-mount staged file copy (`container copy`), filesystem snapshot (`commit` / `export`),
//  one-shot ephemeral task runner with tamper-evident SHA-256 receipts, and local OCI image
//  management (`container image`) for Apple Container agent sandboxes.
//

import Foundation

// MARK: - OCI Image Models

public struct AppleContainerImage: Identifiable, Codable, Equatable, Sendable {
    public var id: String { reference }
    public let reference: String
    public let digest: String?
    public let sizeBytes: UInt64?
    public let architecture: String?
    public let os: String?

    nonisolated public init(
        reference: String,
        digest: String? = nil,
        sizeBytes: UInt64? = nil,
        architecture: String? = nil,
        os: String? = nil
    ) {
        self.reference = reference
        self.digest = digest
        self.sizeBytes = sizeBytes
        self.architecture = architecture
        self.os = os
    }

    nonisolated public static func parseImagesJSON(_ data: Data) -> [AppleContainerImage] {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) else {
            return []
        }

        let dicts: [[String: Any]]
        if let arr = json as? [[String: Any]] {
            dicts = arr
        } else if let obj = json as? [String: Any], let nested = obj["images"] as? [[String: Any]] {
            dicts = nested
        } else if let obj = json as? [String: Any] {
            dicts = [obj]
        } else {
            return []
        }

        var seen: Set<String> = []
        var items: [AppleContainerImage] = []
        for d in dicts {
            let desc = (d["descriptor"] as? [String: Any]) ?? [:]
            let ref = (d["reference"] as? String)
                ?? (d["name"] as? String)
                ?? (desc["annotations"] as? [String: String])?["org.opencontainers.image.ref.name"]
                ?? ""
            guard !ref.isEmpty, !seen.contains(ref) else { continue }
            seen.insert(ref)

            let digest = (d["digest"] as? String) ?? (desc["digest"] as? String)
            let size = (d["size"] as? NSNumber)?.uint64Value
                ?? (d["sizeBytes"] as? NSNumber)?.uint64Value
                ?? (desc["size"] as? NSNumber)?.uint64Value
            let platform = (desc["platform"] as? [String: Any]) ?? (d["platform"] as? [String: Any]) ?? [:]
            let arch = (platform["architecture"] as? String) ?? (d["architecture"] as? String)
            let os = (platform["os"] as? String) ?? (d["os"] as? String)

            items.append(AppleContainerImage(
                reference: ref,
                digest: digest,
                sizeBytes: size,
                architecture: arch,
                os: os
            ))
        }
        return items.sorted { $0.reference.localizedCaseInsensitiveCompare($1.reference) == .orderedAscending }
    }
}

// MARK: - Staged Copy & Ephemeral Task Models

public enum SandboxCopyDirection: String, Codable, Equatable, Sendable {
    case hostToSandbox = "host_to_sandbox"
    case sandboxToHost = "sandbox_to_host"
}

public struct SandboxStageMapping: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var hostPath: String
    public var containerPath: String

    nonisolated public init(
        id: String = UUID().uuidString,
        hostPath: String,
        containerPath: String
    ) {
        self.id = id
        self.hostPath = hostPath
        self.containerPath = containerPath
    }
}

public struct SandboxEphemeralTaskSpec: Codable, Equatable, Sendable {
    public var name: String?
    public var image: String
    public var preset: SandboxSecurityPreset
    public var command: [String]
    public var stageIn: [SandboxStageMapping]
    public var stageOut: [SandboxStageMapping]
    public var workdir: String
    public var cpus: Int
    public var memoryMB: Int
    public var timeoutSeconds: Double
    public var agentId: String
    public var sessionId: String
    public var environment: [String: String]
    public var networkPolicy: SandboxNetworkPolicy?
    public var blockExecutablesOnStageOut: Bool

    nonisolated public init(
        name: String? = nil,
        image: String = "alpine:latest",
        preset: SandboxSecurityPreset = .airgapped,
        command: [String],
        stageIn: [SandboxStageMapping] = [],
        stageOut: [SandboxStageMapping] = [],
        workdir: String = "/tmp/work",
        cpus: Int = 2,
        memoryMB: Int = 2048,
        timeoutSeconds: Double = 60.0,
        agentId: String = "agent",
        sessionId: String = "",
        environment: [String: String] = [:],
        networkPolicy: SandboxNetworkPolicy? = nil,
        blockExecutablesOnStageOut: Bool = false
    ) {
        self.name = name
        self.image = image
        self.preset = preset
        self.command = command
        self.stageIn = stageIn
        self.stageOut = stageOut
        self.workdir = workdir
        self.cpus = cpus
        self.memoryMB = memoryMB
        self.timeoutSeconds = timeoutSeconds
        self.agentId = agentId
        self.sessionId = sessionId
        self.environment = environment
        self.networkPolicy = networkPolicy
        self.blockExecutablesOnStageOut = blockExecutablesOnStageOut
    }
}

public struct SandboxTaskReceipt: Codable, Equatable, Sendable {
    public let taskId: String
    public let dryRun: Bool
    public let sandboxName: String
    public let image: String
    public let preset: SandboxSecurityPreset
    public let configSHA256: String
    public let command: [String]
    public let commandPreview: String
    public let stagedInPaths: [String]
    public let stagedOutPaths: [String]
    public let exitCode: Int32
    public let durationMs: Double
    public let stdout: String
    public let stderr: String
    public let destroyed: Bool
    public let timestamp: Date
    public let traceId: String?
    public let stageOutAudit: SandboxStageOutAuditReport?
    public let receiptSHA256: String

    nonisolated public init(
        taskId: String = UUID().uuidString,
        dryRun: Bool,
        sandboxName: String,
        image: String,
        preset: SandboxSecurityPreset,
        configSHA256: String,
        command: [String],
        commandPreview: String,
        stagedInPaths: [String],
        stagedOutPaths: [String],
        exitCode: Int32,
        durationMs: Double,
        stdout: String,
        stderr: String,
        destroyed: Bool,
        timestamp: Date = Date(),
        traceId: String? = nil,
        stageOutAudit: SandboxStageOutAuditReport? = nil
    ) {
        self.taskId = taskId
        self.dryRun = dryRun
        self.sandboxName = sandboxName
        self.image = image
        self.preset = preset
        self.configSHA256 = configSHA256
        self.command = command
        self.commandPreview = commandPreview
        self.stagedInPaths = stagedInPaths
        self.stagedOutPaths = stagedOutPaths
        self.exitCode = exitCode
        self.durationMs = durationMs
        self.stdout = stdout
        self.stderr = stderr
        self.destroyed = destroyed
        self.timestamp = timestamp
        self.traceId = traceId
        self.stageOutAudit = stageOutAudit

        let canonical = [
            "task=\(taskId)",
            "sbx=\(sandboxName)",
            "cfg=\(configSHA256)",
            "cmd=\(command.joined(separator: "\u{0}"))",
            "in=\(stagedInPaths.joined(separator: ";"))",
            "out=\(stagedOutPaths.joined(separator: ";"))",
            "exit=\(exitCode)",
            "destroyed=\(destroyed)",
            "stdout_sha=\(HostSecurityAuditor.sha256Hex(data: Data(stdout.utf8)))",
            "stderr_sha=\(HostSecurityAuditor.sha256Hex(data: Data(stderr.utf8)))",
        ].joined(separator: "\n")
        self.receiptSHA256 = HostSecurityAuditor.sha256Hex(data: Data(canonical.utf8))
    }
}

// MARK: - AppleContainerService Extensions (cp, commit, export, task, image)

extension AppleContainerService {
    /// Policy-validated file/folder copy between host and container (`container copy`).
    /// When copying out of a sandbox (`.sandboxToHost`), extracts into a quarantine staging directory first
    /// and runs the 50 GB/s ARM64 NEON IOC & symlink security gate before writing to the host destination.
    nonisolated public static func copyFiles(
        sandboxName: String,
        direction: SandboxCopyDirection,
        hostPath: String,
        containerPath: String,
        blockExecutables: Bool = false,
        allowFlaggedPayloads: Bool = false,
        agentId: String? = nil,
        sessionId: String? = nil
    ) -> Result<String, SandboxServiceError> {
        copyFilesAudited(
            sandboxName: sandboxName,
            direction: direction,
            hostPath: hostPath,
            containerPath: containerPath,
            blockExecutables: blockExecutables,
            allowFlaggedPayloads: allowFlaggedPayloads,
            agentId: agentId,
            sessionId: sessionId
        ).map(\.message)
    }

    nonisolated public static func copyFilesAudited(
        sandboxName: String,
        direction: SandboxCopyDirection,
        hostPath: String,
        containerPath: String,
        blockExecutables: Bool = false,
        allowFlaggedPayloads: Bool = false,
        agentId: String? = nil,
        sessionId: String? = nil
    ) -> Result<(message: String, audit: SandboxStageOutAuditReport?), SandboxServiceError> {
        let cleanName = sandboxName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty, !cleanName.contains(":") else {
            return .failure(.validationFailed("Invalid sandbox name '\(sandboxName)'."))
        }
        let cleanContainer = containerPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleanContainer.hasPrefix("/") else {
            return .failure(.validationFailed("Container path '\(containerPath)' must be absolute (start with '/')."))
        }

        let resolvedHost: String
        switch direction {
        case .hostToSandbox:
            switch validateHostMountPath(hostPath) {
            case .success(let p):
                guard FileManager.default.fileExists(atPath: p) else {
                    return .failure(.validationFailed("Host source path does not exist: '\(p)'."))
                }
                resolvedHost = p
            case .failure(let err):
                return .failure(err)
            }
        case .sandboxToHost:
            let expanded = (hostPath.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
            let parentDir = (expanded as NSString).deletingLastPathComponent
            switch validateHostMountPath(parentDir.isEmpty ? expanded : parentDir) {
            case .success(let validParent):
                let leaf = (expanded as NSString).lastPathComponent
                let candidate = leaf.isEmpty ? validParent : (validParent as NSString).appendingPathComponent(leaf)
                if case .failure(let err) = validateHostMountPath(candidate) {
                    return .failure(err)
                }
                if candidate.contains("/Library/LaunchAgents") || candidate.contains("/Library/LaunchDaemons") {
                    return .failure(.validationFailed("Copying container artifacts into LaunchAgents/LaunchDaemons is blocked by policy."))
                }
                resolvedHost = candidate
            case .failure(let err):
                return .failure(err)
            }
        }

        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }

        if direction == .hostToSandbox {
            let args = ["copy", resolvedHost, "\(cleanName):\(cleanContainer)"]
            let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 60.0)
            if res.exitCode == 0 {
                let arrow = "\(resolvedHost) -> \(cleanName):\(cleanContainer)"
                AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                    sandboxName: cleanName,
                    agentId: agentId,
                    sessionId: sessionId,
                    eventType: .fileCopy,
                    summary: "Copied \(arrow)",
                    command: renderShellPreview(binaryPath: "container", arguments: args),
                    exitCode: res.exitCode,
                    durationMs: res.durationMs
                ))
                return .success(("Copied \(arrow).", nil))
            }
            let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(err.isEmpty ? "container copy failed." : err))
        }

        // `.sandboxToHost`: extract into quarantine temp staging directory first and run NEON security gate.
        let fm = FileManager.default
        let quarantineDir = fm.temporaryDirectory.appendingPathComponent("limen-stageout-\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: quarantineDir, withIntermediateDirectories: true)
        } catch {
            return .failure(.commandFailed("Unable to create temporary quarantine staging directory: \(error.localizedDescription)"))
        }
        defer {
            try? fm.removeItem(at: quarantineDir)
        }

        let leafName = (resolvedHost as NSString).lastPathComponent
        let stagedTarget = quarantineDir.appendingPathComponent(leafName.isEmpty ? "artifact" : leafName).path
        let args = ["copy", "\(cleanName):\(cleanContainer)", stagedTarget]
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 60.0)
        guard res.exitCode == 0 else {
            let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(err.isEmpty ? "container copy failed." : err))
        }

        let audit = auditStagedOutput(
            at: stagedTarget,
            blockExecutables: blockExecutables,
            allowFlaggedPayloads: allowFlaggedPayloads
        )
        let arrow = "\(cleanName):\(cleanContainer) -> \(resolvedHost)"
        guard audit.passed else {
            let reason = audit.blockReason ?? "Threat or symlink detected in container artifact"
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: cleanName,
                agentId: agentId,
                sessionId: sessionId,
                eventType: .stageOutBlocked,
                summary: "NEON Stage-Out Gate BLOCKED \(arrow): \(reason)",
                command: renderShellPreview(binaryPath: "container", arguments: ["copy", "\(cleanName):\(cleanContainer)", resolvedHost]),
                exitCode: 1,
                durationMs: res.durationMs + audit.scanDurationMs
            ))
            return .failure(.validationFailed("NEON Stage-Out Security Gate blocked copy (\(reason))."))
        }

        do {
            let destParent = (resolvedHost as NSString).deletingLastPathComponent
            if !destParent.isEmpty && !fm.fileExists(atPath: destParent) {
                try fm.createDirectory(atPath: destParent, withIntermediateDirectories: true)
            }
            if fm.fileExists(atPath: resolvedHost) {
                try fm.removeItem(atPath: resolvedHost)
            }
            try fm.moveItem(atPath: stagedTarget, toPath: resolvedHost)
        } catch {
            return .failure(.commandFailed("Audited artifact passed NEON gate but failed to move to '\(resolvedHost)': \(error.localizedDescription)"))
        }

        let scanNote = "\(audit.scannedFileCount) file(s), \(String(format: "%.2f", audit.scanDurationMs))ms NEON clean"
        AppleContainerTraceStore.shared.record(SandboxTraceEvent(
            sandboxName: cleanName,
            agentId: agentId,
            sessionId: sessionId,
            eventType: .fileCopy,
            summary: "Copied \(arrow) (\(scanNote))",
            command: renderShellPreview(binaryPath: "container", arguments: ["copy", "\(cleanName):\(cleanContainer)", resolvedHost]),
            exitCode: 0,
            durationMs: res.durationMs + audit.scanDurationMs
        ))
        return .success(("Copied \(arrow) (\(scanNote)).", audit))
    }

    /// Commits a sandbox container's filesystem into a reusable local OCI image (`container commit`).
    nonisolated public static func commitSandbox(
        name: String,
        imageReference: String
    ) -> Result<String, SandboxServiceError> {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRef = imageReference.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty else {
            return .failure(.validationFailed("Sandbox name cannot be empty."))
        }
        guard !cleanRef.isEmpty, !cleanRef.hasPrefix("-"),
              cleanRef.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            return .failure(.validationFailed("Invalid target image reference '\(imageReference)' (e.g. agent-env:v1)."))
        }
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }

        let args = ["commit", cleanName, cleanRef]
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 120.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: cleanName,
                eventType: .committed,
                summary: "Committed sandbox '\(cleanName)' to image '\(cleanRef)'",
                command: renderShellPreview(binaryPath: "container", arguments: args),
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Committed '\(cleanName)' to image '\(cleanRef)'.")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "container commit failed." : err))
    }

    /// Exports a sandbox container's filesystem to a `.tar` archive (`container export -o`).
    nonisolated public static func exportSandbox(
        name: String,
        outputPath: String
    ) -> Result<String, SandboxServiceError> {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let expanded = (outputPath.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
        let parentDir = (expanded as NSString).deletingLastPathComponent
        if case .failure(let err) = validateHostMountPath(parentDir.isEmpty ? expanded : parentDir) {
            return .failure(err)
        }
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }

        let args = ["export", "-o", expanded, cleanName]
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 120.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: cleanName,
                eventType: .exported,
                summary: "Exported sandbox '\(cleanName)' filesystem to '\(expanded)'",
                command: renderShellPreview(binaryPath: "container", arguments: args),
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Exported '\(cleanName)' to \(expanded).")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "container export failed." : err))
    }

    /// Runs a one-shot, zero-bind-mount ephemeral task (`container run` -> `container copy` stage-in ->
    /// `container exec` -> `container copy` stage-out -> `container delete --force`) and emits a signed SHA-256 receipt.
    nonisolated public static func runEphemeralTask(
        _ spec: SandboxEphemeralTaskSpec,
        dryRun: Bool = false
    ) -> Result<SandboxTaskReceipt, SandboxServiceError> {
        guard !spec.command.isEmpty else {
            return .failure(.validationFailed("Task command cannot be empty."))
        }

        // Pre-validate all stage-in and stage-out paths before touching the container runtime.
        var stagedInDisplay: [String] = []
        for item in spec.stageIn {
            switch validateHostMountPath(item.hostPath) {
            case .success(let resolved):
                if !dryRun && !FileManager.default.fileExists(atPath: resolved) {
                    return .failure(.validationFailed("Stage-in source path does not exist: '\(resolved)'."))
                }
                guard item.containerPath.hasPrefix("/") else {
                    return .failure(.validationFailed("Stage-in container path '\(item.containerPath)' must start with '/'."))
                }
                stagedInDisplay.append("\(resolved) -> \(item.containerPath)")
            case .failure(let err):
                return .failure(err)
            }
        }

        var stagedOutDisplay: [String] = []
        for item in spec.stageOut {
            guard item.containerPath.hasPrefix("/") else {
                return .failure(.validationFailed("Stage-out container path '\(item.containerPath)' must start with '/'."))
            }
            let expanded = (item.hostPath.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
            let parent = (expanded as NSString).deletingLastPathComponent
            switch validateHostMountPath(parent.isEmpty ? expanded : parent) {
            case .success:
                if expanded.contains("/Library/LaunchAgents") || expanded.contains("/Library/LaunchDaemons") {
                    return .failure(.validationFailed("Staging artifacts out into LaunchAgents/LaunchDaemons is blocked by policy."))
                }
                stagedOutDisplay.append("\(item.containerPath) -> \(expanded)")
            case .failure(let err):
                return .failure(err)
            }
        }

        let sbxName = spec.name?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
            ? spec.name!.trimmingCharacters(in: .whitespacesAndNewlines)
            : "agent-task-\(Int(Date().timeIntervalSince1970) % 1_000_000)-\(Int.random(in: 100...999))"

        var cfg = AgentSandboxConfig.fromPreset(
            spec.preset,
            name: sbxName,
            image: spec.image,
            workspacePath: nil, // Zero host bind mounts!
            agentId: spec.agentId,
            sessionId: spec.sessionId,
            purpose: "ephemeral-task"
        )
        cfg.mounts = []
        cfg.cpus = spec.cpus
        cfg.memoryMB = spec.memoryMB
        cfg.workdir = "/"
        cfg.environment = spec.environment
        if !cfg.tmpfsPaths.contains("/tmp") {
            cfg.tmpfsPaths.append("/tmp")
        }

        let launchArgs: [String]
        do {
            launchArgs = try buildContainerArguments(for: cfg, startImmediately: true)
        } catch let err as SandboxServiceError {
            return .failure(err)
        } catch {
            return .failure(.validationFailed(error.localizedDescription))
        }

        let preview = renderShellPreview(binaryPath: locateBinary() ?? "container", arguments: launchArgs)
        let cfgHash = cfg.configSHA256()

        if dryRun {
            return .success(SandboxTaskReceipt(
                dryRun: true,
                sandboxName: sbxName,
                image: cfg.image,
                preset: cfg.preset,
                configSHA256: cfgHash,
                command: spec.command,
                commandPreview: preview,
                stagedInPaths: stagedInDisplay,
                stagedOutPaths: stagedOutDisplay,
                exitCode: 0,
                durationMs: 0,
                stdout: "",
                stderr: "",
                destroyed: true
            ))
        }

        let t0 = DispatchTime.now().uptimeNanoseconds
        switch launchSandbox(config: cfg, startImmediately: true, dryRun: false) {
        case .failure(let err):
            return .failure(err)
        case .success:
            break
        }

        var destroyed = false
        defer {
            if !destroyed {
                _ = deleteSandbox(name: sbxName, force: true)
            }
        }

        // Ensure workdir exists inside container (typically under writable /tmp tmpfs).
        let cleanWorkdir = spec.workdir.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanWorkdir.isEmpty && cleanWorkdir != "/" {
            _ = execInSandbox(name: sbxName, command: ["/bin/mkdir", "-p", cleanWorkdir], agentId: spec.agentId, sessionId: spec.sessionId, timeoutSeconds: 10.0)
        }

        // Stage files in via `container copy`.
        for item in spec.stageIn {
            if case .failure(let err) = copyFiles(
                sandboxName: sbxName,
                direction: .hostToSandbox,
                hostPath: item.hostPath,
                containerPath: item.containerPath,
                agentId: spec.agentId,
                sessionId: spec.sessionId
            ) {
                _ = deleteSandbox(name: sbxName, force: true)
                destroyed = true
                return .failure(err)
            }
        }

        // Execute task command.
        let execRes: SandboxExecResult
        switch execInSandbox(
            name: sbxName,
            command: spec.command,
            workdir: cleanWorkdir.isEmpty ? nil : cleanWorkdir,
            env: spec.environment,
            agentId: spec.agentId,
            sessionId: spec.sessionId,
            timeoutSeconds: max(1.0, spec.timeoutSeconds)
        ) {
        case .success(let r):
            execRes = r
        case .failure(let err):
            _ = deleteSandbox(name: sbxName, force: true)
            destroyed = true
            return .failure(err)
        }

        // Stage declared output artifacts back out through the NEON security gate.
        var completedOuts: [String] = []
        var copyOutWarnings: [String] = []
        var aggregatedManifest: [SandboxAuditedFile] = []
        var aggregatedSymlinks: [String] = []
        var aggregatedThreats: [String] = []
        var aggregatedExecs: [String] = []
        var aggregatedBytes: UInt64 = 0
        var aggregatedScanMs: Double = 0
        var gateBlockedReason: String? = nil

        for item in spec.stageOut {
            switch copyFilesAudited(
                sandboxName: sbxName,
                direction: .sandboxToHost,
                hostPath: item.hostPath,
                containerPath: item.containerPath,
                blockExecutables: spec.blockExecutablesOnStageOut,
                agentId: spec.agentId,
                sessionId: spec.sessionId
            ) {
            case .success(let (_, audit)):
                completedOuts.append("\(item.containerPath) -> \(item.hostPath)")
                if let audit {
                    aggregatedManifest.append(contentsOf: audit.manifest)
                    aggregatedSymlinks.append(contentsOf: audit.blockedSymlinks)
                    aggregatedThreats.append(contentsOf: audit.threatFindings)
                    aggregatedExecs.append(contentsOf: audit.executableFiles)
                    aggregatedBytes += audit.totalBytes
                    aggregatedScanMs += audit.scanDurationMs
                }
            case .failure(let err):
                copyOutWarnings.append("[stage-out] \(err.localizedDescription)")
                if err.localizedDescription.contains("NEON Stage-Out Security Gate") {
                    gateBlockedReason = err.localizedDescription
                }
            }
        }

        let combinedAudit: SandboxStageOutAuditReport? = spec.stageOut.isEmpty ? nil : SandboxStageOutAuditReport(
            passed: gateBlockedReason == nil,
            scannedFileCount: aggregatedManifest.count,
            totalBytes: aggregatedBytes,
            scanDurationMs: aggregatedScanMs,
            manifest: aggregatedManifest,
            blockedSymlinks: aggregatedSymlinks,
            threatFindings: aggregatedThreats,
            executableFiles: aggregatedExecs,
            blockReason: gateBlockedReason
        )

        // Tear down ephemeral VM immediately.
        if case .success = deleteSandbox(name: sbxName, force: true) {
            destroyed = true
        }

        let totalMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
        let combinedStderr = copyOutWarnings.isEmpty
            ? execRes.stderr
            : (execRes.stderr + (execRes.stderr.isEmpty ? "" : "\n") + copyOutWarnings.joined(separator: "\n"))

        let traceEv = SandboxTraceEvent(
            sandboxName: sbxName,
            agentId: spec.agentId,
            sessionId: spec.sessionId.isEmpty ? nil : spec.sessionId,
            eventType: .ephemeralTask,
            summary: "Ephemeral task exit \(execRes.exitCode) (in=\(spec.stageIn.count), out=\(completedOuts.count), destroyed=\(destroyed))",
            command: spec.command.joined(separator: " "),
            exitCode: execRes.exitCode,
            durationMs: totalMs,
            stdoutPreview: truncate(execRes.stdout, max: 500),
            stderrPreview: truncate(combinedStderr, max: 500),
            configSHA256: cfgHash
        )
        AppleContainerTraceStore.shared.record(traceEv)

        return .success(SandboxTaskReceipt(
            dryRun: false,
            sandboxName: sbxName,
            image: cfg.image,
            preset: cfg.preset,
            configSHA256: cfgHash,
            command: spec.command,
            commandPreview: preview,
            stagedInPaths: stagedInDisplay,
            stagedOutPaths: completedOuts,
            exitCode: execRes.exitCode,
            durationMs: totalMs,
            stdout: execRes.stdout,
            stderr: combinedStderr,
            destroyed: destroyed,
            traceId: traceEv.id,
            stageOutAudit: combinedAudit
        ))
    }

    // MARK: - Local OCI Image Management (`container image`)

    nonisolated public static func listImages() -> Result<[AppleContainerImage], SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let res = runCommand(executable: bin, arguments: ["image", "list", "--format", "json"], timeoutSeconds: 12.0)
        if res.exitCode == 0 {
            let parsed = AppleContainerImage.parseImagesJSON(Data(res.stdout.utf8))
            if !parsed.isEmpty || res.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "[]" {
                return .success(parsed)
            }
        }
        // Fallback to `--quiet` line output if JSON schema differs.
        let quietRes = runCommand(executable: bin, arguments: ["image", "list", "--quiet"], timeoutSeconds: 10.0)
        guard quietRes.exitCode == 0 else {
            let err = (res.stderr + "\n" + quietRes.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(err.isEmpty ? "container image list failed." : err))
        }
        let refs = quietRes.stdout
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        return .success(Array(Set(refs)).sorted().map { AppleContainerImage(reference: $0) })
    }

    nonisolated public static func pullImage(reference: String, platform: String? = nil) -> Result<String, SandboxServiceError> {
        let cleanRef = reference.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanRef.isEmpty, !cleanRef.hasPrefix("-"),
              cleanRef.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            return .failure(.validationFailed("Invalid image reference '\(reference)'."))
        }
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        var args = ["image", "pull", "--progress", "none"]
        if let platform, !platform.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            args.append(contentsOf: ["--platform", platform.trimmingCharacters(in: .whitespacesAndNewlines)])
        }
        args.append(cleanRef)
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 300.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: "_image",
                eventType: .imageAction,
                summary: "Pulled OCI image '\(cleanRef)'",
                command: renderShellPreview(binaryPath: "container", arguments: args),
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Pulled image '\(cleanRef)'.")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to pull image '\(cleanRef)'." : err))
    }

    nonisolated public static func deleteImage(reference: String, force: Bool = false) -> Result<String, SandboxServiceError> {
        let cleanRef = reference.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanRef.isEmpty, !cleanRef.hasPrefix("-") else {
            return .failure(.validationFailed("Invalid image reference '\(reference)'."))
        }
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        var args = ["image", "delete"]
        if force { args.append("--force") }
        args.append(cleanRef)
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 30.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: "_image",
                eventType: .imageAction,
                summary: "Deleted OCI image '\(cleanRef)'",
                command: renderShellPreview(binaryPath: "container", arguments: args),
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Deleted image '\(cleanRef)'.")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to delete image '\(cleanRef)'." : err))
    }

    nonisolated public static func pruneImages(allUnused: Bool = false) -> Result<String, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        var args = ["image", "prune"]
        if allUnused { args.append("--all") }
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 60.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: "_image",
                eventType: .imageAction,
                summary: "Pruned \(allUnused ? "all unused" : "dangling") OCI images",
                command: renderShellPreview(binaryPath: "container", arguments: args),
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            let out = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            return .success(out.isEmpty ? "Pruned unused container images." : out)
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "container image prune failed." : err))
    }
}
