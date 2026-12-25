//
//  AppleContainerService.swift
//  limen
//
//  Native Apple Container (https://github.com/apple/container) orchestration for
//  controllable, policy-validated, and traceable AI agent sandboxes on macOS.
//  Compiles cleanly on Linux as an unsupported-platform stub.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Runtime State Models

public enum AppleContainerRuntimeStatus: String, Codable, Equatable, Sendable {
    case ready
    case serviceStopped = "service_stopped"
    case notInstalled = "not_installed"
    case unsupportedPlatform = "unsupported_platform"
}

public struct AppleContainerRuntimeState: Codable, Equatable, Sendable {
    public let status: AppleContainerRuntimeStatus
    public let binaryPath: String?
    public let version: String?
    public let detail: String
    public let installHint: String?

    public var isReady: Bool { status == .ready }

    nonisolated public init(
        status: AppleContainerRuntimeStatus,
        binaryPath: String? = nil,
        version: String? = nil,
        detail: String,
        installHint: String? = nil
    ) {
        self.status = status
        self.binaryPath = binaryPath
        self.version = version
        self.detail = detail
        self.installHint = installHint
    }
}

// MARK: - Sandbox Policy & Configuration Models

public enum SandboxSecurityPreset: String, CaseIterable, Codable, Equatable, Sendable, Identifiable {
    case airgapped
    case workspaceRO = "workspace-ro"
    case workspaceRW = "workspace-rw"
    case custom

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .airgapped: return "Air-Gapped"
        case .workspaceRO: return "Read-Only Workspace"
        case .workspaceRW: return "Scoped Coding Agent"
        case .custom: return "Custom"
        }
    }

    public var summary: String {
        switch self {
        case .airgapped:
            return "RO rootfs, no host mounts, internal vmnet, no DNS, drop ALL caps."
        case .workspaceRO:
            return "RO rootfs, read-only /workspace mount, internal vmnet, no DNS, drop ALL caps."
        case .workspaceRW:
            return "Writable rootfs & /workspace, default vmnet, DNS enabled, drop NET_RAW & SYS_ADMIN."
        case .custom:
            return "Manual control over resources, mounts, network, DNS, capabilities, and env."
        }
    }
}

public enum SandboxNetworkMode: String, CaseIterable, Codable, Equatable, Sendable, Identifiable {
    case internalOnly = "internal"
    case defaultVMNet = "default"
    case custom = "custom"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .internalOnly: return "Internal Host-Only (limen-internal)"
        case .defaultVMNet: return "Default vmnet (NAT)"
        case .custom: return "Custom Network"
        }
    }
}

public struct SandboxMount: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var hostPath: String
    public var containerPath: String
    public var readOnly: Bool

    nonisolated public init(
        id: String = UUID().uuidString,
        hostPath: String,
        containerPath: String,
        readOnly: Bool = true
    ) {
        self.id = id
        self.hostPath = hostPath
        self.containerPath = containerPath
        self.readOnly = readOnly
    }
}

public struct SandboxPortPublish: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var hostAddress: String
    public var hostPort: UInt16
    public var containerPort: UInt16
    public var proto: String

    nonisolated public init(
        id: String = UUID().uuidString,
        hostAddress: String = "127.0.0.1",
        hostPort: UInt16,
        containerPort: UInt16,
        proto: String = "tcp"
    ) {
        self.id = id
        self.hostAddress = hostAddress
        self.hostPort = hostPort
        self.containerPort = containerPort
        self.proto = proto
    }
}

public struct AgentSandboxConfig: Codable, Equatable, Sendable {
    public static let defaultIdleCommand = [
        "/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    ]

    public var name: String
    public var image: String
    public var preset: SandboxSecurityPreset
    public var agentId: String
    public var sessionId: String
    public var purpose: String
    public var cpus: Int
    public var memoryMB: Int
    public var readOnlyRootFS: Bool
    public var tmpfsPaths: [String]
    public var mounts: [SandboxMount]
    public var networkMode: SandboxNetworkMode
    public var customNetworkName: String
    public var disableDNS: Bool
    public var dnsServers: [String]
    public var dnsDomain: String
    public var dnsSearchDomains: [String]
    public var publishedPorts: [SandboxPortPublish]
    public var publishedSockets: [SandboxSocketPublish]
    public var dropCapabilities: [String]
    public var addCapabilities: [String]
    public var environment: [String: String]
    public var labels: [String: String]
    public var workdir: String
    public var user: String
    public var initProcess: Bool
    public var rosetta: Bool
    public var forwardSSHAgent: Bool
    public var autoRemove: Bool
    public var ttlSeconds: Int?
    public var command: [String]

    nonisolated public init(
        name: String,
        image: String = "alpine:latest",
        preset: SandboxSecurityPreset = .airgapped,
        agentId: String = "agent",
        sessionId: String = "",
        purpose: String = "",
        cpus: Int = 2,
        memoryMB: Int = 1024,
        readOnlyRootFS: Bool = true,
        tmpfsPaths: [String] = ["/tmp", "/run"],
        mounts: [SandboxMount] = [],
        networkMode: SandboxNetworkMode = .internalOnly,
        customNetworkName: String = "",
        disableDNS: Bool = true,
        dnsServers: [String] = [],
        dnsDomain: String = "",
        dnsSearchDomains: [String] = [],
        publishedPorts: [SandboxPortPublish] = [],
        publishedSockets: [SandboxSocketPublish] = [],
        dropCapabilities: [String] = ["ALL"],
        addCapabilities: [String] = [],
        environment: [String: String] = [:],
        labels: [String: String] = [:],
        workdir: String = "/",
        user: String = "",
        initProcess: Bool = true,
        rosetta: Bool = false,
        forwardSSHAgent: Bool = false,
        autoRemove: Bool = false,
        ttlSeconds: Int? = nil,
        command: [String] = AgentSandboxConfig.defaultIdleCommand
    ) {
        self.name = name
        self.image = image
        self.preset = preset
        self.agentId = agentId
        self.sessionId = sessionId
        self.purpose = purpose
        self.cpus = cpus
        self.memoryMB = memoryMB
        self.readOnlyRootFS = readOnlyRootFS
        self.tmpfsPaths = tmpfsPaths
        self.mounts = mounts
        self.networkMode = networkMode
        self.customNetworkName = customNetworkName
        self.disableDNS = disableDNS
        self.dnsServers = dnsServers
        self.dnsDomain = dnsDomain
        self.dnsSearchDomains = dnsSearchDomains
        self.publishedPorts = publishedPorts
        self.publishedSockets = publishedSockets
        self.dropCapabilities = dropCapabilities
        self.addCapabilities = addCapabilities
        self.environment = environment
        self.labels = labels
        self.workdir = workdir
        self.user = user
        self.initProcess = initProcess
        self.rosetta = rosetta
        self.forwardSSHAgent = forwardSSHAgent
        self.autoRemove = autoRemove
        self.ttlSeconds = ttlSeconds
        self.command = command
    }

    nonisolated public static func fromPreset(
        _ preset: SandboxSecurityPreset,
        name: String,
        image: String = "alpine:latest",
        workspacePath: String? = nil,
        agentId: String = "agent",
        sessionId: String = "",
        purpose: String = ""
    ) -> AgentSandboxConfig {
        let trimmedWS = workspacePath?.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasWS = (trimmedWS?.isEmpty == false)

        switch preset {
        case .airgapped:
            return AgentSandboxConfig(
                name: name,
                image: image,
                preset: .airgapped,
                agentId: agentId,
                sessionId: sessionId,
                purpose: purpose,
                cpus: 2,
                memoryMB: 1024,
                readOnlyRootFS: true,
                tmpfsPaths: ["/tmp", "/run"],
                mounts: [],
                networkMode: .internalOnly,
                disableDNS: true,
                dnsServers: [],
                dropCapabilities: ["ALL"],
                workdir: "/",
                initProcess: true,
                rosetta: false,
                forwardSSHAgent: false,
                autoRemove: false
            )
        case .workspaceRO:
            var mounts: [SandboxMount] = []
            if let ws = trimmedWS, hasWS {
                mounts.append(SandboxMount(hostPath: ws, containerPath: "/workspace", readOnly: true))
            }
            return AgentSandboxConfig(
                name: name,
                image: image,
                preset: .workspaceRO,
                agentId: agentId,
                sessionId: sessionId,
                purpose: purpose,
                cpus: 2,
                memoryMB: 2048,
                readOnlyRootFS: true,
                tmpfsPaths: ["/tmp", "/run"],
                mounts: mounts,
                networkMode: .internalOnly,
                disableDNS: true,
                dnsServers: [],
                dropCapabilities: ["ALL"],
                workdir: hasWS ? "/workspace" : "/",
                initProcess: true,
                rosetta: false,
                forwardSSHAgent: false,
                autoRemove: false
            )
        case .workspaceRW:
            var mounts: [SandboxMount] = []
            if let ws = trimmedWS, hasWS {
                mounts.append(SandboxMount(hostPath: ws, containerPath: "/workspace", readOnly: false))
            }
            return AgentSandboxConfig(
                name: name,
                image: image,
                preset: .workspaceRW,
                agentId: agentId,
                sessionId: sessionId,
                purpose: purpose,
                cpus: 4,
                memoryMB: 4096,
                readOnlyRootFS: false,
                tmpfsPaths: ["/tmp"],
                mounts: mounts,
                networkMode: .defaultVMNet,
                disableDNS: false,
                dnsServers: ["1.1.1.1"],
                dropCapabilities: ["CAP_NET_RAW", "CAP_SYS_ADMIN"],
                workdir: hasWS ? "/workspace" : "/",
                initProcess: true,
                rosetta: false,
                forwardSSHAgent: false,
                autoRemove: false
            )
        case .custom:
            var mounts: [SandboxMount] = []
            if let ws = trimmedWS, hasWS {
                mounts.append(SandboxMount(hostPath: ws, containerPath: "/workspace", readOnly: true))
            }
            return AgentSandboxConfig(
                name: name,
                image: image,
                preset: .custom,
                agentId: agentId,
                sessionId: sessionId,
                purpose: purpose,
                cpus: 2,
                memoryMB: 2048,
                readOnlyRootFS: false,
                tmpfsPaths: ["/tmp"],
                mounts: mounts,
                networkMode: .defaultVMNet,
                disableDNS: false,
                dnsServers: [],
                dropCapabilities: [],
                workdir: hasWS ? "/workspace" : "/",
                initProcess: true,
                rosetta: false,
                forwardSSHAgent: false,
                autoRemove: false
            )
        }
    }

    /// Computes a deterministic SHA-256 policy digest over the sandbox configuration
    /// (redacting values of sensitive environment keys so secrets are never hashed in plain text).
    nonisolated public func configSHA256() -> String {
        var parts: [String] = []
        parts.append("name=\(name)")
        parts.append("image=\(image)")
        parts.append("preset=\(preset.rawValue)")
        parts.append("agent=\(agentId)")
        parts.append("session=\(sessionId)")
        parts.append("purpose=\(purpose)")
        parts.append("cpus=\(cpus)")
        parts.append("memoryMB=\(memoryMB)")
        parts.append("ro=\(readOnlyRootFS)")
        parts.append("init=\(initProcess)")
        parts.append("rosetta=\(rosetta)")
        parts.append("ssh=\(forwardSSHAgent)")
        parts.append("rm=\(autoRemove)")
        if let ttl = ttlSeconds, ttl > 0 { parts.append("ttl=\(ttl)") }
        parts.append("network=\(effectiveNetworkName)")
        parts.append("noDNS=\(disableDNS)")
        parts.append("dns=\(dnsServers.sorted().joined(separator: ","))")
        if !dnsDomain.isEmpty { parts.append("dnsDomain=\(dnsDomain)") }
        if !dnsSearchDomains.isEmpty { parts.append("dnsSearch=\(dnsSearchDomains.sorted().joined(separator: ","))") }
        parts.append("tmpfs=\(tmpfsPaths.sorted().joined(separator: ","))")
        let mountSpecs = mounts.map { "\($0.hostPath):\($0.containerPath):\($0.readOnly ? "ro" : "rw")" }.sorted()
        parts.append("mounts=\(mountSpecs.joined(separator: ";"))")
        let portSpecs = publishedPorts.map { "\($0.hostAddress):\($0.hostPort):\($0.containerPort)/\($0.proto.lowercased())" }.sorted()
        parts.append("ports=\(portSpecs.joined(separator: ";"))")
        if !publishedSockets.isEmpty {
            let sockSpecs = publishedSockets.map { "\($0.hostPath):\($0.containerPath)" }.sorted()
            parts.append("sockets=\(sockSpecs.joined(separator: ";"))")
        }
        parts.append("capDrop=\(dropCapabilities.map { $0.uppercased() }.sorted().joined(separator: ","))")
        parts.append("capAdd=\(addCapabilities.map { $0.uppercased() }.sorted().joined(separator: ","))")
        parts.append("workdir=\(workdir)")
        parts.append("user=\(user)")
        let envSpecs = environment.keys.sorted().map { key in
            let val = AppleContainerService.isSensitiveEnvKey(key) ? "<REDACTED>" : (environment[key] ?? "")
            return "\(key)=\(val)"
        }
        parts.append("env=\(envSpecs.joined(separator: ";"))")
        let labelSpecs = labels.keys.sorted().map { "\($0)=\(labels[$0] ?? "")" }
        parts.append("labels=\(labelSpecs.joined(separator: ";"))")
        parts.append("cmd=\(command.joined(separator: "\u{0}"))")
        let canonical = parts.joined(separator: "\n")
        return HostSecurityAuditor.sha256Hex(data: Data(canonical.utf8))
    }

    public var effectiveNetworkName: String {
        switch networkMode {
        case .internalOnly: return AppleContainerService.internalNetworkName
        case .defaultVMNet: return "default"
        case .custom:
            let trimmed = customNetworkName.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? "default" : trimmed
        }
    }
}

// MARK: - Instance & Trace Models

public struct AgentSandboxInstance: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let status: String
    public let image: String
    public let cpus: Int
    public let memoryBytes: UInt64
    public let ipAddress: String?
    public let networkName: String?
    public let gateway: String?
    public let readOnlyRootFS: Bool
    public let mounts: [String]
    public let publishedPorts: [String]
    public let labels: [String: String]
    public let isLimenManaged: Bool
    public let agentId: String?
    public let sessionId: String?
    public let purpose: String?
    public let preset: String?
    public let configSHA256: String?
    public let ttlSeconds: Int?
    public let expiresAtEpoch: Int64?
    public var memoryUsageBytes: UInt64?
    public var cpuUsageUsec: UInt64?
    public var networkRxBytes: UInt64?
    public var networkTxBytes: UInt64?
    public var numProcesses: Int?

    public var isRunning: Bool {
        status.lowercased() == "running"
    }

    public var expiresAt: Date? {
        expiresAtEpoch.map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    nonisolated public func remainingTTLSeconds(at now: Date = Date()) -> Int? {
        guard let exp = expiresAtEpoch else { return nil }
        return Int(exp - Int64(now.timeIntervalSince1970))
    }

    nonisolated public func isTTLExpired(at now: Date = Date()) -> Bool {
        guard let rem = remainingTTLSeconds(at: now) else { return false }
        return rem <= 0
    }

    nonisolated public init(
        id: String,
        status: String,
        image: String,
        cpus: Int,
        memoryBytes: UInt64,
        ipAddress: String? = nil,
        networkName: String? = nil,
        gateway: String? = nil,
        readOnlyRootFS: Bool = false,
        mounts: [String] = [],
        publishedPorts: [String] = [],
        labels: [String: String] = [:],
        isLimenManaged: Bool = false,
        agentId: String? = nil,
        sessionId: String? = nil,
        purpose: String? = nil,
        preset: String? = nil,
        configSHA256: String? = nil,
        ttlSeconds: Int? = nil,
        expiresAtEpoch: Int64? = nil,
        memoryUsageBytes: UInt64? = nil,
        cpuUsageUsec: UInt64? = nil,
        networkRxBytes: UInt64? = nil,
        networkTxBytes: UInt64? = nil,
        numProcesses: Int? = nil
    ) {
        self.id = id
        self.status = status
        self.image = image
        self.cpus = cpus
        self.memoryBytes = memoryBytes
        self.ipAddress = ipAddress
        self.networkName = networkName
        self.gateway = gateway
        self.readOnlyRootFS = readOnlyRootFS
        self.mounts = mounts
        self.publishedPorts = publishedPorts
        self.labels = labels
        self.isLimenManaged = isLimenManaged
        self.agentId = agentId
        self.sessionId = sessionId
        self.purpose = purpose
        self.preset = preset
        self.configSHA256 = configSHA256
        self.ttlSeconds = ttlSeconds
        self.expiresAtEpoch = expiresAtEpoch
        self.memoryUsageBytes = memoryUsageBytes
        self.cpuUsageUsec = cpuUsageUsec
        self.networkRxBytes = networkRxBytes
        self.networkTxBytes = networkTxBytes
        self.numProcesses = numProcesses
    }
}

public enum SandboxTraceEventType: String, CaseIterable, Codable, Equatable, Sendable {
    case created
    case started
    case exec
    case stopped
    case deleted
    case pfQuarantined = "pf_quarantined"
    case pfReleased = "pf_released"
    case autoQuarantined = "auto_quarantined"
    case networkPolicyUpdated = "net_policy_updated"
    case networkAction = "network"
    case fileCopy = "cp"
    case committed = "commit"
    case exported = "export"
    case ephemeralTask = "task"
    case imageAction = "image"
    case stageOutBlocked = "stage_out_blocked"
    case ttlExpired = "ttl_expired"
    case specAction = "spec"
    case policyBlocked = "policy_blocked"
    case systemAction = "system"
}

public struct SandboxTraceEvent: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let timestamp: Date
    public let sandboxName: String
    public let agentId: String?
    public let sessionId: String?
    public let eventType: SandboxTraceEventType
    public let summary: String
    public let command: String?
    public let exitCode: Int32?
    public let durationMs: Double?
    public let stdoutPreview: String?
    public let stderrPreview: String?
    public let configSHA256: String?
    public let vmIPAddress: String?

    nonisolated public init(
        id: String = UUID().uuidString,
        timestamp: Date = Date(),
        sandboxName: String,
        agentId: String? = nil,
        sessionId: String? = nil,
        eventType: SandboxTraceEventType,
        summary: String,
        command: String? = nil,
        exitCode: Int32? = nil,
        durationMs: Double? = nil,
        stdoutPreview: String? = nil,
        stderrPreview: String? = nil,
        configSHA256: String? = nil,
        vmIPAddress: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.sandboxName = sandboxName
        self.agentId = agentId
        self.sessionId = sessionId
        self.eventType = eventType
        self.summary = summary
        self.command = command
        self.exitCode = exitCode
        self.durationMs = durationMs
        self.stdoutPreview = stdoutPreview
        self.stderrPreview = stderrPreview
        self.configSHA256 = configSHA256
        self.vmIPAddress = vmIPAddress
    }
}

public struct SandboxExecResult: Codable, Equatable, Sendable {
    public let sandboxName: String
    public let command: [String]
    public let exitCode: Int32
    public let durationMs: Double
    public let stdout: String
    public let stderr: String
    public let traceId: String

    nonisolated public init(
        sandboxName: String,
        command: [String],
        exitCode: Int32,
        durationMs: Double,
        stdout: String,
        stderr: String,
        traceId: String
    ) {
        self.sandboxName = sandboxName
        self.command = command
        self.exitCode = exitCode
        self.durationMs = durationMs
        self.stdout = stdout
        self.stderr = stderr
        self.traceId = traceId
    }
}

public struct SandboxLaunchResult: Codable, Equatable, Sendable {
    public let dryRun: Bool
    public let name: String
    public let image: String
    public let preset: SandboxSecurityPreset
    public let network: String
    public let configSHA256: String
    public let arguments: [String]
    public let commandPreview: String
    public let output: String?
    public let traceId: String?

    nonisolated public init(
        dryRun: Bool,
        name: String,
        image: String,
        preset: SandboxSecurityPreset,
        network: String,
        configSHA256: String,
        arguments: [String],
        commandPreview: String,
        output: String? = nil,
        traceId: String? = nil
    ) {
        self.dryRun = dryRun
        self.name = name
        self.image = image
        self.preset = preset
        self.network = network
        self.configSHA256 = configSHA256
        self.arguments = arguments
        self.commandPreview = commandPreview
        self.output = output
        self.traceId = traceId
    }
}

public enum SandboxServiceError: Error, LocalizedError, Sendable, Equatable {
    case validationFailed(String)
    case runtimeUnavailable(String)
    case commandFailed(String)

    public var errorDescription: String? {
        switch self {
        case .validationFailed(let msg): return msg
        case .runtimeUnavailable(let msg): return msg
        case .commandFailed(let msg): return msg
        }
    }
}

// MARK: - Persistent Trace Ledger (NDJSON / JSONL)

public final class AppleContainerTraceStore: @unchecked Sendable {
    public static let shared = AppleContainerTraceStore()

    private let fileURL: URL
    private let lock = NSLock()
    private let maxEntries = 1000

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            self.fileURL = base
                .appendingPathComponent("Limen", isDirectory: true)
                .appendingPathComponent("sandbox-traces.jsonl")
        }
    }

    public var path: String { fileURL.path }

    public func record(_ event: SandboxTraceEvent) {
        lock.lock()
        defer { lock.unlock() }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard var data = try? encoder.encode(event) else { return }
        data.append(0x0A)

        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        if FileManager.default.fileExists(atPath: fileURL.path),
           let handle = try? FileHandle(forWritingTo: fileURL) {
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: data)
            try? handle.close()
            trimIfNeededLocked()
        } else {
            try? data.write(to: fileURL, options: .atomic)
        }
    }

    public func load(sandboxName: String? = nil, agentId: String? = nil, limit: Int = 200) -> [SandboxTraceEvent] {
        lock.lock()
        defer { lock.unlock() }

        guard let raw = try? Data(contentsOf: fileURL), !raw.isEmpty else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let nameFilter = sandboxName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let agentFilter = agentId?.trimmingCharacters(in: .whitespacesAndNewlines)

        var events: [SandboxTraceEvent] = []
        let lines = raw.split(separator: 0x0A)
        for line in lines.reversed() {
            guard !line.isEmpty,
                  let ev = try? decoder.decode(SandboxTraceEvent.self, from: Data(line)) else {
                continue
            }
            if let nf = nameFilter, !nf.isEmpty, ev.sandboxName != nf { continue }
            if let af = agentFilter, !af.isEmpty, ev.agentId != af { continue }
            events.append(ev)
            if limit > 0 && events.count >= limit { break }
        }
        return events
    }

    public func clear(sandboxName: String? = nil) {
        lock.lock()
        defer { lock.unlock() }

        guard let name = sandboxName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else {
            try? FileManager.default.removeItem(at: fileURL)
            return
        }

        guard let raw = try? Data(contentsOf: fileURL), !raw.isEmpty else { return }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601

        var kept = Data()
        for line in raw.split(separator: 0x0A) {
            guard !line.isEmpty,
                  let ev = try? decoder.decode(SandboxTraceEvent.self, from: Data(line)) else { continue }
            if ev.sandboxName != name, let encoded = try? encoder.encode(ev) {
                kept.append(encoded)
                kept.append(0x0A)
            }
        }
        if kept.isEmpty {
            try? FileManager.default.removeItem(at: fileURL)
        } else {
            try? kept.write(to: fileURL, options: .atomic)
        }
    }

    private func trimIfNeededLocked() {
        guard let raw = try? Data(contentsOf: fileURL) else { return }
        let lines = raw.split(separator: 0x0A)
        guard lines.count > maxEntries else { return }
        var trimmed = Data()
        for line in lines.suffix(maxEntries) {
            trimmed.append(contentsOf: line)
            trimmed.append(0x0A)
        }
        try? trimmed.write(to: fileURL, options: .atomic)
    }
}

// MARK: - Apple Container Service

public enum AppleContainerService {
    public static let internalNetworkName = "limen-internal"
    public static let managedLabelKey = "com.limen.managed"

    private static let candidatePaths = [
        "/usr/local/bin/container",
        "/opt/homebrew/bin/container",
    ]

    private static let blockedExactMountPaths: Set<String> = [
        "/",
        "/System",
        "/Library",
        "/Users",
        "/Volumes",
        "/etc",
        "/private/etc",
        "/var/db",
        "/private/var/db",
        "/var/root",
        "/private/var/root",
    ]

    private static let sensitiveHomeSubpaths: [String] = [
        ".ssh",
        "Library/Keychains",
        ".aws",
        ".gnupg",
        ".config/gcloud",
        ".kube",
        "Library/Application Support/Limen",
    ]

    private static let sensitiveEnvSubstrings: [String] = [
        "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "PRIVATE_KEY", "AUTH", "CREDENTIAL"
    ]

    // MARK: - Policy Validation & Redaction

    nonisolated public static func isSensitiveEnvKey(_ key: String) -> Bool {
        let upper = key.uppercased()
        return sensitiveEnvSubstrings.contains(where: { upper.contains($0) })
    }

    nonisolated public static func validateHostMountPath(_ rawPath: String) -> Result<String, SandboxServiceError> {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failure(.validationFailed("Host mount path cannot be empty."))
        }
        guard !trimmed.contains(",") else {
            return .failure(.validationFailed("Host mount path cannot contain commas (breaks --mount CSV syntax)."))
        }

        let expanded = (trimmed as NSString).expandingTildeInPath
        guard expanded.hasPrefix("/") else {
            return .failure(.validationFailed("Host mount path must be absolute: '\(trimmed)'."))
        }

        let standardized = (expanded as NSString).standardizingPath
        let resolved = ((standardized as NSString).resolvingSymlinksInPath as NSString).standardizingPath

        if blockedExactMountPaths.contains(resolved) || blockedExactMountPaths.contains(standardized) {
            return .failure(.validationFailed("Mounting system root '\(resolved)' into an agent sandbox is blocked by policy."))
        }

        let homeRaw = (NSHomeDirectory() as NSString).standardizingPath
        let homeResolved = ((homeRaw as NSString).resolvingSymlinksInPath as NSString).standardizingPath
        if resolved == homeRaw || resolved == homeResolved {
            return .failure(.validationFailed("Mounting your entire home directory is blocked; select a specific project/workspace folder."))
        }

        for rel in sensitiveHomeSubpaths {
            let blockedRaw = (homeRaw as NSString).appendingPathComponent(rel)
            let blockedResolved = (homeResolved as NSString).appendingPathComponent(rel)
            if resolved == blockedRaw || resolved.hasPrefix(blockedRaw + "/")
                || resolved == blockedResolved || resolved.hasPrefix(blockedResolved + "/") {
                return .failure(.validationFailed("Mounting sensitive credential directory '\(rel)' is blocked by policy."))
            }
        }

        // Also block system /etc subdirectories except explicit allowed subpaths if someone tries /etc/...
        if resolved.hasPrefix("/etc/") || resolved.hasPrefix("/private/etc/") {
            return .failure(.validationFailed("Mounting '\(resolved)' under /etc is blocked by policy."))
        }
        if resolved.hasPrefix("/var/db/") || resolved.hasPrefix("/private/var/db/")
            || resolved.hasPrefix("/var/root/") || resolved.hasPrefix("/private/var/root/") {
            return .failure(.validationFailed("Mounting privileged system path '\(resolved)' is blocked by policy."))
        }

        return .success(resolved)
    }

    nonisolated public static func validateConfig(_ config: AgentSandboxConfig) -> Result<Void, SandboxServiceError> {
        let name = config.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= 63 else {
            return .failure(.validationFailed("Sandbox name must be 1–63 characters."))
        }
        guard let nameRegex = try? NSRegularExpression(pattern: "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$"),
              nameRegex.firstMatch(in: name, range: NSRange(location: 0, length: name.utf16.count)) != nil else {
            return .failure(.validationFailed("Sandbox name must start with a letter/digit and contain only letters, digits, '.', '_', or '-'."))
        }

        let image = config.image.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !image.isEmpty, !image.hasPrefix("-"),
              image.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            return .failure(.validationFailed("Image reference '\(config.image)' is invalid."))
        }

        guard (1...32).contains(config.cpus) else {
            return .failure(.validationFailed("CPU count must be between 1 and 32."))
        }
        guard (256...65536).contains(config.memoryMB) else {
            return .failure(.validationFailed("Memory must be between 256 MB and 65536 MB."))
        }

        if config.networkMode == .custom {
            let net = config.customNetworkName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !net.isEmpty, net.rangeOfCharacter(from: .whitespacesAndNewlines) == nil, !net.contains(",") else {
                return .failure(.validationFailed("Custom network name is invalid."))
            }
        }

        for tmpfs in config.tmpfsPaths {
            guard tmpfs.hasPrefix("/"), !tmpfs.contains(",") else {
                return .failure(.validationFailed("tmpfs path '\(tmpfs)' must start with '/' and contain no commas."))
            }
        }

        for mount in config.mounts {
            if case .failure(let err) = validateHostMountPath(mount.hostPath) {
                return .failure(err)
            }
            let target = mount.containerPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard target.hasPrefix("/"), !target.contains(",") else {
                return .failure(.validationFailed("Container mount target '\(mount.containerPath)' must be an absolute path with no commas."))
            }
        }

        for dns in config.dnsServers {
            let trimmed = dns.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isValidIP(trimmed) else {
                return .failure(.validationFailed("DNS server '\(dns)' is not a valid IPv4/IPv6 address."))
            }
        }
        let dnsDom = config.dnsDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        if !dnsDom.isEmpty && !SandboxNetworkPolicy.isValidHostname(dnsDom) {
            return .failure(.validationFailed("DNS domain '\(config.dnsDomain)' is not a valid domain name."))
        }
        for searchDom in config.dnsSearchDomains {
            let trimmed = searchDom.trimmingCharacters(in: .whitespacesAndNewlines)
            guard SandboxNetworkPolicy.isValidHostname(trimmed) else {
                return .failure(.validationFailed("DNS search domain '\(searchDom)' is not a valid domain name."))
            }
        }

        for pub in config.publishedPorts {
            guard pub.hostPort > 0 && pub.containerPort > 0 else {
                return .failure(.validationFailed("Published ports must be between 1 and 65535."))
            }
            let proto = pub.proto.lowercased()
            guard proto == "tcp" || proto == "udp" else {
                return .failure(.validationFailed("Port protocol '\(pub.proto)' must be 'tcp' or 'udp'."))
            }
            let addr = pub.hostAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            if !addr.isEmpty && !isValidIP(addr) {
                return .failure(.validationFailed("Published host IP '\(pub.hostAddress)' is invalid."))
            }
        }

        for sock in config.publishedSockets {
            let hostDir = (sock.hostPath as NSString).deletingLastPathComponent
            if case .failure(let err) = validateHostMountPath(hostDir) {
                return .failure(err)
            }
            let target = sock.containerPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard target.hasPrefix("/"), !target.contains(":"), !target.contains(",") else {
                return .failure(.validationFailed("Published socket container path '\(sock.containerPath)' must be absolute with no ':' or ','."))
            }
        }

        let capRegex = try? NSRegularExpression(pattern: "^[A-Za-z0-9_]+$")
        for cap in config.dropCapabilities + config.addCapabilities {
            let trimmed = cap.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  capRegex?.firstMatch(in: trimmed, range: NSRange(location: 0, length: trimmed.utf16.count)) != nil else {
                return .failure(.validationFailed("Capability '\(cap)' must be alphanumeric/underscore (e.g. ALL, CAP_NET_RAW)."))
            }
        }

        for key in config.environment.keys {
            guard !key.isEmpty, !key.contains("="), key.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
                return .failure(.validationFailed("Environment variable key '\(key)' is invalid."))
            }
        }

        if let ttl = config.ttlSeconds {
            guard (30...(7 * 86_400)).contains(ttl) else {
                return .failure(.validationFailed("Sandbox TTL (\(ttl)s) must be between 30 seconds and 7 days."))
            }
        }

        return .success(())
    }

    nonisolated private static func isValidIP(_ ip: String) -> Bool {
        var addr4 = in_addr()
        var addr6 = in6_addr()
        return inet_pton(AF_INET, ip, &addr4) == 1 || inet_pton(AF_INET6, ip, &addr6) == 1
    }

    nonisolated public static func buildContainerArguments(
        for config: AgentSandboxConfig,
        startImmediately: Bool = true,
        referenceNow: Date = Date()
    ) throws -> [String] {
        if case .failure(let err) = validateConfig(config) {
            throw err
        }

        var args: [String] = [startImmediately ? "run" : "create"]
        if startImmediately {
            args.append("-d")
        }

        args.append(contentsOf: ["--name", config.name.trimmingCharacters(in: .whitespacesAndNewlines)])
        args.append(contentsOf: ["-c", "\(config.cpus)"])
        args.append(contentsOf: ["-m", "\(config.memoryMB)M"])

        if config.initProcess { args.append("--init") }
        if config.readOnlyRootFS { args.append("--read-only") }
        if config.rosetta { args.append("--rosetta") }
        if config.forwardSSHAgent { args.append("--ssh") }
        if config.autoRemove { args.append("--rm") }

        for tmpfs in config.tmpfsPaths {
            args.append(contentsOf: ["--tmpfs", tmpfs])
        }

        for mount in config.mounts {
            let resolvedHost = try validateHostMountPath(mount.hostPath).get()
            let target = mount.containerPath.trimmingCharacters(in: .whitespacesAndNewlines)
            var spec = "type=bind,source=\(resolvedHost),target=\(target)"
            if mount.readOnly {
                spec += ",readonly"
            }
            args.append(contentsOf: ["--mount", spec])
        }

        args.append(contentsOf: ["--network", config.effectiveNetworkName])

        if config.disableDNS {
            args.append("--no-dns")
        } else {
            for dns in config.dnsServers {
                args.append(contentsOf: ["--dns", dns.trimmingCharacters(in: .whitespacesAndNewlines)])
            }
            let dnsDom = config.dnsDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            if !dnsDom.isEmpty {
                args.append(contentsOf: ["--dns-domain", dnsDom])
            }
            for searchDom in config.dnsSearchDomains {
                let trimmed = searchDom.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    args.append(contentsOf: ["--dns-search", trimmed])
                }
            }
        }

        for pub in config.publishedPorts {
            let proto = pub.proto.lowercased()
            let addr = pub.hostAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            let spec = addr.isEmpty
                ? "\(pub.hostPort):\(pub.containerPort)/\(proto)"
                : "\(addr):\(pub.hostPort):\(pub.containerPort)/\(proto)"
            args.append(contentsOf: ["-p", spec])
        }

        for sock in config.publishedSockets {
            let host = (sock.hostPath.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).expandingTildeInPath
            let target = sock.containerPath.trimmingCharacters(in: .whitespacesAndNewlines)
            args.append(contentsOf: ["--publish-socket", "\(host):\(target)"])
        }

        for cap in config.dropCapabilities {
            args.append(contentsOf: ["--cap-drop", cap.uppercased()])
        }
        for cap in config.addCapabilities {
            args.append(contentsOf: ["--cap-add", cap.uppercased()])
        }

        let workdir = config.workdir.trimmingCharacters(in: .whitespacesAndNewlines)
        if !workdir.isEmpty {
            args.append(contentsOf: ["-w", workdir])
        }
        let user = config.user.trimmingCharacters(in: .whitespacesAndNewlines)
        if !user.isEmpty {
            args.append(contentsOf: ["-u", user])
        }

        for key in config.environment.keys.sorted() {
            args.append(contentsOf: ["-e", "\(key)=\(config.environment[key] ?? "")"])
        }

        var mergedLabels = config.labels
        mergedLabels[managedLabelKey] = "true"
        mergedLabels["com.limen.preset"] = config.preset.rawValue
        mergedLabels["com.limen.agent"] = config.agentId
        if !config.sessionId.isEmpty {
            mergedLabels["com.limen.session"] = config.sessionId
        }
        if !config.purpose.isEmpty {
            mergedLabels["com.limen.purpose"] = config.purpose
        }
        mergedLabels["com.limen.config_sha256"] = config.configSHA256()
        if let ttl = config.ttlSeconds, ttl > 0 {
            mergedLabels["com.limen.ttl_seconds"] = "\(ttl)"
            let expEpoch = Int64(referenceNow.timeIntervalSince1970) + Int64(ttl)
            mergedLabels["com.limen.expires_at_epoch"] = "\(expEpoch)"
        }

        for key in mergedLabels.keys.sorted() {
            args.append(contentsOf: ["-l", "\(key)=\(mergedLabels[key] ?? "")"])
        }

        args.append(config.image.trimmingCharacters(in: .whitespacesAndNewlines))
        args.append(contentsOf: config.command)
        return args
    }

    /// Renders a shell-safe preview string while redacting sensitive `-e KEY=...` values.
    nonisolated public static func renderShellPreview(
        binaryPath: String = "container",
        arguments: [String]
    ) -> String {
        var rendered: [String] = [shellQuote(binaryPath)]
        var redactNextEnv = false
        for arg in arguments {
            if redactNextEnv {
                redactNextEnv = false
                if let eq = arg.firstIndex(of: "=") {
                    let key = String(arg[..<eq])
                    if isSensitiveEnvKey(key) {
                        rendered.append(shellQuote("\(key)=<REDACTED>"))
                        continue
                    }
                }
            }
            if arg == "-e" || arg == "--env" {
                redactNextEnv = true
            }
            rendered.append(shellQuote(arg))
        }
        return rendered.joined(separator: " ")
    }

    nonisolated private static func shellQuote(_ token: String) -> String {
        let safe = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._/:=@,+"))
        if !token.isEmpty && token.unicodeScalars.allSatisfy({ safe.contains($0) }) {
            return token
        }
        return "'" + token.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: - Tolerant JSON Parsers (apple/container 1.6+)

    nonisolated public static func parseContainersJSON(_ data: Data) -> [AgentSandboxInstance] {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) else {
            return []
        }

        let dicts: [[String: Any]]
        if let arr = json as? [[String: Any]] {
            dicts = arr
        } else if let obj = json as? [String: Any] {
            if let nested = obj["containers"] as? [[String: Any]] {
                dicts = nested
            } else {
                dicts = [obj]
            }
        } else {
            return []
        }

        return dicts.compactMap { parseContainerDict($0) }
    }

    nonisolated private static func parseContainerDict(_ dict: [String: Any]) -> AgentSandboxInstance? {
        let config = (dict["configuration"] as? [String: Any]) ?? [:]

        let id = (config["id"] as? String)
            ?? (dict["id"] as? String)
            ?? (config["name"] as? String)
            ?? (dict["name"] as? String)
            ?? ""
        guard !id.isEmpty else { return nil }

        let status = (dict["status"] as? String)
            ?? (dict["state"] as? String)
            ?? "unknown"

        let image: String
        if let imgDict = config["image"] as? [String: Any], let ref = imgDict["reference"] as? String {
            image = ref
        } else if let ref = config["image"] as? String {
            image = ref
        } else if let ref = dict["image"] as? String {
            image = ref
        } else {
            image = "unknown"
        }

        let resources = (config["resources"] as? [String: Any]) ?? (dict["resources"] as? [String: Any]) ?? [:]
        let cpus = (resources["cpus"] as? Int) ?? (resources["cpus"] as? NSNumber)?.intValue ?? 0
        let memoryBytes = (resources["memoryInBytes"] as? NSNumber)?.uint64Value
            ?? (resources["memory"] as? NSNumber)?.uint64Value
            ?? 0

        var ipAddress: String?
        var networkName: String?
        var gateway: String?
        if let networks = dict["networks"] as? [[String: Any]], let first = networks.first {
            networkName = first["network"] as? String
            gateway = first["gateway"] as? String
            if let rawAddr = first["address"] as? String ?? first["ipv4Address"] as? String {
                ipAddress = rawAddr.split(separator: "/").first.map(String.init)
            }
        } else if let cfgNets = config["networks"] as? [[String: Any]], let first = cfgNets.first {
            networkName = first["network"] as? String
        }

        let readOnlyRootFS = (config["readOnly"] as? Bool) ?? (dict["readOnly"] as? Bool) ?? false

        var mounts: [String] = []
        if let rawMounts = config["mounts"] as? [[String: Any]] {
            for m in rawMounts {
                let src = (m["source"] as? String) ?? ""
                let dst = (m["destination"] as? String) ?? (m["target"] as? String) ?? ""
                let isRO = (m["readOnly"] as? Bool) ?? false
                let opts = (m["options"] as? [String]) ?? []
                let roFlag = isRO || opts.contains("ro") || opts.contains("readonly")
                if !dst.isEmpty {
                    mounts.append("\(src.isEmpty ? "volume" : src) -> \(dst)\(roFlag ? " (ro)" : " (rw)")")
                }
            }
        }

        var publishedPorts: [String] = []
        if let rawPorts = config["publishedPorts"] as? [[String: Any]] {
            for p in rawPorts {
                let hostAddr = (p["hostAddress"] as? String) ?? "127.0.0.1"
                let hostPort = (p["hostPort"] as? NSNumber)?.intValue ?? 0
                let containerPort = (p["containerPort"] as? NSNumber)?.intValue ?? 0
                let proto = (p["proto"] as? String) ?? "tcp"
                if hostPort > 0 || containerPort > 0 {
                    publishedPorts.append("\(hostAddr):\(hostPort)->\(containerPort)/\(proto)")
                }
            }
        }

        let rawLabels = (config["labels"] as? [String: String]) ?? (dict["labels"] as? [String: String]) ?? [:]
        let isManaged = rawLabels[managedLabelKey]?.lowercased() == "true"

        return AgentSandboxInstance(
            id: id,
            status: status,
            image: image,
            cpus: cpus,
            memoryBytes: memoryBytes,
            ipAddress: ipAddress,
            networkName: networkName,
            gateway: gateway,
            readOnlyRootFS: readOnlyRootFS,
            mounts: mounts,
            publishedPorts: publishedPorts,
            labels: rawLabels,
            isLimenManaged: isManaged,
            agentId: rawLabels["com.limen.agent"],
            sessionId: rawLabels["com.limen.session"],
            purpose: rawLabels["com.limen.purpose"],
            preset: rawLabels["com.limen.preset"],
            configSHA256: rawLabels["com.limen.config_sha256"],
            ttlSeconds: rawLabels["com.limen.ttl_seconds"].flatMap(Int.init),
            expiresAtEpoch: rawLabels["com.limen.expires_at_epoch"].flatMap(Int64.init)
        )
    }

    nonisolated public static func mergeStatsJSON(
        _ statsData: Data,
        into instances: [AgentSandboxInstance]
    ) -> [AgentSandboxInstance] {
        guard !statsData.isEmpty,
              let arr = (try? JSONSerialization.jsonObject(with: statsData)) as? [[String: Any]] else {
            return instances
        }
        var byID: [String: [String: Any]] = [:]
        for item in arr {
            if let id = item["id"] as? String {
                byID[id] = item
            }
        }
        return instances.map { inst in
            guard let stat = byID[inst.id] else { return inst }
            var copy = inst
            copy.memoryUsageBytes = (stat["memoryUsageBytes"] as? NSNumber)?.uint64Value
            copy.cpuUsageUsec = (stat["cpuUsageUsec"] as? NSNumber)?.uint64Value
            copy.networkRxBytes = (stat["networkRxBytes"] as? NSNumber)?.uint64Value
            copy.networkTxBytes = (stat["networkTxBytes"] as? NSNumber)?.uint64Value
            copy.numProcesses = (stat["numProcesses"] as? NSNumber)?.intValue
            return copy
        }
    }

    // MARK: - Subprocess Execution (Non-Blocking waitpid, Explicit PATH)

    struct CommandOutput {
        let exitCode: Int32
        let stdout: String
        let stderr: String
        let durationMs: Double
        let timedOut: Bool
    }

    nonisolated static func buildEnvironment() -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        let homeBin = (NSHomeDirectory() as NSString).appendingPathComponent(".local/bin")
        let required = "/usr/local/bin:/opt/homebrew/bin:\(homeBin):/usr/bin:/bin:/usr/sbin:/sbin"
        if let existing = env["PATH"], !existing.isEmpty {
            env["PATH"] = "\(required):\(existing)"
        } else {
            env["PATH"] = required
        }
        return env
    }

    nonisolated static func runCommand(
        executable: String,
        arguments: [String],
        timeoutSeconds: Double = 30.0,
        maxOutputBytes: Int = 512 * 1024
    ) -> CommandOutput {
        #if os(macOS)
        let t0 = DispatchTime.now().uptimeNanoseconds
        let proc = Foundation.Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        proc.environment = buildEnvironment()
        proc.standardInput = FileHandle.nullDevice

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
            return CommandOutput(exitCode: -1, stdout: "", stderr: error.localizedDescription, durationMs: elapsed, timedOut: false)
        }

        let pid = proc.processIdentifier
        let outFD = outPipe.fileHandleForReading.fileDescriptor
        let errFD = errPipe.fileHandleForReading.fileDescriptor
        _ = fcntl(outFD, F_SETFL, fcntl(outFD, F_GETFL) | O_NONBLOCK)
        _ = fcntl(errFD, F_SETFL, fcntl(errFD, F_GETFL) | O_NONBLOCK)

        var outData = Data()
        var errData = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        var exited = false
        var exitCode: Int32 = -1
        var timedOut = false

        func drain(_ fd: Int32, into data: inout Data) {
            while data.count < maxOutputBytes {
                let n = Darwin.read(fd, &buf, buf.count)
                if n > 0 {
                    data.append(contentsOf: buf[0..<min(n, maxOutputBytes - data.count)])
                } else {
                    break
                }
            }
        }

        let maxTicks = max(10, Int(timeoutSeconds * 100.0))
        for _ in 0..<maxTicks {
            drain(outFD, into: &outData)
            drain(errFD, into: &errData)
            var status: Int32 = 0
            let rc = waitpid(pid, &status, WNOHANG)
            if rc == pid {
                exited = true
                exitCode = (status & 0x7F) == 0 ? ((status >> 8) & 0xFF) : -1
                break
            } else if rc < 0 && errno == ECHILD {
                exited = true
                break
            }
            usleep(10_000)
        }

        if !exited {
            timedOut = true
            kill(pid, SIGKILL)
            var status: Int32 = 0
            for _ in 0..<20 {
                let rc = waitpid(pid, &status, WNOHANG)
                if rc == pid || (rc < 0 && errno == ECHILD) { break }
                usleep(10_000)
            }
        }

        drain(outFD, into: &outData)
        drain(errFD, into: &errData)
        try? outPipe.fileHandleForReading.close()
        try? errPipe.fileHandleForReading.close()

        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
        let stdout = String(decoding: outData, as: UTF8.self)
        let stderr = String(decoding: errData, as: UTF8.self)
        return CommandOutput(exitCode: exitCode, stdout: stdout, stderr: stderr, durationMs: elapsed, timedOut: timedOut)
        #else
        return CommandOutput(exitCode: -1, stdout: "", stderr: "Apple container runtime requires macOS.", durationMs: 0, timedOut: false)
        #endif
    }

    // MARK: - Runtime Discovery & Lifecycle

    nonisolated public static func locateBinary() -> String? {
        #if os(macOS)
        let fm = FileManager.default
        for path in candidatePaths where fm.isExecutableFile(atPath: path) {
            return path
        }
        return nil
        #else
        return nil
        #endif
    }

    nonisolated public static func detectRuntime() -> AppleContainerRuntimeState {
        #if os(macOS)
        guard let bin = locateBinary() else {
            return AppleContainerRuntimeState(
                status: .notInstalled,
                binaryPath: nil,
                version: nil,
                detail: "Apple `container` CLI was not found in /usr/local/bin or /opt/homebrew/bin.",
                installHint: "Install from https://github.com/apple/container/releases"
            )
        }

        let verRes = runCommand(executable: bin, arguments: ["--version"], timeoutSeconds: 5.0)
        let versionLine = verRes.stdout
            .split(whereSeparator: \.isNewline)
            .first
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }

        let statusRes = runCommand(executable: bin, arguments: ["system", "status", "--format", "json"], timeoutSeconds: 6.0)
        let combined = (statusRes.stdout + "\n" + statusRes.stderr).lowercased()

        if statusRes.exitCode == 0 && !combined.contains("not running") && !combined.contains("connection invalid") && !combined.contains("doesn’t exist") && !combined.contains("doesn't exist") {
            return AppleContainerRuntimeState(
                status: .ready,
                binaryPath: bin,
                version: versionLine,
                detail: "Apple Container API server is running and ready."
            )
        }

        // Fallback XPC probe via `list --quiet` in case `system status` returned a launchctl error in a restricted shell.
        let listRes = runCommand(executable: bin, arguments: ["list", "--quiet"], timeoutSeconds: 6.0)
        if listRes.exitCode == 0 {
            return AppleContainerRuntimeState(
                status: .ready,
                binaryPath: bin,
                version: versionLine,
                detail: "Apple Container API server is running and ready."
            )
        }

        let detail = statusRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        return AppleContainerRuntimeState(
            status: .serviceStopped,
            binaryPath: bin,
            version: versionLine,
            detail: detail.isEmpty ? "Container system service is stopped. Run `container system start`." : detail,
            installHint: "container system start --enable-kernel-install"
        )
        #else
        return AppleContainerRuntimeState(
            status: .unsupportedPlatform,
            binaryPath: nil,
            version: nil,
            detail: "Apple native containers require macOS on Apple Silicon."
        )
        #endif
    }

    nonisolated public static func startSystemService(enableKernelInstall: Bool = true) -> Result<String, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let flag = enableKernelInstall ? "--enable-kernel-install" : "--disable-kernel-install"
        let res = runCommand(executable: bin, arguments: ["system", "start", flag], timeoutSeconds: 120.0)
        let output = (res.stdout + "\n" + res.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: "_system",
                eventType: .systemAction,
                summary: "Started Apple Container system service",
                command: "container system start \(flag)",
                exitCode: res.exitCode,
                durationMs: res.durationMs,
                stdoutPreview: truncate(res.stdout, max: 400)
            ))
            return .success(output.isEmpty ? "Apple Container system service started." : output)
        }
        return .failure(.commandFailed(output.isEmpty ? "container system start failed (exit \(res.exitCode))." : output))
    }

    nonisolated public static func stopSystemService() -> Result<String, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let res = runCommand(executable: bin, arguments: ["system", "stop"], timeoutSeconds: 30.0)
        let output = (res.stdout + "\n" + res.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: "_system",
                eventType: .systemAction,
                summary: "Stopped Apple Container system service",
                command: "container system stop",
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success(output.isEmpty ? "Apple Container system service stopped." : output)
        }
        return .failure(.commandFailed(output.isEmpty ? "container system stop failed (exit \(res.exitCode))." : output))
    }

    nonisolated public static func ensureInternalNetwork() -> Result<Void, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let listRes = runCommand(executable: bin, arguments: ["network", "list", "--quiet"], timeoutSeconds: 10.0)
        if listRes.exitCode == 0 {
            let names = listRes.stdout.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            if names.contains(internalNetworkName) {
                return .success(())
            }
        }
        let createRes = runCommand(
            executable: bin,
            arguments: ["network", "create", "--internal", internalNetworkName],
            timeoutSeconds: 15.0
        )
        if createRes.exitCode == 0 {
            return .success(())
        }
        let err = (createRes.stderr + "\n" + createRes.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        if err.lowercased().contains("already exists") {
            return .success(())
        }
        return .failure(.commandFailed(err.isEmpty ? "Failed to create internal network '\(internalNetworkName)'." : err))
    }

    // MARK: - Virtual Network Management (`container network`)

    nonisolated public static func listNetworks() -> Result<[AppleContainerNetwork], SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let res = runCommand(executable: bin, arguments: ["network", "list", "--format", "json"], timeoutSeconds: 10.0)
        guard res.exitCode == 0 else {
            let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(err.isEmpty ? "container network list failed (exit \(res.exitCode))." : err))
        }
        return .success(AppleContainerNetwork.parseNetworksJSON(Data(res.stdout.utf8)))
    }

    nonisolated public static func createNetwork(
        name: String,
        internalOnly: Bool = true,
        subnet: String? = nil,
        subnetV6: String? = nil,
        labels: [String: String] = [:]
    ) -> Result<String, SandboxServiceError> {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let nameRegex = try? NSRegularExpression(pattern: "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$"),
              nameRegex.firstMatch(in: trimmed, range: NSRange(location: 0, length: trimmed.utf16.count)) != nil else {
            return .failure(.validationFailed("Network name '\(name)' must be 1–63 alphanumeric/._- characters."))
        }
        if let subnet, !subnet.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let cleanSub = subnet.trimmingCharacters(in: .whitespacesAndNewlines)
            guard cleanSub.contains("/"), FirewallContainmentService.validateIPOrCIDR(cleanSub) != nil else {
                return .failure(.validationFailed("Invalid IPv4 subnet CIDR '\(subnet)' (example: 10.88.0.0/24)."))
            }
        }
        if let subnetV6, !subnetV6.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let cleanV6 = subnetV6.trimmingCharacters(in: .whitespacesAndNewlines)
            guard cleanV6.contains("/"), FirewallContainmentService.validateIPOrCIDR(cleanV6) != nil else {
                return .failure(.validationFailed("Invalid IPv6 subnet prefix '\(subnetV6)'."))
            }
        }

        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }

        var args = ["network", "create"]
        if internalOnly { args.append("--internal") }
        if let subnet, !subnet.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            args.append(contentsOf: ["--subnet", subnet.trimmingCharacters(in: .whitespacesAndNewlines)])
        }
        if let subnetV6, !subnetV6.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            args.append(contentsOf: ["--subnet-v6", subnetV6.trimmingCharacters(in: .whitespacesAndNewlines)])
        }
        var mergedLabels = labels
        mergedLabels[managedLabelKey] = "true"
        for key in mergedLabels.keys.sorted() {
            args.append(contentsOf: ["--label", "\(key)=\(mergedLabels[key] ?? "")"])
        }
        args.append(trimmed)

        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 15.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: "_network",
                eventType: .networkAction,
                summary: "Created \(internalOnly ? "internal" : "NAT") network '\(trimmed)'" + (subnet.map { " (\($0))" } ?? ""),
                command: renderShellPreview(binaryPath: "container", arguments: args),
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Created network '\(trimmed)' (\(internalOnly ? "internal host-only" : "NAT")).")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to create network '\(trimmed)'." : err))
    }

    nonisolated public static func deleteNetwork(name: String) -> Result<String, SandboxServiceError> {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "default" else {
            return .failure(.validationFailed("Cannot delete the built-in 'default' network."))
        }
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let res = runCommand(executable: bin, arguments: ["network", "delete", trimmed], timeoutSeconds: 15.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: "_network",
                eventType: .networkAction,
                summary: "Deleted network '\(trimmed)'",
                command: "container network delete \(trimmed)",
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Deleted network '\(trimmed)'.")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to delete network '\(trimmed)'." : err))
    }

    // MARK: - Fleet Operations

    nonisolated public static func listSandboxes(
        includeStopped: Bool = true,
        managedOnly: Bool = false,
        includeStats: Bool = true
    ) -> Result<[AgentSandboxInstance], SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        var args = ["list", "--format", "json"]
        if includeStopped { args.append("--all") }
        let listRes = runCommand(executable: bin, arguments: args, timeoutSeconds: 12.0)
        guard listRes.exitCode == 0 else {
            let err = listRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(err.isEmpty ? "container list failed (exit \(listRes.exitCode))." : err))
        }

        var instances = parseContainersJSON(Data(listRes.stdout.utf8))
        if managedOnly {
            instances = instances.filter(\.isLimenManaged)
        }

        if includeStats && instances.contains(where: \.isRunning) {
            let statsRes = runCommand(executable: bin, arguments: ["stats", "--format", "json", "--no-stream"], timeoutSeconds: 8.0)
            if statsRes.exitCode == 0 {
                instances = mergeStatsJSON(Data(statsRes.stdout.utf8), into: instances)
            }
        }

        return .success(instances.sorted {
            if $0.isRunning != $1.isRunning { return $0.isRunning && !$1.isRunning }
            return $0.id.localizedCaseInsensitiveCompare($1.id) == .orderedAscending
        })
    }

    nonisolated public static func inspectSandbox(name: String) -> Result<AgentSandboxInstance, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let res = runCommand(executable: bin, arguments: ["inspect", name], timeoutSeconds: 10.0)
        guard res.exitCode == 0 else {
            let err = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(err.isEmpty ? "container inspect failed for '\(name)'." : err))
        }
        guard let instance = parseContainersJSON(Data(res.stdout.utf8)).first else {
            return .failure(.commandFailed("Unable to parse inspect output for '\(name)'."))
        }
        return .success(instance)
    }

    nonisolated public static func launchSandbox(
        config: AgentSandboxConfig,
        startImmediately: Bool = true,
        dryRun: Bool = false
    ) -> Result<SandboxLaunchResult, SandboxServiceError> {
        let args: [String]
        do {
            args = try buildContainerArguments(for: config, startImmediately: startImmediately)
        } catch let err as SandboxServiceError {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: config.name,
                agentId: config.agentId,
                sessionId: config.sessionId.isEmpty ? nil : config.sessionId,
                eventType: .policyBlocked,
                summary: "Policy blocked sandbox configuration: \(err.localizedDescription)",
                configSHA256: config.configSHA256()
            ))
            return .failure(err)
        } catch {
            return .failure(.validationFailed(error.localizedDescription))
        }

        let binLabel = locateBinary() ?? "container"
        let preview = renderShellPreview(binaryPath: binLabel, arguments: args)
        let sha = config.configSHA256()

        if dryRun {
            return .success(SandboxLaunchResult(
                dryRun: true,
                name: config.name,
                image: config.image,
                preset: config.preset,
                network: config.effectiveNetworkName,
                configSHA256: sha,
                arguments: args,
                commandPreview: preview
            ))
        }

        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }

        if config.networkMode == .internalOnly {
            if case .failure(let netErr) = ensureInternalNetwork() {
                return .failure(netErr)
            }
        }

        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 180.0)
        if res.exitCode != 0 {
            let errText = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(errText.isEmpty ? "Failed to launch sandbox '\(config.name)'." : errText))
        }

        let vmIP = inspectSandbox(name: config.name).toOptional?.ipAddress
        let ev = SandboxTraceEvent(
            sandboxName: config.name,
            agentId: config.agentId,
            sessionId: config.sessionId.isEmpty ? nil : config.sessionId,
            eventType: startImmediately ? .started : .created,
            summary: "\(startImmediately ? "Created & started" : "Created") \(config.preset.rawValue) sandbox (\(config.image))",
            command: preview,
            exitCode: res.exitCode,
            durationMs: res.durationMs,
            stdoutPreview: truncate(res.stdout, max: 400),
            stderrPreview: truncate(res.stderr, max: 400),
            configSHA256: sha,
            vmIPAddress: vmIP
        )
        AppleContainerTraceStore.shared.record(ev)

        return .success(SandboxLaunchResult(
            dryRun: false,
            name: config.name,
            image: config.image,
            preset: config.preset,
            network: config.effectiveNetworkName,
            configSHA256: sha,
            arguments: args,
            commandPreview: preview,
            output: res.stdout.trimmingCharacters(in: .whitespacesAndNewlines),
            traceId: ev.id
        ))
    }

    nonisolated public static func execInSandbox(
        name: String,
        command: [String],
        workdir: String? = nil,
        user: String? = nil,
        env: [String: String] = [:],
        agentId: String? = nil,
        sessionId: String? = nil,
        timeoutSeconds: Double = 60.0
    ) -> Result<SandboxExecResult, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        guard !command.isEmpty else {
            return .failure(.validationFailed("Exec command cannot be empty."))
        }

        var args = ["exec"]
        if let wd = workdir, !wd.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            args.append(contentsOf: ["-w", wd])
        }
        if let u = user, !u.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            args.append(contentsOf: ["-u", u])
        }
        for key in env.keys.sorted() {
            args.append(contentsOf: ["-e", "\(key)=\(env[key] ?? "")"])
        }
        args.append(name)
        args.append(contentsOf: command)

        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: timeoutSeconds)
        let cmdDisplay = command.joined(separator: " ")
        let preview = renderShellPreview(binaryPath: "container", arguments: args)
        let summary: String
        if res.timedOut {
            summary = "Exec timed out after \(Int(timeoutSeconds))s: \(cmdDisplay)"
        } else {
            summary = "Exec exit \(res.exitCode): \(cmdDisplay)"
        }

        let ev = SandboxTraceEvent(
            sandboxName: name,
            agentId: agentId,
            sessionId: sessionId,
            eventType: .exec,
            summary: String(summary.prefix(160)),
            command: preview,
            exitCode: res.exitCode,
            durationMs: res.durationMs,
            stdoutPreview: truncate(res.stdout, max: 600),
            stderrPreview: truncate(res.stderr, max: 600)
        )
        AppleContainerTraceStore.shared.record(ev)

        return .success(SandboxExecResult(
            sandboxName: name,
            command: command,
            exitCode: res.exitCode,
            durationMs: res.durationMs,
            stdout: res.stdout,
            stderr: res.timedOut ? (res.stderr + "\n[limen] command timed out after \(Int(timeoutSeconds))s") : res.stderr,
            traceId: ev.id
        ))
    }

    nonisolated public static func fetchLogs(name: String, tail: Int = 200, bootLog: Bool = false) -> Result<String, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        var args = ["logs"]
        if bootLog { args.append("--boot") }
        if tail > 0 { args.append(contentsOf: ["-n", "\(tail)"]) }
        args.append(name)

        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 12.0)
        if res.exitCode == 0 {
            return .success(res.stdout.isEmpty ? res.stderr : res.stdout)
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to fetch logs for '\(name)'." : err))
    }

    nonisolated public static func startSandbox(name: String) -> Result<String, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let res = runCommand(executable: bin, arguments: ["start", name], timeoutSeconds: 30.0)
        if res.exitCode == 0 {
            let inst = inspectSandbox(name: name).toOptional
            if var savedPolicy = SandboxNetworkPolicyStore.shared.policy(for: name), let ip = inst?.ipAddress {
                savedPolicy.vmIPAddress = ip
                savedPolicy.gatewayIP = inst?.gateway ?? savedPolicy.gatewayIP
                SandboxNetworkPolicyStore.shared.upsert(savedPolicy)
            }
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: name,
                agentId: inst?.agentId,
                sessionId: inst?.sessionId,
                eventType: .started,
                summary: "Started sandbox '\(name)'",
                command: "container start \(name)",
                exitCode: res.exitCode,
                durationMs: res.durationMs,
                vmIPAddress: inst?.ipAddress
            ))
            return .success("Started sandbox '\(name)'.")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to start sandbox '\(name)'." : err))
    }

    nonisolated public static func stopSandbox(name: String, timeoutSeconds: Int = 5) -> Result<String, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        let res = runCommand(executable: bin, arguments: ["stop", "-t", "\(max(1, timeoutSeconds))", name], timeoutSeconds: Double(timeoutSeconds) + 15.0)
        if res.exitCode == 0 {
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: name,
                eventType: .stopped,
                summary: "Stopped sandbox '\(name)'",
                command: "container stop -t \(timeoutSeconds) \(name)",
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Stopped sandbox '\(name)'.")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to stop sandbox '\(name)'." : err))
    }

    nonisolated public static func deleteSandbox(name: String, force: Bool = false) -> Result<String, SandboxServiceError> {
        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }
        var args = ["delete"]
        if force { args.append("--force") }
        args.append(name)
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 20.0)
        if res.exitCode == 0 {
            SandboxNetworkPolicyStore.shared.remove(sandboxName: name)
            AppleContainerTraceStore.shared.record(SandboxTraceEvent(
                sandboxName: name,
                eventType: .deleted,
                summary: "Deleted sandbox '\(name)'\(force ? " (forced)" : "")",
                command: renderShellPreview(binaryPath: "container", arguments: args),
                exitCode: res.exitCode,
                durationMs: res.durationMs
            ))
            return .success("Deleted sandbox '\(name)'.")
        }
        let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
        return .failure(.commandFailed(err.isEmpty ? "Failed to delete sandbox '\(name)'." : err))
    }

    nonisolated static func truncate(_ text: String, max: Int) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count <= max { return trimmed }
        return String(trimmed.prefix(max)) + "…"
    }
}

private extension Result {
    var toOptional: Success? {
        if case .success(let value) = self { return value }
        return nil
    }
}
