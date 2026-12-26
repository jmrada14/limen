//
//  HostSecurityAuditor.swift
//  limen
//
//  Cross-platform host hardening posture, persistence/LaunchAgent auditor,
//  process ancestry lineage, SHA-256 binary digesting (CryptoKit + pure-Swift fallback),
//  and known-good baseline drift detection.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif

// MARK: - Models

public enum HostCheckStatus: String, Sendable, Codable, Equatable {
    case pass = "Pass"
    case warn = "Warning"
    case fail = "Fail"
    case unknown = "Unknown"
}

public struct HostHardeningCheck: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let title: String
    public let category: String
    public let status: HostCheckStatus
    public let summary: String
    public let remediation: String?

    nonisolated public init(
        id: String,
        title: String,
        category: String,
        status: HostCheckStatus,
        summary: String,
        remediation: String? = nil
    ) {
        self.id = id
        self.title = title
        self.category = category
        self.status = status
        self.summary = summary
        self.remediation = remediation
    }
}

public struct HostHardeningReport: Sendable, Codable, Equatable {
    public let timestamp: Date
    public let score: Int
    public let checks: [HostHardeningCheck]

    public var passingCount: Int { checks.filter { $0.status == .pass }.count }
    public var warningCount: Int { checks.filter { $0.status == .warn }.count }
    public var failingCount: Int { checks.filter { $0.status == .fail }.count }

    nonisolated public init(timestamp: Date = Date(), score: Int, checks: [HostHardeningCheck]) {
        self.timestamp = timestamp
        self.score = max(0, min(100, score))
        self.checks = checks
    }
}

public enum PersistenceScope: String, Sendable, Codable, CaseIterable, Equatable {
    case userAgent = "User LaunchAgent"
    case systemAgent = "System LaunchAgent"
    case systemDaemon = "System LaunchDaemon"
    case cronJob = "Cron / Periodic"
    case shellProfile = "Shell Startup Profile"
    case sshKeys = "SSH Authorized Keys"
    case sudoersAndHosts = "Sudoers & Hosts"
    case systemExtension = "System Extension"
}

public enum PersistenceRiskLevel: String, Sendable, Codable, Comparable, Equatable {
    case trusted = "Trusted"
    case review = "Review"
    case highRisk = "High Risk"

    public static func < (lhs: PersistenceRiskLevel, rhs: PersistenceRiskLevel) -> Bool {
        let order: [PersistenceRiskLevel] = [.trusted, .review, .highRisk]
        guard let li = order.firstIndex(of: lhs), let ri = order.firstIndex(of: rhs) else { return false }
        return li < ri
    }
}

public struct PersistenceItem: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let label: String
    public let scope: PersistenceScope
    public let plistPath: String
    public let executablePath: String?
    public let programArguments: [String]
    public let runAtLoad: Bool
    public let keepAlive: Bool
    public let executableExists: Bool
    public let trustInfo: BinaryTrustInfo
    public let sha256: String?
    public let riskLevel: PersistenceRiskLevel
    public let riskReasons: [String]

    nonisolated public init(
        id: String,
        label: String,
        scope: PersistenceScope,
        plistPath: String,
        executablePath: String?,
        programArguments: [String],
        runAtLoad: Bool,
        keepAlive: Bool,
        executableExists: Bool,
        trustInfo: BinaryTrustInfo,
        sha256: String?,
        riskLevel: PersistenceRiskLevel,
        riskReasons: [String]
    ) {
        self.id = id
        self.label = label
        self.scope = scope
        self.plistPath = plistPath
        self.executablePath = executablePath
        self.programArguments = programArguments
        self.runAtLoad = runAtLoad
        self.keepAlive = keepAlive
        self.executableExists = executableExists
        self.trustInfo = trustInfo
        self.sha256 = sha256
        self.riskLevel = riskLevel
        self.riskReasons = riskReasons
    }
}

public struct ProcessAncestryNode: Identifiable, Sendable, Codable, Equatable {
    public let id: Int32
    public let pid: Int32
    public let parentId: Int32
    public let name: String
    public let user: String
    public let path: String?

    nonisolated public init(
        pid: Int32,
        parentId: Int32,
        name: String,
        user: String,
        path: String?
    ) {
        self.id = pid
        self.pid = pid
        self.parentId = parentId
        self.name = name
        self.user = user
        self.path = path
    }
}

public struct ApprovedPortBaselineEntry: Hashable, Sendable, Codable {
    public let port: UInt16
    public let proto: String
    public let processName: String
    public let signingIdentifier: String?

    nonisolated public init(port: UInt16, proto: String, processName: String, signingIdentifier: String?) {
        self.port = port
        self.proto = proto
        self.processName = processName
        self.signingIdentifier = signingIdentifier
    }
}

public struct ApprovedPersistenceBaselineEntry: Hashable, Sendable, Codable {
    public let plistPath: String
    public let label: String
    public let sha256: String?

    nonisolated public init(plistPath: String, label: String, sha256: String?) {
        self.plistPath = plistPath
        self.label = label
        self.sha256 = sha256
    }
}

public struct KnownGoodBaseline: Sendable, Codable, Equatable {
    public let createdAt: Date
    public let approvedLANPorts: [ApprovedPortBaselineEntry]
    public let approvedPersistence: [ApprovedPersistenceBaselineEntry]

    nonisolated public init(
        createdAt: Date = Date(),
        approvedLANPorts: [ApprovedPortBaselineEntry],
        approvedPersistence: [ApprovedPersistenceBaselineEntry]
    ) {
        self.createdAt = createdAt
        self.approvedLANPorts = approvedLANPorts
        self.approvedPersistence = approvedPersistence
    }
}

public enum BaselineDriftKind: String, Sendable, Codable, Equatable {
    case newLANPort = "New LAN Port"
    case untrustedExternalConnection = "Untrusted External Socket"
    case newOrModifiedPersistence = "Persistence Drift"
}

public struct BaselineDriftItem: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let kind: BaselineDriftKind
    public let severity: AnomalySeverity
    public let title: String
    public let detail: String
    public let relatedPid: Int32?
    public let relatedPort: UInt16?
    public let detectedAt: Date

    nonisolated public init(
        id: String,
        kind: BaselineDriftKind,
        severity: AnomalySeverity,
        title: String,
        detail: String,
        relatedPid: Int32? = nil,
        relatedPort: UInt16? = nil,
        detectedAt: Date = Date()
    ) {
        self.id = id
        self.kind = kind
        self.severity = severity
        self.title = title
        self.detail = detail
        self.relatedPid = relatedPid
        self.relatedPort = relatedPort
        self.detectedAt = detectedAt
    }
}

// MARK: - SHA-256 Digest Cache & Portable Implementation

private struct DigestCacheKey: Hashable {
    let path: String
    let mtimeEpoch: Int64
    let fileSize: UInt64
}

private final class DigestCache: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [DigestCacheKey: String] = [:]
    private let maxEntries = 2048

    nonisolated init() {}

    nonisolated func get(_ key: DigestCacheKey) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return storage[key]
    }

    nonisolated func set(_ digest: String, for key: DigestCacheKey) {
        lock.lock()
        defer { lock.unlock() }
        if storage.count >= maxEntries {
            storage.removeAll(keepingCapacity: true)
        }
        storage[key] = digest
    }
}

#if !canImport(CryptoKit)
private struct PureSHA256 {
    private static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    private var h: [UInt32] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]
    private var buffer = [UInt8]()
    private var totalBytes: UInt64 = 0

    nonisolated mutating func update(data: Data) {
        totalBytes &+= UInt64(data.count)
        buffer.append(contentsOf: data)
        var offset = 0
        while buffer.count - offset >= 64 {
            processBlock(offset: offset)
            offset += 64
        }
        if offset > 0 {
            buffer.removeFirst(offset)
        }
    }

    nonisolated mutating func finalizeHex() -> String {
        let bitLen = totalBytes &* 8
        buffer.append(0x80)
        while (buffer.count % 64) != 56 {
            buffer.append(0x00)
        }
        for shift in stride(from: 56, through: 0, by: -8) {
            buffer.append(UInt8((bitLen >> UInt64(shift)) & 0xFF))
        }
        var offset = 0
        while offset < buffer.count {
            processBlock(offset: offset)
            offset += 64
        }
        return h.map { String(format: "%08x", $0) }.joined()
    }

    nonisolated private mutating func processBlock(offset: Int) {
        var w = [UInt32](repeating: 0, count: 64)
        for i in 0..<16 {
            let idx = offset + i * 4
            w[i] = (UInt32(buffer[idx]) << 24)
                | (UInt32(buffer[idx + 1]) << 16)
                | (UInt32(buffer[idx + 2]) << 8)
                | UInt32(buffer[idx + 3])
        }
        for i in 16..<64 {
            let s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)
            let s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
        }
        var a = h[0], b = h[1], c = h[2], d = h[3]
        var e = h[4], f = h[5], g = h[6], hh = h[7]
        for i in 0..<64 {
            let S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
            let ch = (e & f) ^ ((~e) & g)
            let temp1 = hh &+ S1 &+ ch &+ Self.k[i] &+ w[i]
            let S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let temp2 = S0 &+ maj
            hh = g; g = f; f = e; e = d &+ temp1
            d = c; c = b; b = a; a = temp1 &+ temp2
        }
        h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d
        h[4] = h[4] &+ e; h[5] = h[5] &+ f; h[6] = h[6] &+ g; h[7] = h[7] &+ hh
    }

    nonisolated private func ror(_ value: UInt32, _ bits: UInt32) -> UInt32 {
        (value >> bits) | (value << (32 - bits))
    }
}
#endif

// MARK: - Host Security Auditor

public enum HostSecurityAuditor {
    private static let digestCache = DigestCache()
    private static let hexLUT: [UInt8] = Array("0123456789abcdef".utf8)

    // MARK: - SHA-256 Digesting

    nonisolated public static func sha256Hex(data: Data) -> String {
        #if canImport(CryptoKit)
        let digest = CryptoKit.SHA256.hash(data: data)
        var out = [UInt8]()
        out.reserveCapacity(64)
        for byte in digest {
            out.append(hexLUT[Int(byte >> 4)])
            out.append(hexLUT[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
        #else
        var hasher = PureSHA256()
        hasher.update(data: data)
        return hasher.finalizeHex()
        #endif
    }

    nonisolated public static func sha256Hex(forFileAtPath path: String, maxBytes: Int = 64 * 1024 * 1024) -> String? {
        guard !path.isEmpty else { return nil }
        let fm = FileManager.default
        guard let attrs = try? fm.attributesOfItem(atPath: path) else { return nil }
        let fileType = attrs[.type] as? FileAttributeType
        guard fileType == .typeRegular || fileType == .typeSymbolicLink else { return nil }

        let resolvedPath = (path as NSString).resolvingSymlinksInPath
        guard let resolvedAttrs = try? fm.attributesOfItem(atPath: resolvedPath),
              (resolvedAttrs[.type] as? FileAttributeType) == .typeRegular else {
            return nil
        }

        let fileSize = (resolvedAttrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize <= UInt64(maxBytes) else { return nil }
        let mtimeEpoch = (resolvedAttrs[.modificationDate] as? Date).map { Int64($0.timeIntervalSince1970) } ?? 0
        let cacheKey = DigestCacheKey(path: resolvedPath, mtimeEpoch: mtimeEpoch, fileSize: fileSize)
        if let cached = digestCache.get(cacheKey) {
            return cached
        }

        guard let handle = FileHandle(forReadingAtPath: resolvedPath) else { return nil }
        defer { try? handle.close() }

        let chunkSize = 65_536
        var remaining = maxBytes
        let hex: String

        #if canImport(CryptoKit)
        var hasher = CryptoKit.SHA256()
        while remaining > 0 {
            let chunk = (try? handle.read(upToCount: min(chunkSize, remaining))) ?? nil
            guard let chunk, !chunk.isEmpty else { break }
            hasher.update(data: chunk)
            remaining -= chunk.count
        }
        let digest = hasher.finalize()
        var out = [UInt8]()
        out.reserveCapacity(64)
        for byte in digest {
            out.append(hexLUT[Int(byte >> 4)])
            out.append(hexLUT[Int(byte & 0x0F)])
        }
        hex = String(decoding: out, as: UTF8.self)
        #else
        var hasher = PureSHA256()
        while remaining > 0 {
            let chunk = (try? handle.read(upToCount: min(chunkSize, remaining))) ?? nil
            guard let chunk, !chunk.isEmpty else { break }
            hasher.update(data: chunk)
            remaining -= chunk.count
        }
        hex = hasher.finalizeHex()
        #endif

        digestCache.set(hex, for: cacheKey)
        return hex
    }

    // MARK: - Hardening Audit

    nonisolated public static func auditHardening(listeningPorts: [Port] = []) -> HostHardeningReport {
        var checks: [HostHardeningCheck] = []
        let now = Date()

        #if os(macOS)
        // 1. System Integrity Protection (SIP)
        let sip = runCommandCapture(executable: "/usr/bin/csrutil", arguments: ["status"])
        let sipLower = sip.output.lowercased()
        if sipLower.contains("enabled") {
            checks.append(HostHardeningCheck(
                id: "sip",
                title: "System Integrity Protection",
                category: "OS Integrity",
                status: .pass,
                summary: "SIP is enabled, protecting system binaries and kernel paths."
            ))
        } else if sipLower.contains("disabled") {
            checks.append(HostHardeningCheck(
                id: "sip",
                title: "System Integrity Protection",
                category: "OS Integrity",
                status: .fail,
                summary: "SIP is disabled, leaving core macOS files modifiable.",
                remediation: "Reboot to macOS Recovery and run 'csrutil enable'."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "sip",
                title: "System Integrity Protection",
                category: "OS Integrity",
                status: .unknown,
                summary: "Unable to verify SIP status."
            ))
        }

        // 2. FileVault
        let fv = runCommandCapture(executable: "/usr/bin/fdesetup", arguments: ["status"])
        let fvLower = fv.output.lowercased()
        if fvLower.contains("filevault is on") {
            checks.append(HostHardeningCheck(
                id: "filevault",
                title: "FileVault Disk Encryption",
                category: "Data Protection",
                status: .pass,
                summary: "FileVault full-disk encryption is active."
            ))
        } else if fvLower.contains("filevault is off") {
            checks.append(HostHardeningCheck(
                id: "filevault",
                title: "FileVault Disk Encryption",
                category: "Data Protection",
                status: .fail,
                summary: "FileVault full-disk encryption is disabled.",
                remediation: "Enable FileVault in System Settings → Privacy & Security."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "filevault",
                title: "FileVault Disk Encryption",
                category: "Data Protection",
                status: .unknown,
                summary: "FileVault status unavailable in current context."
            ))
        }

        // 3. Gatekeeper
        let gk = runCommandCapture(executable: "/usr/sbin/spctl", arguments: ["--status"])
        let gkLower = gk.output.lowercased()
        if gkLower.contains("assessments enabled") {
            checks.append(HostHardeningCheck(
                id: "gatekeeper",
                title: "Gatekeeper App Verification",
                category: "OS Integrity",
                status: .pass,
                summary: "Gatekeeper code-signature and notarization checks are enabled."
            ))
        } else if gkLower.contains("assessments disabled") {
            checks.append(HostHardeningCheck(
                id: "gatekeeper",
                title: "Gatekeeper App Verification",
                category: "OS Integrity",
                status: .fail,
                summary: "Gatekeeper assessments are disabled.",
                remediation: "Run 'sudo spctl --master-enable' to restore app verification."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "gatekeeper",
                title: "Gatekeeper App Verification",
                category: "OS Integrity",
                status: .unknown,
                summary: "Unable to determine Gatekeeper status."
            ))
        }

        // 4. Application Firewall
        let fw = runCommandCapture(
            executable: "/usr/libexec/ApplicationFirewall/socketfilterfw",
            arguments: ["--getglobalstate"]
        )
        let fwLower = fw.output.lowercased()
        if fwLower.contains("enabled") || fwLower.contains("state = 1") || fwLower.contains("state = 2") {
            checks.append(HostHardeningCheck(
                id: "firewall",
                title: "Application Firewall",
                category: "Network Defense",
                status: .pass,
                summary: "macOS Application Firewall is enabled."
            ))
        } else if fwLower.contains("disabled") || fwLower.contains("state = 0") {
            checks.append(HostHardeningCheck(
                id: "firewall",
                title: "Application Firewall",
                category: "Network Defense",
                status: .warn,
                summary: "macOS Application Firewall is disabled.",
                remediation: "Enable in System Settings → Network → Firewall."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "firewall",
                title: "Application Firewall",
                category: "Network Defense",
                status: .unknown,
                summary: "Unable to determine Application Firewall status."
            ))
        }

        // 5. Stealth Mode
        let stealth = runCommandCapture(
            executable: "/usr/libexec/ApplicationFirewall/socketfilterfw",
            arguments: ["--getstealthmode"]
        )
        let stealthLower = stealth.output.lowercased()
        if stealthLower.contains("stealth mode is on") || stealthLower.contains("enabled") {
            checks.append(HostHardeningCheck(
                id: "stealth",
                title: "Firewall Stealth Mode",
                category: "Network Defense",
                status: .pass,
                summary: "Stealth Mode drops unsolicited ICMP/probe traffic."
            ))
        } else if stealthLower.contains("off") || stealthLower.contains("disabled") {
            checks.append(HostHardeningCheck(
                id: "stealth",
                title: "Firewall Stealth Mode",
                category: "Network Defense",
                status: .warn,
                summary: "Stealth Mode is off; host may answer probing packets.",
                remediation: "Enable Stealth Mode in System Settings → Network → Firewall → Options."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "stealth",
                title: "Firewall Stealth Mode",
                category: "Network Defense",
                status: .unknown,
                summary: "Unable to determine Stealth Mode status."
            ))
        }

        // 6. Remote Login (SSH)
        let sshProbe = runCommandCapture(executable: "/bin/launchctl", arguments: ["print", "system/com.openssh.sshd"])
        let sshListening = listeningPorts.contains { $0.number == 22 && $0.state == .listening }
        if sshProbe.exitCode == 0 || sshListening {
            checks.append(HostHardeningCheck(
                id: "ssh",
                title: "Remote Login (SSH)",
                category: "Remote Exposure",
                status: .warn,
                summary: "Remote Login (SSH) is active on port 22.",
                remediation: "Disable in System Settings → General → Sharing if not required."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "ssh",
                title: "Remote Login (SSH)",
                category: "Remote Exposure",
                status: .pass,
                summary: "Remote Login (SSH) is disabled."
            ))
        }

        // 7. Screen Sharing (VNC)
        let vncProbe = runCommandCapture(executable: "/bin/launchctl", arguments: ["print", "system/com.apple.screensharing"])
        let vncListening = listeningPorts.contains { $0.number == 5900 && $0.state == .listening }
        if vncProbe.exitCode == 0 || vncListening {
            checks.append(HostHardeningCheck(
                id: "screensharing",
                title: "Screen Sharing (VNC)",
                category: "Remote Exposure",
                status: .warn,
                summary: "Screen Sharing (VNC :5900) is active.",
                remediation: "Disable in System Settings → General → Sharing when idle."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "screensharing",
                title: "Screen Sharing (VNC)",
                category: "Remote Exposure",
                status: .pass,
                summary: "Screen Sharing is disabled."
            ))
        }

        // 8. XProtect Signatures
        let xprotectPlist = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
        if let data = try? Data(contentsOf: URL(fileURLWithPath: xprotectPlist)),
           let dict = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
           let version = dict["CFBundleShortVersionString"] as? String {
            checks.append(HostHardeningCheck(
                id: "xprotect",
                title: "XProtect Malware Definitions",
                category: "OS Integrity",
                status: .pass,
                summary: "XProtect signatures installed (v\(version))."
            ))
        } else {
            checks.append(HostHardeningCheck(
                id: "xprotect",
                title: "XProtect Malware Definitions",
                category: "OS Integrity",
                status: .warn,
                summary: "XProtect bundle version could not be verified.",
                remediation: "Ensure automatic security data updates are enabled in Software Update."
            ))
        }
        #else
        // Linux hardening checks
        if let ptraceStr = try? String(contentsOfFile: "/proc/sys/kernel/yama/ptrace_scope", encoding: .utf8),
           let scope = Int(ptraceStr.trimmingCharacters(in: .whitespacesAndNewlines)) {
            checks.append(HostHardeningCheck(
                id: "ptrace_scope",
                title: "Yama ptrace Restriction",
                category: "OS Integrity",
                status: scope >= 1 ? .pass : .warn,
                summary: "kernel.yama.ptrace_scope = \(scope)",
                remediation: scope >= 1 ? nil : "Set kernel.yama.ptrace_scope=1 via sysctl."
            ))
        }
        if let kptrStr = try? String(contentsOfFile: "/proc/sys/kernel/kptr_restrict", encoding: .utf8),
           let kptr = Int(kptrStr.trimmingCharacters(in: .whitespacesAndNewlines)) {
            checks.append(HostHardeningCheck(
                id: "kptr_restrict",
                title: "Kernel Pointer Restriction",
                category: "OS Integrity",
                status: kptr >= 1 ? .pass : .warn,
                summary: "kernel.kptr_restrict = \(kptr)",
                remediation: kptr >= 1 ? nil : "Set kernel.kptr_restrict=2 via sysctl."
            ))
        }
        let sshListening = listeningPorts.contains { $0.number == 22 && $0.state == .listening }
        checks.append(HostHardeningCheck(
            id: "ssh",
            title: "Remote Login (SSH)",
            category: "Remote Exposure",
            status: sshListening ? .warn : .pass,
            summary: sshListening ? "SSH daemon is listening on port 22." : "Port 22 is not listening."
        ))
        let vncListening = listeningPorts.contains { $0.number == 5900 && $0.state == .listening }
        checks.append(HostHardeningCheck(
            id: "screensharing",
            title: "Screen Sharing (VNC)",
            category: "Remote Exposure",
            status: vncListening ? .warn : .pass,
            summary: vncListening ? "VNC service is listening on port 5900." : "Port 5900 is not listening."
        ))
        #endif

        var score = 100
        for check in checks {
            switch check.status {
            case .fail: score -= 25
            case .warn: score -= 8
            case .pass, .unknown: break
            }
        }
        return HostHardeningReport(timestamp: now, score: max(0, min(100, score)), checks: checks)
    }

    // MARK: - Persistence / LaunchAgent & LaunchDaemon Auditor

    nonisolated public static func auditPersistence(
        searchDirectories: [(PersistenceScope, String)]? = nil,
        includeExtendedSurfaces: Bool = true
    ) -> [PersistenceItem] {
        let isCustomFixtureScan = (searchDirectories != nil)
        let directories: [(PersistenceScope, String)]
        if let custom = searchDirectories {
            directories = custom
        } else {
            #if os(macOS)
            let userAgents = (NSHomeDirectory() as NSString).appendingPathComponent("Library/LaunchAgents")
            directories = [
                (.userAgent, userAgents),
                (.systemAgent, "/Library/LaunchAgents"),
                (.systemDaemon, "/Library/LaunchDaemons"),
            ]
            #else
            directories = []
            #endif
        }

        let fm = FileManager.default
        var items: [PersistenceItem] = []

        for (scope, dirPath) in directories {
            guard let entries = try? fm.contentsOfDirectory(atPath: dirPath) else { continue }
            for file in entries where file.hasSuffix(".plist") {
                let fullPath = (dirPath as NSString).appendingPathComponent(file)
                guard let data = try? Data(contentsOf: URL(fileURLWithPath: fullPath)),
                      let dict = (try? PropertyListSerialization.propertyList(
                        from: data,
                        options: [],
                        format: nil
                      )) as? [String: Any] else {
                    continue
                }

                let label = (dict["Label"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? file
                let program = dict["Program"] as? String
                let programArgs = (dict["ProgramArguments"] as? [String]) ?? []
                let runAtLoad = (dict["RunAtLoad"] as? Bool) ?? false
                let keepAlive: Bool
                if let boolVal = dict["KeepAlive"] as? Bool {
                    keepAlive = boolVal
                } else if let dictVal = dict["KeepAlive"] as? [String: Any] {
                    keepAlive = !dictVal.isEmpty
                } else {
                    keepAlive = false
                }

                let rawExecutable = program ?? programArgs.first
                let executablePath = rawExecutable.map { ($0 as NSString).expandingTildeInPath }
                let executableExists = executablePath.map { fm.fileExists(atPath: $0) } ?? false

                let trustInfo: BinaryTrustInfo
                let sha256: String?
                if let exec = executablePath, executableExists {
                    trustInfo = CodeSignatureInspector.inspect(path: exec)
                    sha256 = sha256Hex(forFileAtPath: exec)
                } else {
                    trustInfo = BinaryTrustInfo(
                        status: .unknown,
                        signingIdentifier: nil,
                        teamIdentifier: nil,
                        isHardenedRuntime: false,
                        summary: executableExists ? "Unknown" : "Missing"
                    )
                    sha256 = nil
                }

                let (riskLevel, riskReasons) = classifyPersistenceRisk(
                    executablePath: executablePath,
                    executableExists: executableExists,
                    programArguments: programArgs,
                    trustInfo: trustInfo
                )

                items.append(PersistenceItem(
                    id: fullPath,
                    label: label,
                    scope: scope,
                    plistPath: fullPath,
                    executablePath: executablePath,
                    programArguments: programArgs,
                    runAtLoad: runAtLoad,
                    keepAlive: keepAlive,
                    executableExists: executableExists,
                    trustInfo: trustInfo,
                    sha256: sha256,
                    riskLevel: riskLevel,
                    riskReasons: riskReasons
                ))
            }
        }

        if !isCustomFixtureScan && includeExtendedSurfaces {
            #if os(macOS)
            items.append(contentsOf: auditShellProfiles(paths: [
                (NSHomeDirectory() as NSString).appendingPathComponent(".zshrc"),
                (NSHomeDirectory() as NSString).appendingPathComponent(".zshenv"),
                (NSHomeDirectory() as NSString).appendingPathComponent(".zprofile"),
                (NSHomeDirectory() as NSString).appendingPathComponent(".bashrc"),
                (NSHomeDirectory() as NSString).appendingPathComponent(".bash_profile"),
                "/etc/zshrc",
                "/etc/zprofile",
            ]))
            items.append(contentsOf: auditSSHAuthorizedKeys(
                path: (NSHomeDirectory() as NSString).appendingPathComponent(".ssh/authorized_keys")
            ))
            items.append(contentsOf: auditHostsFile(path: "/etc/hosts"))
            items.append(contentsOf: auditCrontabAndPeriodic())
            items.append(contentsOf: auditSudoersDir(path: "/etc/sudoers.d"))
            #endif
        }

        return items.sorted { lhs, rhs in
            if lhs.riskLevel != rhs.riskLevel {
                return lhs.riskLevel > rhs.riskLevel
            }
            return lhs.label.localizedCaseInsensitiveCompare(rhs.label) == .orderedAscending
        }
    }

    // MARK: - Extended Persistence Surface Helpers (Public for Fixture Testing)

    nonisolated public static func auditShellProfiles(paths: [String]) -> [PersistenceItem] {
        let fm = FileManager.default
        var results: [PersistenceItem] = []
        let suspiciousIndicators: [(String, String)] = [
            ("DYLD_INSERT_LIBRARIES", "References DYLD_INSERT_LIBRARIES injection"),
            ("/dev/tcp/", "Contains /dev/tcp/ reverse shell primitive"),
            ("/tmp/", "Executes or references /tmp/ path"),
            ("osascript -e", "Contains inline osascript execution"),
            ("base64 -D", "Contains base64 decode payload"),
            ("base64 --decode", "Contains base64 decode payload"),
        ]

        for path in paths where fm.fileExists(atPath: path) {
            guard let content = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            var reasons: [String] = []
            for (needle, desc) in suspiciousIndicators {
                if content.contains(needle) {
                    reasons.append(desc)
                }
            }
            let lower = content.lowercased()
            if (lower.contains("curl ") || lower.contains("wget ")) &&
                (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") || lower.contains("|sh") || lower.contains("|bash")) {
                reasons.append("Pipes remote download directly into shell")
            }

            let sha = sha256Hex(data: Data(content.utf8))
            let risk: PersistenceRiskLevel = reasons.isEmpty ? .trusted : .highRisk
            results.append(PersistenceItem(
                id: "shell|\(path)",
                label: (path as NSString).lastPathComponent,
                scope: .shellProfile,
                plistPath: path,
                executablePath: path,
                programArguments: [],
                runAtLoad: true,
                keepAlive: false,
                executableExists: true,
                trustInfo: BinaryTrustInfo(status: .unknown, signingIdentifier: nil, teamIdentifier: nil, isHardenedRuntime: false, summary: "Shell script"),
                sha256: sha,
                riskLevel: risk,
                riskReasons: reasons
            ))
        }
        return results
    }

    nonisolated public static func auditSSHAuthorizedKeys(path: String) -> [PersistenceItem] {
        guard FileManager.default.fileExists(atPath: path),
              let content = try? String(contentsOfFile: path, encoding: .utf8) else {
            return []
        }
        let keyLines = content
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        guard !keyLines.isEmpty else { return [] }

        var reasons: [String] = ["\(keyLines.count) SSH authorized key(s) configured"]
        var highRisk = false
        for line in keyLines {
            let lower = line.lowercased()
            if lower.contains("command=") {
                reasons.append("Contains forced 'command=' execution option")
                highRisk = true
            }
            if lower.contains("permitopen") {
                reasons.append("Contains 'PermitOpen' SSH tunnel directive")
                highRisk = true
            }
        }
        let sha = sha256Hex(data: Data(content.utf8))
        return [PersistenceItem(
            id: "ssh|\(path)",
            label: "authorized_keys (\(keyLines.count) key\(keyLines.count == 1 ? "" : "s"))",
            scope: .sshKeys,
            plistPath: path,
            executablePath: path,
            programArguments: [],
            runAtLoad: false,
            keepAlive: false,
            executableExists: true,
            trustInfo: BinaryTrustInfo(status: .unknown, signingIdentifier: nil, teamIdentifier: nil, isHardenedRuntime: false, summary: "SSH Keys"),
            sha256: sha,
            riskLevel: highRisk ? .highRisk : .review,
            riskReasons: reasons
        )]
    }

    nonisolated public static func auditHostsFile(path: String = "/etc/hosts") -> [PersistenceItem] {
        guard FileManager.default.fileExists(atPath: path),
              let content = try? String(contentsOfFile: path, encoding: .utf8) else {
            return []
        }
        let benignHosts: Set<String> = ["localhost", "broadcasthost", "ip6-localhost", "ip6-loopback"]
        let securityDomains = ["apple.com", "ocsp", "crl", "xprotect", "icloud.com", "github.com"]
        var customEntries: [String] = []
        var highRisk = false
        var reasons: [String] = []

        for rawLine in content.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty && !trimmed.hasPrefix("#") else { continue }
            let tokens = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard tokens.count >= 2 else { continue }
            for host in tokens.dropFirst() {
                if host.hasPrefix("#") { break }
                let lowerHost = host.lowercased()
                if !benignHosts.contains(lowerHost) {
                    customEntries.append("\(tokens[0]) \(host)")
                    if securityDomains.contains(where: { lowerHost.contains($0) }) {
                        highRisk = true
                        reasons.append("Redirects sensitive domain '\(host)' to \(tokens[0])")
                    }
                }
            }
        }
        guard !customEntries.isEmpty else { return [] }
        if !highRisk {
            reasons.append("\(customEntries.count) custom /etc/hosts override(s): \(customEntries.prefix(3).joined(separator: ", "))")
        }
        return [PersistenceItem(
            id: "hosts|\(path)",
            label: "/etc/hosts (\(customEntries.count) override\(customEntries.count == 1 ? "" : "s"))",
            scope: .sudoersAndHosts,
            plistPath: path,
            executablePath: path,
            programArguments: Array(customEntries.prefix(10)),
            runAtLoad: true,
            keepAlive: false,
            executableExists: true,
            trustInfo: BinaryTrustInfo(status: .unknown, signingIdentifier: nil, teamIdentifier: nil, isHardenedRuntime: false, summary: "Hosts table"),
            sha256: sha256Hex(data: Data(content.utf8)),
            riskLevel: highRisk ? .highRisk : .review,
            riskReasons: reasons
        )]
    }

    nonisolated private static func auditCrontabAndPeriodic() -> [PersistenceItem] {
        var results: [PersistenceItem] = []
        let crontabPath = "/etc/crontab"
        if let content = try? String(contentsOfFile: crontabPath, encoding: .utf8) {
            let lines = content.split(whereSeparator: \.isNewline)
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && !$0.hasPrefix("#") }
            if !lines.isEmpty {
                let highRisk = lines.contains {
                    let l = $0.lowercased()
                    return l.contains("/tmp/") || l.contains("curl") || l.contains("bash -c")
                }
                results.append(PersistenceItem(
                    id: "cron|\(crontabPath)",
                    label: "/etc/crontab (\(lines.count) job\(lines.count == 1 ? "" : "s"))",
                    scope: .cronJob,
                    plistPath: crontabPath,
                    executablePath: crontabPath,
                    programArguments: lines,
                    runAtLoad: true,
                    keepAlive: false,
                    executableExists: true,
                    trustInfo: BinaryTrustInfo(status: .unknown, signingIdentifier: nil, teamIdentifier: nil, isHardenedRuntime: false, summary: "Cron table"),
                    sha256: sha256Hex(data: Data(content.utf8)),
                    riskLevel: highRisk ? .highRisk : .review,
                    riskReasons: highRisk ? ["Cron entry references /tmp/, curl, or bash -c"] : ["Non-empty system crontab"]
                ))
            }
        }
        return results
    }

    nonisolated private static func auditSudoersDir(path: String) -> [PersistenceItem] {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: path) else { return [] }
        var results: [PersistenceItem] = []
        for file in entries where !file.hasPrefix(".") {
            let full = (path as NSString).appendingPathComponent(file)
            guard let content = try? String(contentsOfFile: full, encoding: .utf8) else { continue }
            let upper = content.uppercased()
            let hasNoPasswdAll = upper.contains("NOPASSWD") && upper.contains("ALL")
            let hasNoPasswd = upper.contains("NOPASSWD")
            if hasNoPasswd {
                results.append(PersistenceItem(
                    id: "sudoers|\(full)",
                    label: "sudoers.d/\(file)",
                    scope: .sudoersAndHosts,
                    plistPath: full,
                    executablePath: full,
                    programArguments: [],
                    runAtLoad: false,
                    keepAlive: false,
                    executableExists: true,
                    trustInfo: BinaryTrustInfo(status: .unknown, signingIdentifier: nil, teamIdentifier: nil, isHardenedRuntime: false, summary: "Sudoers rule"),
                    sha256: sha256Hex(data: Data(content.utf8)),
                    riskLevel: hasNoPasswdAll ? .highRisk : .review,
                    riskReasons: [hasNoPasswdAll ? "Grants NOPASSWD: ALL sudo privileges" : "Contains NOPASSWD sudo rule"]
                ))
            }
        }
        return results
    }

    nonisolated private static func classifyPersistenceRisk(
        executablePath: String?,
        executableExists: Bool,
        programArguments: [String],
        trustInfo: BinaryTrustInfo
    ) -> (PersistenceRiskLevel, [String]) {
        var highReasons: [String] = []
        var reviewReasons: [String] = []

        if executablePath != nil && !executableExists {
            highReasons.append("Target executable missing on disk")
        }

        if executableExists {
            if trustInfo.status == .unsigned || trustInfo.status == .invalid {
                highReasons.append("Executable is \(trustInfo.status.rawValue.lowercased())")
            } else if trustInfo.status == .adHoc {
                reviewReasons.append("Ad-hoc signed binary")
            }
            #if os(macOS)
            if trustInfo.status == .unknown {
                reviewReasons.append("Unable to verify code signature")
            }
            #endif
        }

        if let exec = executablePath {
            let tempPrefixes = ["/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/"]
            if tempPrefixes.contains(where: { exec.hasPrefix($0) }) {
                highReasons.append("Executable located in world/shared temp directory")
            } else if exec.hasPrefix("/Users/") {
                reviewReasons.append("Executable stored inside user home directory")
            }
        }

        // Check inline interpreter command invocations in ProgramArguments
        let interpreters: Set<String> = ["sh", "bash", "zsh", "python", "python3", "osascript", "curl", "nc"]
        if let firstArg = programArguments.first {
            let binName = (firstArg as NSString).lastPathComponent.lowercased()
            if interpreters.contains(binName) && programArguments.dropFirst().contains(where: { $0 == "-c" || $0 == "-e" }) {
                highReasons.append("Inline interpreter command in ProgramArguments")
            }
        }

        if !highReasons.isEmpty {
            return (.highRisk, highReasons + reviewReasons)
        }
        if !reviewReasons.isEmpty {
            return (.review, reviewReasons)
        }
        return (.trusted, [])
    }

    // MARK: - Process Ancestry

    nonisolated public static func processAncestry(for pid: Int32, in processes: [Process]) -> [ProcessAncestryNode] {
        guard pid > 0 else { return [] }
        let byPid = Dictionary(uniqueKeysWithValues: processes.map { ($0.id, $0) })
        var visited = Set<Int32>()
        var chain: [ProcessAncestryNode] = []
        var currentPid = pid
        let maxDepth = 16

        for _ in 0..<maxDepth {
            guard currentPid > 0, visited.insert(currentPid).inserted else { break }
            guard let proc = byPid[currentPid] else {
                if currentPid == 1 {
                    chain.append(ProcessAncestryNode(pid: 1, parentId: 0, name: "launchd", user: "root", path: "/sbin/launchd"))
                }
                break
            }
            chain.append(ProcessAncestryNode(
                pid: proc.id,
                parentId: proc.parentId,
                name: proc.name,
                user: proc.user,
                path: proc.path
            ))
            if currentPid == 1 || proc.parentId <= 0 || proc.parentId == currentPid {
                break
            }
            currentPid = proc.parentId
        }

        return chain.reversed()
    }

    // MARK: - Known-Good Baseline & Drift Evaluation

    nonisolated public static func buildBaseline(
        detailedPorts: [DetailedPort],
        persistenceItems: [PersistenceItem]
    ) -> KnownGoodBaseline {
        var seenPorts = Set<String>()
        var approvedPorts: [ApprovedPortBaselineEntry] = []

        for dp in detailedPorts where dp.state == .listening && AnomalyDetectionService.isLANExposedAddress(dp.address) {
            let procName = dp.processName ?? "unknown"
            let key = "\(dp.number)|\(dp.proto.rawValue)|\(procName)"
            guard seenPorts.insert(key).inserted else { continue }
            let signingId = dp.pid.flatMap { pid in
                pid > 0 ? CodeSignatureInspector.inspect(pid: pid).signingIdentifier : nil
            }
            approvedPorts.append(ApprovedPortBaselineEntry(
                port: dp.number,
                proto: dp.proto.rawValue,
                processName: procName,
                signingIdentifier: signingId
            ))
        }

        let approvedPersistence = persistenceItems.map { item in
            ApprovedPersistenceBaselineEntry(
                plistPath: item.plistPath,
                label: item.label,
                sha256: item.sha256
            )
        }

        return KnownGoodBaseline(
            createdAt: Date(),
            approvedLANPorts: approvedPorts.sorted { ($0.port, $0.proto) < ($1.port, $1.proto) },
            approvedPersistence: approvedPersistence.sorted { $0.plistPath < $1.plistPath }
        )
    }

    nonisolated public static func evaluateDrift(
        baseline: KnownGoodBaseline?,
        detailedPorts: [DetailedPort],
        connections: [NetworkConnection],
        processes: [Process],
        persistenceItems: [PersistenceItem]
    ) -> [BaselineDriftItem] {
        var drifts: [BaselineDriftItem] = []
        let now = Date()

        if let baseline {
            let approvedPortKeys = Set(baseline.approvedLANPorts.map { "\($0.port)|\($0.proto)|\($0.processName)" })
            var seenPortDrifts = Set<String>()

            for dp in detailedPorts where dp.state == .listening && AnomalyDetectionService.isLANExposedAddress(dp.address) {
                let procName = dp.processName ?? "unknown"
                let key = "\(dp.number)|\(dp.proto.rawValue)|\(procName)"
                guard !approvedPortKeys.contains(key), seenPortDrifts.insert(key).inserted else { continue }
                let trust = dp.pid.flatMap { $0 > 0 ? CodeSignatureInspector.inspect(pid: $0) : nil }
                let isApple = trust?.status == .appleSigned
                drifts.append(BaselineDriftItem(
                    id: "lan-port|\(key)",
                    kind: .newLANPort,
                    severity: isApple ? .medium : .high,
                    title: "Unapproved LAN Port :\(dp.number)/\(dp.proto.rawValue)",
                    detail: "\(procName)\(dp.pid.map { " (PID \($0))" } ?? "") is listening on \(dp.address):\(dp.number) outside the saved baseline.",
                    relatedPid: dp.pid,
                    relatedPort: dp.number,
                    detectedAt: now
                ))
            }

            let approvedPersistMap = Dictionary(
                uniqueKeysWithValues: baseline.approvedPersistence.map { ($0.plistPath, $0) }
            )
            for item in persistenceItems {
                if let saved = approvedPersistMap[item.plistPath] {
                    if let currentHash = item.sha256, let savedHash = saved.sha256, currentHash != savedHash {
                        drifts.append(BaselineDriftItem(
                            id: "persist-mod|\(item.plistPath)|\(currentHash.prefix(12))",
                            kind: .newOrModifiedPersistence,
                            severity: item.riskLevel == .highRisk ? .critical : .high,
                            title: "Modified Persistence Binary: \(item.label)",
                            detail: "SHA-256 changed since baseline (\(savedHash.prefix(10))… → \(currentHash.prefix(10))…).",
                            detectedAt: now
                        ))
                    }
                } else {
                    drifts.append(BaselineDriftItem(
                        id: "persist-new|\(item.plistPath)",
                        kind: .newOrModifiedPersistence,
                        severity: item.riskLevel == .highRisk ? .critical : .high,
                        title: "New Persistence Entry: \(item.label)",
                        detail: "\(item.scope.rawValue) at \(item.plistPath) was not present in the saved baseline.",
                        detectedAt: now
                    ))
                }
            }
        }

        // Always flag active external established sockets owned by unsigned/invalid binaries on macOS
        #if os(macOS)
        let procByPid = Dictionary(uniqueKeysWithValues: processes.map { ($0.id, $0) })
        var seenUntrusted = Set<Int32>()
        for conn in connections where conn.state == .established {
            let remote = conn.remoteAddress
            guard !remote.isEmpty && remote != "*" && remote != "127.0.0.1" && remote != "::1" && !remote.hasPrefix("127.") else {
                continue
            }
            guard let pid = conn.pid, pid > 0, seenUntrusted.insert(pid).inserted else { continue }
            let startTime = procByPid[pid]?.startTime
            let trust = CodeSignatureInspector.inspect(pid: pid, startTime: startTime)
            if trust.status == .unsigned || trust.status == .invalid {
                let procName = conn.processName ?? procByPid[pid]?.name ?? "PID \(pid)"
                drifts.append(BaselineDriftItem(
                    id: "untrusted-ext|\(pid)|\(remote):\(conn.remotePort)",
                    kind: .untrustedExternalConnection,
                    severity: .high,
                    title: "Untrusted External Socket: \(procName)",
                    detail: "\(trust.status.rawValue) process \(procName) (PID \(pid)) connected to \(remote):\(conn.remotePort).",
                    relatedPid: pid,
                    relatedPort: conn.remotePort,
                    detectedAt: now
                ))
            }
        }
        #endif

        return drifts.sorted { $0.severity > $1.severity }
    }

    // MARK: - Non-Blocking Subprocess Helper

    #if os(macOS)
    nonisolated private static func runCommandCapture(
        executable: String,
        arguments: [String],
        timeoutMs: Int = 1500
    ) -> (exitCode: Int32, output: String) {
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            return (-1, "")
        }

        let proc = Foundation.Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        proc.standardInput = FileHandle.nullDevice

        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = outPipe

        do {
            try proc.run()
        } catch {
            return (-1, "")
        }

        let pid = proc.processIdentifier
        let readFD = outPipe.fileHandleForReading.fileDescriptor
        let flags = fcntl(readFD, F_GETFL)
        _ = fcntl(readFD, F_SETFL, flags | O_NONBLOCK)

        var outputData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        var exited = false
        var exitCode: Int32 = -1
        let maxIterations = max(1, timeoutMs / 10)

        for _ in 0..<maxIterations {
            // Drain any available bytes without blocking
            while true {
                let n = Darwin.read(readFD, &buf, buf.count)
                if n > 0 {
                    if outputData.count < 65_536 {
                        outputData.append(contentsOf: buf[0..<min(n, 65_536 - outputData.count)])
                    }
                } else {
                    break
                }
            }

            if !proc.isRunning {
                exited = true
                exitCode = (proc.terminationReason == .exit) ? proc.terminationStatus : -1
                break
            }
            usleep(10_000)
        }

        if !exited {
            kill(pid, SIGKILL)
            for _ in 0..<10 {
                if !proc.isRunning { break }
                usleep(10_000)
            }
        }

        // Final non-blocking drain
        while true {
            let n = Darwin.read(readFD, &buf, buf.count)
            if n > 0 {
                if outputData.count < 65_536 {
                    outputData.append(contentsOf: buf[0..<min(n, 65_536 - outputData.count)])
                }
            } else {
                break
            }
        }
        try? outPipe.fileHandleForReading.close()

        return (exitCode, String(decoding: outputData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }
    #endif

    // MARK: - Sanitized Persistence Config Trigger & Secret-Redacted Summarizer

    nonisolated public static func summarizePersistenceConfig(atPath path: String, scope: PersistenceScope) -> String {
        guard FileManager.default.isReadableFile(atPath: path) else { return "" }
        if path.hasSuffix(".plist"),
           let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
           let rawPlist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
           let dict = rawPlist as? [String: Any] {
            var parts: [String] = []
            if let interval = dict["StartInterval"] as? Int {
                parts.append("StartInterval=\(interval)s")
            }
            if dict["StartCalendarInterval"] != nil {
                parts.append("StartCalendarInterval=scheduled")
            }
            if let watch = dict["WatchPaths"] as? [String], !watch.isEmpty {
                parts.append("WatchPaths=[\(watch.prefix(3).joined(separator: ", "))]")
            }
            if let queue = dict["QueueDirectories"] as? [String], !queue.isEmpty {
                parts.append("QueueDirectories=[\(queue.prefix(2).joined(separator: ", "))]")
            }
            if let mach = dict["MachServices"] as? [String: Any], !mach.isEmpty {
                parts.append("MachServices=[\(mach.keys.sorted().prefix(3).joined(separator: ", "))]")
            }
            if let user = dict["UserName"] as? String {
                parts.append("UserName=\(user)")
            }
            if let wd = dict["WorkingDirectory"] as? String {
                parts.append("WorkingDirectory=\(wd)")
            }
            if let out = dict["StandardOutPath"] as? String {
                parts.append("StdOut=\(out)")
            }
            if let env = dict["EnvironmentVariables"] as? [String: Any], !env.isEmpty {
                let keys = env.keys.sorted().map { key -> String in
                    let upper = key.uppercased()
                    if upper.contains("KEY") || upper.contains("TOKEN") || upper.contains("SECRET") || upper.contains("PASS") || upper.contains("AUTH") {
                        return "\(key)=<REDACTED>"
                    }
                    if upper.hasPrefix("DYLD_") || upper.hasPrefix("LD_") {
                        return "\(key)=\(String(describing: env[key] ?? "").prefix(60))"
                    }
                    return key
                }
                parts.append("EnvKeys=[\(keys.prefix(6).joined(separator: ", "))]")
            }
            return parts.joined(separator: " | ")
        }

        guard let handle = FileHandle(forReadingAtPath: path),
              let data = try? handle.read(upToCount: 8192) else {
            return ""
        }
        try? handle.close()
        let text = String(decoding: data, as: UTF8.self)
        let lines = text
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }

        if scope == .sshKeys {
            let keySummaries = lines.prefix(4).map { line -> String in
                let toks = line.split(whereSeparator: \.isWhitespace)
                let kind = toks.first.map(String.init) ?? "key"
                let comment = toks.count >= 3 ? String(toks.last!) : "(no-comment)"
                return "\(kind)(\(comment))"
            }
            return "\(lines.count) authorized key(s): \(keySummaries.joined(separator: ", "))"
        }

        let sanitized = lines.prefix(5).map { line -> String in
            let lower = line.lowercased()
            if lower.contains("token") || lower.contains("secret") || lower.contains("password") || lower.contains("api_key") || lower.contains("apikey") {
                if let eq = line.firstIndex(of: "=") {
                    return String(line[..<eq]) + "=<REDACTED>"
                }
                return "<REDACTED SECRET LINE>"
            }
            return String(line.prefix(90))
        }
        return "\(lines.count) active line(s): " + sanitized.joined(separator: " ; ")
    }
}
