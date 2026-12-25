//
//  FirewallContainmentService.swift
//  limen
//
//  Active network containment using macOS PF sub-anchor `com.apple/limen.defense`
//  (leaving /etc/pf.conf untouched) and safe process freeze/resume (SIGSTOP/SIGCONT).
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Models

public enum FirewallRuleKind: String, Sendable, Codable, Equatable {
    case blockIP = "Block IP/CIDR"
    case shieldLANPort = "Shield Port on LAN"
}

public enum FirewallRuleDuration: String, Sendable, Codable, CaseIterable, Equatable {
    case fifteenMinutes = "15 Minutes"
    case oneHour = "1 Hour"
    case untilReboot = "Until Reboot"

    public var seconds: TimeInterval? {
        switch self {
        case .fifteenMinutes: return 900
        case .oneHour: return 3600
        case .untilReboot: return nil
        }
    }
}

public struct FirewallBlockRule: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let kind: FirewallRuleKind
    public let target: String
    public let proto: String
    public let reason: String
    public let createdAt: Date
    public let expiresAt: Date?

    public var isExpired: Bool {
        guard let expiresAt else { return false }
        return Date() >= expiresAt
    }

    nonisolated public init(
        id: String = UUID().uuidString,
        kind: FirewallRuleKind,
        target: String,
        proto: String = "any",
        reason: String = "",
        createdAt: Date = Date(),
        expiresAt: Date? = nil
    ) {
        self.id = id
        self.kind = kind
        self.target = target
        self.proto = proto
        self.reason = reason
        self.createdAt = createdAt
        self.expiresAt = expiresAt
    }
}

public struct SuspendedProcessEntry: Identifiable, Sendable, Codable, Equatable {
    public let id: Int32
    public let pid: Int32
    public let name: String
    public let suspendedAt: Date
    public let reason: String

    nonisolated public init(pid: Int32, name: String, suspendedAt: Date = Date(), reason: String = "Suspended by defender") {
        self.id = pid
        self.pid = pid
        self.name = name
        self.suspendedAt = suspendedAt
        self.reason = reason
    }
}

public enum ContainmentActionResult: Sendable, Equatable {
    case success(String)
    case requiresPassword
    case authFailed(String)
    case blockedSafety(String)
    case failed(String)
}

// MARK: - Service

public enum FirewallContainmentService {
    public static let pfAnchorName = "com.apple/limen.defense"

    // MARK: - Strict Validation

    /// Validates an IPv4, IPv6, or CIDR address strictly for PF ruleset generation.
    /// Rejects loopback, wildcard addresses, and any whitespace/metacharacters.
    nonisolated public static func validateIPOrCIDR(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 64 else { return nil }

        let allowedChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF.:/")
        guard trimmed.unicodeScalars.allSatisfy({ allowedChars.contains($0) }) else {
            return nil
        }

        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return nil }

        let ipPart = String(parts[0])
        guard !ipPart.isEmpty else { return nil }

        var addr4 = in_addr()
        var addr6 = in6_addr()
        let isV4 = inet_pton(AF_INET, ipPart, &addr4) == 1
        let isV6 = !isV4 && inet_pton(AF_INET6, ipPart, &addr6) == 1
        guard isV4 || isV6 else { return nil }

        // Block loopback & wildcard targets so defenders cannot lock out localhost accidentally.
        if isV4 {
            let hostOrder = UInt32(bigEndian: addr4.s_addr)
            if hostOrder == 0 || (hostOrder >> 24) == 127 {
                return nil
            }
        } else if isV6 {
            let isLoopbackOrAny = withUnsafeBytes(of: &addr6) { rawBuf -> Bool in
                let b = rawBuf.bindMemory(to: UInt8.self)
                let allZeroPrefix = (0..<15).allSatisfy { b[$0] == 0 }
                return allZeroPrefix && (b[15] == 0 || b[15] == 1)
            }
            if isLoopbackOrAny {
                return nil
            }
        }

        if parts.count == 2 {
            let prefixStr = String(parts[1])
            guard !prefixStr.isEmpty,
                  prefixStr.allSatisfy(\.isASCII),
                  let prefix = Int(prefixStr) else {
                return nil
            }
            let maxPrefix = isV4 ? 32 : 128
            guard prefix >= 0 && prefix <= maxPrefix else { return nil }
            if isV4 && prefix == 0 { return nil }
            if isV6 && prefix == 0 { return nil }
            return "\(ipPart)/\(prefix)"
        }

        return ipPart
    }

    /// Compiles active containment rules, lockdown posture, and per-sandbox network policies into strict `pf.conf(5)` syntax.
    nonisolated public static func renderPFAnchorRules(
        rules: [FirewallBlockRule],
        lockdownEnabled: Bool,
        sandboxPolicies: [SandboxNetworkPolicy] = []
    ) -> String {
        var lines: [String] = [
            "# Limen Active Defense PF Anchor (\(pfAnchorName))",
        ]

        if lockdownEnabled {
            lines.append("pass quick on lo0 all")
            lines.append("pass out quick proto udp from any port = 68 to any port = 67")
            lines.append("pass in quick proto udp from any port = 67 to any port = 68")
            lines.append("block drop in quick on ! lo0 all")
            lines.append("block drop out quick on ! lo0 all")
        }

        for rule in rules where !rule.isExpired {
            switch rule.kind {
            case .blockIP:
                guard let safeTarget = validateIPOrCIDR(rule.target) else { continue }
                lines.append("block drop in quick from \(safeTarget) to any")
                lines.append("block drop out quick from any to \(safeTarget)")
            case .shieldLANPort:
                guard let port = UInt16(rule.target), port > 0 else { continue }
                let lowerProto = rule.proto.lowercased()
                let pfProto: String
                if lowerProto == "tcp" {
                    pfProto = "tcp"
                } else if lowerProto == "udp" {
                    pfProto = "udp"
                } else {
                    pfProto = "{ tcp, udp }"
                }
                lines.append("pass in quick on lo0 proto \(pfProto) from any to any port = \(port)")
                lines.append("block drop in quick on ! lo0 proto \(pfProto) from any to any port = \(port)")
            }
        }

        let sortedPolicies = sandboxPolicies.sorted {
            $0.sandboxName.localizedCaseInsensitiveCompare($1.sandboxName) == .orderedAscending
        }
        for policy in sortedPolicies {
            let rendered = policy.renderPFRules()
            if !rendered.isEmpty {
                lines.append(contentsOf: rendered)
            }
        }

        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: - Privileged PF Anchor Application

    nonisolated public static func hasCachedSudoTicket() -> Bool {
        #if os(macOS)
        let proc = Foundation.Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        proc.arguments = ["-n", "/usr/bin/true"]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else { return false }
        let pid = proc.processIdentifier
        var status: Int32 = 0
        for _ in 0..<40 {
            let rc = waitpid(pid, &status, WNOHANG)
            if rc == pid {
                return (status & 0x7F) == 0 && ((status >> 8) & 0xFF) == 0
            } else if rc < 0 && errno == ECHILD {
                return false
            }
            usleep(10_000)
        }
        kill(pid, SIGKILL)
        return false
        #else
        return false
        #endif
    }

    nonisolated public static func applyAnchorRules(
        rules: [FirewallBlockRule],
        lockdownEnabled: Bool,
        sandboxPolicies: [SandboxNetworkPolicy] = [],
        password: String?
    ) -> ContainmentActionResult {
        #if os(macOS)
        if password == nil && !hasCachedSudoTicket() {
            return .requiresPassword
        }

        let activeRules = rules.filter { !$0.isExpired }
        let activeSandboxPolicies = sandboxPolicies.filter { !$0.renderPFRules().isEmpty }
        let shouldFlush = activeRules.isEmpty && !lockdownEnabled && activeSandboxPolicies.isEmpty
        let rendered = renderPFAnchorRules(
            rules: activeRules,
            lockdownEnabled: lockdownEnabled,
            sandboxPolicies: activeSandboxPolicies
        )

        var tempURL: URL?
        defer {
            if let tempURL {
                try? FileManager.default.removeItem(at: tempURL)
            }
        }

        let script: String
        var scriptArgs: [String] = []
        if shouldFlush {
            script = "/sbin/pfctl -a \(pfAnchorName) -F all 2>/dev/null || true"
        } else {
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("limen-pf-\(UUID().uuidString).conf")
            do {
                try Data(rendered.utf8).write(to: url, options: .atomic)
                _ = chmod(url.path, 0o600)
                tempURL = url
            } catch {
                return .failed("Failed to stage PF ruleset: \(error.localizedDescription)")
            }
            script = "/sbin/pfctl -E 2>/dev/null || true; /sbin/pfctl -a \(pfAnchorName) -f \"$1\""
            scriptArgs = ["--", url.path]
        }

        let proc = Foundation.Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        if password != nil {
            proc.arguments = ["-k", "-S", "-p", "", "/bin/sh", "-c", script] + scriptArgs
        } else {
            proc.arguments = ["-n", "/bin/sh", "-c", script] + scriptArgs
        }

        let stdinPipe = Pipe()
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            return .failed("Could not launch sudo pfctl: \(error.localizedDescription)")
        }

        if let pw = password {
            try? stdinPipe.fileHandleForWriting.write(contentsOf: Data((pw + "\n").utf8))
        }
        try? stdinPipe.fileHandleForWriting.close()

        let pid = proc.processIdentifier
        let errFD = errPipe.fileHandleForReading.fileDescriptor
        let errFlags = fcntl(errFD, F_GETFL)
        _ = fcntl(errFD, F_SETFL, errFlags | O_NONBLOCK)

        var errData = Data()
        var buf = [UInt8](repeating: 0, count: 2048)
        var exitCode: Int32 = -1
        var exited = false

        for _ in 0..<250 {
            while true {
                let n = Darwin.read(errFD, &buf, buf.count)
                if n > 0 {
                    if errData.count < 16_384 {
                        errData.append(contentsOf: buf[0..<min(n, 16_384 - errData.count)])
                    }
                } else {
                    break
                }
            }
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
            kill(pid, SIGKILL)
            var status: Int32 = 0
            for _ in 0..<10 {
                let rc = waitpid(pid, &status, WNOHANG)
                if rc == pid || (rc < 0 && errno == ECHILD) { break }
                usleep(10_000)
            }
        }

        while true {
            let n = Darwin.read(errFD, &buf, buf.count)
            if n > 0 {
                if errData.count < 16_384 {
                    errData.append(contentsOf: buf[0..<min(n, 16_384 - errData.count)])
                }
            } else {
                break
            }
        }
        try? outPipe.fileHandleForReading.close()
        try? errPipe.fileHandleForReading.close()

        let errStr = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = errStr.lowercased()

        if exitCode == 0 {
            if shouldFlush {
                return .success("Flushed PF anchor \(pfAnchorName).")
            } else if lockdownEnabled {
                return .success("Emergency host lockdown active in PF anchor \(pfAnchorName).")
            } else {
                let totalCount = activeRules.count + activeSandboxPolicies.count
                return .success("Applied \(totalCount) rule/policy set(s) to PF anchor \(pfAnchorName).")
            }
        }

        if lower.contains("sorry, try again") || lower.contains("incorrect password") || lower.contains("authentication failure") {
            return .authFailed("Incorrect administrator password. Please try again.")
        }
        if password == nil && lower.contains("a password is required") {
            return .requiresPassword
        }
        if password != nil && exitCode != 0 && errStr.isEmpty {
            return .authFailed("Administrator authentication failed.")
        }

        return .failed(errStr.isEmpty ? "pfctl exited with status \(exitCode)." : errStr)
        #else
        return .failed("macOS PF containment is not available on this platform.")
        #endif
    }

    // MARK: - Process Freeze / Resume (SIGSTOP / SIGCONT)

    nonisolated public static func suspendProcess(pid: Int32, name: String, userId: UInt32) -> ContainmentActionResult {
        if pid <= 1 || pid == getpid() {
            return .blockedSafety("Refusing to suspend critical/system process \(name) (PID \(pid)).")
        }

        let protectedNames: Set<String> = [
            "windowserver", "loginwindow", "dock", "finder", "limen", "launchd", "kernel_task", "systemd"
        ]
        let safety = ProcessSafety.classify(name: name, pid: pid, userId: userId)
        if safety == .critical || safety == .system || protectedNames.contains(name.lowercased()) {
            return .blockedSafety("Refusing to suspend critical/system process \(name) (PID \(pid)).")
        }

        if kill(pid, SIGSTOP) == 0 {
            return .success("Suspended \(name) (PID \(pid)) with SIGSTOP.")
        }
        let err = errno
        if err == EPERM {
            return .failed("Permission denied suspending \(name) (PID \(pid)).")
        }
        if err == ESRCH {
            return .failed("Process \(name) (PID \(pid)) no longer exists.")
        }
        return .failed("Failed to suspend PID \(pid) (errno \(err)).")
    }

    nonisolated public static func resumeProcess(pid: Int32, name: String) -> ContainmentActionResult {
        guard pid > 1 else {
            return .blockedSafety("Invalid PID \(pid).")
        }
        if kill(pid, SIGCONT) == 0 {
            return .success("Resumed \(name) (PID \(pid)) with SIGCONT.")
        }
        let err = errno
        if err == EPERM {
            return .failed("Permission denied resuming \(name) (PID \(pid)).")
        }
        if err == ESRCH {
            return .failed("Process \(name) (PID \(pid)) no longer exists.")
        }
        return .failed("Failed to resume PID \(pid) (errno \(err)).")
    }
}
