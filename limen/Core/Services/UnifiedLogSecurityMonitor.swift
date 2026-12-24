//
//  UnifiedLogSecurityMonitor.swift
//  limen
//
//  Parses macOS Unified Log NDJSON streams for high-signal defensive events:
//  authentication failures, brute-force bursts, AMFI/code-signing blocks,
//  and Gatekeeper/XProtect malware detections.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Models

public enum SecurityLogCategory: String, Sendable, Codable, Equatable {
    case authFailure = "Auth Failure"
    case bruteForce = "Brute Force"
    case codeSigningBlock = "Code Signing / AMFI"
    case malwareBlock = "Gatekeeper / XProtect"
    case privilegeEvent = "Privilege Escalation"
}

public struct SecurityLogEvent: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let timestamp: Date
    public let category: SecurityLogCategory
    public let severity: AnomalySeverity
    public let processName: String
    public let message: String

    nonisolated public init(
        id: String,
        timestamp: Date,
        category: SecurityLogCategory,
        severity: AnomalySeverity,
        processName: String,
        message: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.category = category
        self.severity = severity
        self.processName = processName
        self.message = message
    }
}

// MARK: - Parser & Collector

public enum UnifiedLogSecurityMonitor {
    /// Parses NDJSON lines emitted by `/usr/bin/log show --style ndjson`.
    nonisolated public static func parseNDJSONLines(_ rawOutput: String, now: Date = Date()) -> [SecurityLogEvent] {
        var events: [SecurityLogEvent] = []
        var authFailureCount = 0
        var seenIDs = Set<String>()

        let isoFormatter = ISO8601DateFormatter()
        isoFormatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        let simpleFormatter = DateFormatter()
        simpleFormatter.locale = Locale(identifier: "en_US_POSIX")
        simpleFormatter.dateFormat = "yyyy-MM-dd HH:mm:ss.SSSSSSZ"

        for line in rawOutput.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("{"),
                  let data = trimmed.data(using: .utf8),
                  let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                continue
            }

            let rawMessage = (obj["eventMessage"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !rawMessage.isEmpty else { continue }
            let procPath = (obj["processImagePath"] as? String) ?? ""
            let procName = procPath.isEmpty
                ? ((obj["process"] as? String) ?? "system")
                : (procPath as NSString).lastPathComponent
            let procLower = procName.lowercased()
            let msgLower = rawMessage.lowercased()

            let parsedDate: Date
            if let tsStr = obj["timestamp"] as? String {
                parsedDate = simpleFormatter.date(from: tsStr) ?? isoFormatter.date(from: tsStr) ?? now
            } else {
                parsedDate = now
            }

            var classified: (SecurityLogCategory, AnomalySeverity)?
            if procLower.contains("sudo") {
                if msgLower.contains("incorrect password") || msgLower.contains("authentication failure") || msgLower.contains("not in sudoers") {
                    classified = (.authFailure, .high)
                    authFailureCount += 1
                } else if msgLower.contains("command=") {
                    classified = (.privilegeEvent, .low)
                }
            } else if procLower.contains("sshd") {
                if msgLower.contains("failed password") || msgLower.contains("invalid user") || msgLower.contains("maximum authentication attempts") {
                    classified = (.authFailure, .high)
                    authFailureCount += 1
                }
            } else if procLower.contains("authorizationhost") || procLower.contains("securityagent") {
                if msgLower.contains("failed to authenticate") || msgLower.contains("authentication failed") {
                    classified = (.authFailure, .medium)
                    authFailureCount += 1
                }
            } else if procLower.contains("amfid") {
                if msgLower.contains("signature not valid") || msgLower.contains("library validation") || msgLower.contains("restricted") {
                    classified = (.codeSigningBlock, .high)
                }
            } else if procLower.contains("syspolicyd") || procLower.contains("xprotect") {
                if msgLower.contains("malware") || msgLower.contains("blocked") || msgLower.contains("notarization") || msgLower.contains("rejected") {
                    classified = (.malwareBlock, .critical)
                }
            }

            guard let (category, severity) = classified else { continue }
            let snippet = String(rawMessage.prefix(240))
            let id = "log|\(procName)|\(Int64(parsedDate.timeIntervalSince1970))|\(snippet.prefix(48))"
            guard seenIDs.insert(id).inserted else { continue }

            events.append(SecurityLogEvent(
                id: id,
                timestamp: parsedDate,
                category: category,
                severity: severity,
                processName: procName,
                message: snippet
            ))
        }

        if authFailureCount >= 3 {
            events.insert(SecurityLogEvent(
                id: "log-bruteforce|\(authFailureCount)|\(Int64(now.timeIntervalSince1970 / 60))",
                timestamp: now,
                category: .bruteForce,
                severity: .critical,
                processName: "auth-monitor",
                message: "Repeated authentication failures detected (\(authFailureCount) attempts in window)."
            ), at: 0)
        }

        return Array(events.prefix(120))
    }

    nonisolated public static func queryRecentSecurityLogs(lastMinutes: Int = 5) -> [SecurityLogEvent] {
        #if os(macOS)
        let mins = max(1, min(60, lastMinutes))
        let predicate = "process IN {\"sudo\", \"sshd\", \"authorizationhost\", \"syspolicyd\", \"amfid\", \"XProtectService\"}"
        let proc = Foundation.Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        proc.arguments = ["show", "--last", "\(mins)m", "--style", "ndjson", "--predicate", predicate]
        proc.standardInput = FileHandle.nullDevice

        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice

        do {
            try proc.run()
        } catch {
            return []
        }

        let pid = proc.processIdentifier
        let readFD = outPipe.fileHandleForReading.fileDescriptor
        let flags = fcntl(readFD, F_GETFL)
        _ = fcntl(readFD, F_SETFL, flags | O_NONBLOCK)

        var outputData = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        var exited = false
        let maxBytes = 512 * 1024

        for _ in 0..<250 {
            while outputData.count < maxBytes {
                let n = Darwin.read(readFD, &buf, buf.count)
                if n > 0 {
                    outputData.append(contentsOf: buf[0..<min(n, maxBytes - outputData.count)])
                } else {
                    break
                }
            }
            var status: Int32 = 0
            let rc = waitpid(pid, &status, WNOHANG)
            if rc == pid || (rc < 0 && errno == ECHILD) {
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

        while outputData.count < maxBytes {
            let n = Darwin.read(readFD, &buf, buf.count)
            if n > 0 {
                outputData.append(contentsOf: buf[0..<min(n, maxBytes - outputData.count)])
            } else {
                break
            }
        }
        try? outPipe.fileHandleForReading.close()

        let raw = String(decoding: outputData, as: UTF8.self)
        return parseNDJSONLines(raw)
        #else
        return []
        #endif
    }
}
