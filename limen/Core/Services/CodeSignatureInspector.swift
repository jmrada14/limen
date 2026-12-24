//
//  CodeSignatureInspector.swift
//  limen
//
//  macOS binary code-signature trust inspector using the Security framework
//  with an NSLock-protected PID/start-time cache. Compiles cleanly on Linux.
//

import Foundation
#if os(macOS) && canImport(Security)
import Security
#endif

public enum BinaryTrustStatus: String, Sendable, Codable {
    case appleSigned = "Apple Signed"
    case developerSigned = "Developer Signed"
    case adHoc = "Ad-Hoc"
    case unsigned = "Unsigned"
    case invalid = "Invalid Signature"
    case unknown = "Unknown"
}

public struct BinaryTrustInfo: Sendable, Codable, Equatable {
    public let status: BinaryTrustStatus
    public let signingIdentifier: String?
    public let teamIdentifier: String?
    public let isHardenedRuntime: Bool
    public let summary: String
    public let entitlements: [String: String]
    public let riskyEntitlements: [String]

    nonisolated public init(
        status: BinaryTrustStatus,
        signingIdentifier: String?,
        teamIdentifier: String?,
        isHardenedRuntime: Bool,
        summary: String,
        entitlements: [String: String] = [:],
        riskyEntitlements: [String] = []
    ) {
        self.status = status
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.isHardenedRuntime = isHardenedRuntime
        self.summary = summary
        self.entitlements = entitlements
        self.riskyEntitlements = riskyEntitlements
    }
}

public enum CodeSignatureInspector {
    private struct CacheKey: Hashable {
        let pid: Int32
        let startEpoch: Int64
    }

    private struct PathCacheKey: Hashable {
        let path: String
        let modEpoch: Int64
        let size: UInt64
    }

    private final class TrustCache<Key: Hashable>: @unchecked Sendable {
        private let lock = NSLock()
        private var storage: [Key: BinaryTrustInfo] = [:]
        private let maxEntries = 2048

        nonisolated init() {}

        nonisolated func get(_ key: Key) -> BinaryTrustInfo? {
            lock.lock()
            defer { lock.unlock() }
            return storage[key]
        }

        nonisolated func set(_ value: BinaryTrustInfo, for key: Key) {
            lock.lock()
            defer { lock.unlock() }
            if storage.count >= maxEntries {
                storage.removeAll(keepingCapacity: true)
            }
            storage[key] = value
        }
    }

    private static let cache = TrustCache<CacheKey>()
    private static let pathCache = TrustCache<PathCacheKey>()

    nonisolated public static func inspect(pid: Int32, startTime: Date? = nil) -> BinaryTrustInfo {
        guard pid > 0 else {
            return BinaryTrustInfo(
                status: .unknown,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unknown"
            )
        }

        let startEpoch = startTime.map { Int64($0.timeIntervalSince1970) } ?? 0
        let key = CacheKey(pid: pid, startEpoch: startEpoch)
        if let cached = cache.get(key) {
            return cached
        }

        let info = inspectUncached(pid: pid)
        cache.set(info, for: key)
        return info
    }

    nonisolated public static func inspect(path: String) -> BinaryTrustInfo {
        guard !path.isEmpty else {
            return BinaryTrustInfo(
                status: .unknown,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unknown"
            )
        }

        let attrs = try? FileManager.default.attributesOfItem(atPath: path)
        let modEpoch = (attrs?[.modificationDate] as? Date).map { Int64($0.timeIntervalSince1970) } ?? 0
        let fileSize = (attrs?[.size] as? NSNumber)?.uint64Value ?? 0
        let key = PathCacheKey(path: path, modEpoch: modEpoch, size: fileSize)
        if let cached = pathCache.get(key) {
            return cached
        }

        let info = inspectUncached(path: path)
        pathCache.set(info, for: key)
        return info
    }

    nonisolated private static func inspectUncached(pid: Int32) -> BinaryTrustInfo {
        #if os(macOS) && canImport(Security)
        let attributes: [String: Any] = [
            kSecGuestAttributePid as String: pid
        ]

        var codeRef: SecCode?
        let guestStatus = SecCodeCopyGuestWithAttributes(
            nil,
            attributes as CFDictionary,
            SecCSFlags(),
            &codeRef
        )

        if guestStatus == errSecCSUnsigned {
            return BinaryTrustInfo(
                status: .unsigned,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unsigned Binary"
            )
        }

        guard guestStatus == errSecSuccess, let code = codeRef else {
            return BinaryTrustInfo(
                status: .unknown,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unknown"
            )
        }

        var staticCodeRef: SecStaticCode?
        let staticStatus = SecCodeCopyStaticCode(code, SecCSFlags(), &staticCodeRef)
        if staticStatus == errSecCSUnsigned {
            return BinaryTrustInfo(
                status: .unsigned,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unsigned Binary"
            )
        }

        guard staticStatus == errSecSuccess, let staticCode = staticCodeRef else {
            return BinaryTrustInfo(
                status: .unknown,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unknown"
            )
        }

        return classifyStaticCode(staticCode, validityCode: code)
        #else
        return BinaryTrustInfo(
            status: .unknown,
            signingIdentifier: nil,
            teamIdentifier: nil,
            isHardenedRuntime: false,
            summary: "Unknown"
        )
        #endif
    }

    nonisolated private static func inspectUncached(path: String) -> BinaryTrustInfo {
        #if os(macOS) && canImport(Security)
        var staticCodeRef: SecStaticCode?
        let url = URL(fileURLWithPath: path) as CFURL
        let status = SecStaticCodeCreateWithPath(url, SecCSFlags(), &staticCodeRef)
        if status == errSecCSUnsigned {
            return BinaryTrustInfo(
                status: .unsigned,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unsigned Binary"
            )
        }

        guard status == errSecSuccess, let staticCode = staticCodeRef else {
            return BinaryTrustInfo(
                status: .unknown,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unknown"
            )
        }

        return classifyStaticCode(staticCode, validityCode: nil)
        #else
        return BinaryTrustInfo(
            status: .unknown,
            signingIdentifier: nil,
            teamIdentifier: nil,
            isHardenedRuntime: false,
            summary: "Unknown"
        )
        #endif
    }

    #if os(macOS) && canImport(Security)
    nonisolated private static func classifyStaticCode(
        _ staticCode: SecStaticCode,
        validityCode: SecCode?
    ) -> BinaryTrustInfo {
        var cfInfo: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            staticCode,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &cfInfo
        )
        if infoStatus == errSecCSUnsigned {
            return BinaryTrustInfo(
                status: .unsigned,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unsigned Binary"
            )
        }

        guard infoStatus == errSecSuccess, let dict = cfInfo as? [String: Any] else {
            return BinaryTrustInfo(
                status: .unknown,
                signingIdentifier: nil,
                teamIdentifier: nil,
                isHardenedRuntime: false,
                summary: "Unknown"
            )
        }

        let rawSigningId = dict[kSecCodeInfoIdentifier as String] as? String
        let signingId = (rawSigningId?.isEmpty == false) ? rawSigningId : nil
        let rawTeamId = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let teamId = (rawTeamId?.isEmpty == false) ? rawTeamId : nil
        let flags = (dict[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0

        let isAdHoc = (flags & 0x0002) != 0          // kSecCodeSignatureAdhoc
        let isHardenedRuntime = (flags & 0x10000) != 0 // kSecCodeSignatureRuntime

        // Extract Mach-O entitlements and highlight risky security flags.
        var extractedEntitlements: [String: String] = [:]
        var riskyEntitlements: [String] = []
        if let rawEnts = dict[kSecCodeInfoEntitlementsDict as String] as? [String: Any] {
            let riskyMap: [(String, String)] = [
                ("com.apple.security.cs.disable-library-validation", "Disable Library Validation (dylib hijack risk)"),
                ("com.apple.security.cs.allow-dyld-environment-variables", "Allow DYLD_* Environment Variables"),
                ("com.apple.security.cs.allow-unsigned-executable-memory", "Allow Unsigned Executable Memory (RWX)"),
                ("com.apple.security.get-task-allow", "Get-Task-Allow (debugger/injection attachable)"),
                ("com.apple.private.security.no-sandbox", "Private No-Sandbox Entitlement"),
            ]
            for (entKey, description) in riskyMap {
                if (rawEnts[entKey] as? Bool) == true {
                    riskyEntitlements.append(description)
                }
            }
            for key in rawEnts.keys.sorted().prefix(32) {
                let val = rawEnts[key]
                if let b = val as? Bool {
                    extractedEntitlements[key] = b ? "true" : "false"
                } else if let s = val as? String {
                    extractedEntitlements[key] = s
                } else if let arr = val as? [Any] {
                    let preview = arr.prefix(3).map { "\($0)" }.joined(separator: ", ")
                    extractedEntitlements[key] = arr.count > 3 ? "[\(arr.count)] \(preview)…" : "[\(preview)]"
                } else if let num = val as? NSNumber {
                    extractedEntitlements[key] = num.stringValue
                } else {
                    extractedEntitlements[key] = "set"
                }
            }
        }

        let validityStatus: OSStatus
        if let validityCode {
            validityStatus = SecCodeCheckValidity(validityCode, SecCSFlags(), nil)
        } else {
            validityStatus = SecStaticCodeCheckValidity(staticCode, SecCSFlags(), nil)
        }

        if validityStatus == errSecCSUnsigned {
            return BinaryTrustInfo(
                status: .unsigned,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: "Unsigned Binary",
                entitlements: extractedEntitlements,
                riskyEntitlements: riskyEntitlements
            )
        }

        if validityStatus != errSecSuccess {
            let summary = signingId.map { "Invalid Signature (\($0))" } ?? "Invalid Signature"
            return BinaryTrustInfo(
                status: .invalid,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: summary,
                entitlements: extractedEntitlements,
                riskyEntitlements: riskyEntitlements
            )
        }

        if isAdHoc {
            let summary = signingId.map { "Ad-Hoc Signed (\($0))" } ?? "Ad-Hoc Signed"
            return BinaryTrustInfo(
                status: .adHoc,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: summary,
                entitlements: extractedEntitlements,
                riskyEntitlements: riskyEntitlements
            )
        }

        if let teamId {
            return BinaryTrustInfo(
                status: .developerSigned,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: "Developer Signed (Team \(teamId))",
                entitlements: extractedEntitlements,
                riskyEntitlements: riskyEntitlements
            )
        }

        if let signingId, signingId.hasPrefix("com.apple.") {
            return BinaryTrustInfo(
                status: .appleSigned,
                signingIdentifier: signingId,
                teamIdentifier: nil,
                isHardenedRuntime: isHardenedRuntime,
                summary: "Apple Signed (\(signingId))",
                entitlements: extractedEntitlements,
                riskyEntitlements: riskyEntitlements
            )
        }

        // Valid signature with no Team ID and not ad-hoc indicates Apple-signed system binary.
        let summary = signingId.map { "Apple Signed (\($0))" } ?? "Apple Signed"
        return BinaryTrustInfo(
            status: .appleSigned,
            signingIdentifier: signingId,
            teamIdentifier: nil,
            isHardenedRuntime: isHardenedRuntime,
            summary: summary,
            entitlements: extractedEntitlements,
            riskyEntitlements: riskyEntitlements
        )
    }
    #endif
}
