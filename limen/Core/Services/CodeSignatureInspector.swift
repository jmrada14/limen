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

    nonisolated public init(
        status: BinaryTrustStatus,
        signingIdentifier: String?,
        teamIdentifier: String?,
        isHardenedRuntime: Bool,
        summary: String
    ) {
        self.status = status
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.isHardenedRuntime = isHardenedRuntime
        self.summary = summary
    }
}

public enum CodeSignatureInspector {
    private struct CacheKey: Hashable {
        let pid: Int32
        let startEpoch: Int64
    }

    private final class TrustCache: @unchecked Sendable {
        private let lock = NSLock()
        private var storage: [CacheKey: BinaryTrustInfo] = [:]
        private let maxEntries = 2048

        nonisolated init() {}

        nonisolated func get(_ key: CacheKey) -> BinaryTrustInfo? {
            lock.lock()
            defer { lock.unlock() }
            return storage[key]
        }

        nonisolated func set(_ value: BinaryTrustInfo, for key: CacheKey) {
            lock.lock()
            defer { lock.unlock() }
            if storage.count >= maxEntries {
                storage.removeAll(keepingCapacity: true)
            }
            storage[key] = value
        }
    }

    private static let cache = TrustCache()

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

        let validityStatus = SecCodeCheckValidity(code, SecCSFlags(), nil)
        if validityStatus == errSecCSUnsigned {
            return BinaryTrustInfo(
                status: .unsigned,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: "Unsigned Binary"
            )
        }

        if validityStatus != errSecSuccess {
            let summary = signingId.map { "Invalid Signature (\($0))" } ?? "Invalid Signature"
            return BinaryTrustInfo(
                status: .invalid,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: summary
            )
        }

        if isAdHoc {
            let summary = signingId.map { "Ad-Hoc Signed (\($0))" } ?? "Ad-Hoc Signed"
            return BinaryTrustInfo(
                status: .adHoc,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: summary
            )
        }

        if let teamId {
            return BinaryTrustInfo(
                status: .developerSigned,
                signingIdentifier: signingId,
                teamIdentifier: teamId,
                isHardenedRuntime: isHardenedRuntime,
                summary: "Developer Signed (Team \(teamId))"
            )
        }

        if let signingId, signingId.hasPrefix("com.apple.") {
            return BinaryTrustInfo(
                status: .appleSigned,
                signingIdentifier: signingId,
                teamIdentifier: nil,
                isHardenedRuntime: isHardenedRuntime,
                summary: "Apple Signed (\(signingId))"
            )
        }

        // Valid signature with no Team ID and not ad-hoc indicates Apple-signed system binary.
        let summary = signingId.map { "Apple Signed (\($0))" } ?? "Apple Signed"
        return BinaryTrustInfo(
            status: .appleSigned,
            signingIdentifier: signingId,
            teamIdentifier: nil,
            isHardenedRuntime: isHardenedRuntime,
            summary: summary
        )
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
}
