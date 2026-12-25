//
//  SandboxProfileStore.swift
//  limen
//
//  Persistent store for reusable custom Agent Sandbox profiles (combining container
//  resource/mount/port/DNS settings with per-sandbox PF egress & Anti-SSRF policies).
//

import Foundation

public struct SavedSandboxProfile: Identifiable, Codable, Equatable, Sendable {
    public var id: String { name }
    public var name: String
    public var summary: String
    public var config: AgentSandboxConfig
    public var networkPolicy: SandboxNetworkPolicy?
    public var updatedAt: Date

    nonisolated public init(
        name: String,
        summary: String = "",
        config: AgentSandboxConfig,
        networkPolicy: SandboxNetworkPolicy? = nil,
        updatedAt: Date = Date()
    ) {
        self.name = Self.normalizeName(name)
        self.summary = summary
        self.config = config
        self.networkPolicy = networkPolicy
        self.updatedAt = updatedAt
    }

    nonisolated public static func normalizeName(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: " ", with: "-")
    }

    nonisolated public static func isValidProfileName(_ raw: String) -> Bool {
        let norm = normalizeName(raw)
        guard !norm.isEmpty, norm.count <= 63 else { return false }
        guard let regex = try? NSRegularExpression(pattern: "^[a-z0-9][a-z0-9_.-]{0,62}$") else {
            return false
        }
        return regex.firstMatch(in: norm, range: NSRange(location: 0, length: norm.utf16.count)) != nil
    }
}

public final class SandboxProfileStore: @unchecked Sendable {
    public static let shared = SandboxProfileStore()

    private let fileURL: URL
    private let lock = NSLock()

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            self.fileURL = base
                .appendingPathComponent("Limen", isDirectory: true)
                .appendingPathComponent("sandbox-profiles.json")
        }
    }

    public var path: String { fileURL.path }

    public func loadAll() -> [SavedSandboxProfile] {
        lock.lock()
        defer { lock.unlock() }
        return loadLocked().sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    public func profile(named rawName: String) -> SavedSandboxProfile? {
        let key = SavedSandboxProfile.normalizeName(rawName)
        lock.lock()
        defer { lock.unlock() }
        return loadLocked().first { $0.name == key }
    }

    public func save(_ profile: SavedSandboxProfile) -> Result<SavedSandboxProfile, SandboxServiceError> {
        guard SavedSandboxProfile.isValidProfileName(profile.name) else {
            return .failure(.validationFailed("Profile name '\(profile.name)' must be 1–63 lowercase letters, digits, '.', '_', or '-'."))
        }
        if case .failure(let err) = AppleContainerService.validateConfig(profile.config) {
            return .failure(err)
        }
        lock.lock()
        defer { lock.unlock() }
        var normalized = profile
        normalized.name = SavedSandboxProfile.normalizeName(profile.name)
        normalized.updatedAt = Date()
        var all = loadLocked().filter { $0.name != normalized.name }
        all.append(normalized)
        saveLocked(all)
        return .success(normalized)
    }

    public func delete(name rawName: String) -> Bool {
        let key = SavedSandboxProfile.normalizeName(rawName)
        lock.lock()
        defer { lock.unlock() }
        let before = loadLocked()
        let after = before.filter { $0.name != key }
        guard after.count < before.count else { return false }
        saveLocked(after)
        return true
    }

    private func loadLocked() -> [SavedSandboxProfile] {
        guard let raw = try? Data(contentsOf: fileURL), !raw.isEmpty else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([SavedSandboxProfile].self, from: raw)) ?? []
    }

    private func saveLocked(_ items: [SavedSandboxProfile]) {
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if items.isEmpty {
            try? FileManager.default.removeItem(at: fileURL)
            return
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(items) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }
}
