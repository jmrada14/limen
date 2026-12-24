//
//  FileIntegrityMonitor.swift
//  limen
//
//  Real-time macOS kqueue (DispatchSource.makeFileSystemObjectSource) File Integrity
//  Monitor watching persistence directories, SSH keys, shell profiles, /etc/hosts,
//  and /etc/sudoers.d with 250ms coalesced SHA-256 diffing.
//

import Dispatch
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Models

public enum FIMChangeType: String, Sendable, Codable, Equatable {
    case created = "Created"
    case modified = "Modified"
    case deleted = "Deleted"
}

public struct FIMFileSnapshot: Sendable, Codable, Equatable {
    public let path: String
    public let size: UInt64
    public let mtimeEpoch: Int64
    public let sha256: String?

    nonisolated public init(path: String, size: UInt64, mtimeEpoch: Int64, sha256: String?) {
        self.path = path
        self.size = size
        self.mtimeEpoch = mtimeEpoch
        self.sha256 = sha256
    }
}

public struct FIMEvent: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let changeType: FIMChangeType
    public let path: String
    public let previousSHA256: String?
    public let currentSHA256: String?
    public let severity: AnomalySeverity
    public let detectedAt: Date

    nonisolated public init(
        id: String = UUID().uuidString,
        changeType: FIMChangeType,
        path: String,
        previousSHA256: String? = nil,
        currentSHA256: String? = nil,
        severity: AnomalySeverity,
        detectedAt: Date = Date()
    ) {
        self.id = id
        self.changeType = changeType
        self.path = path
        self.previousSHA256 = previousSHA256
        self.currentSHA256 = currentSHA256
        self.severity = severity
        self.detectedAt = detectedAt
    }
}

// MARK: - Monitor

public final class FileIntegrityMonitor: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.ks.limen.fim", qos: .utility)
    private let lock = NSLock()
    private var watchedRoots: [String] = []
    private var sources: [String: DispatchSourceFileSystemObject] = [:]
    private var baseline: [String: FIMFileSnapshot] = [:]
    private var pendingDebounce: DispatchWorkItem?
    private var onChangeHandler: (@Sendable ([FIMEvent]) -> Void)?
    private var isRunning = false

    public init() {}

    deinit {
        stopWatching()
    }

    public static func defaultWatchedPaths() -> [String] {
        #if os(macOS)
        let home = NSHomeDirectory() as NSString
        return [
            home.appendingPathComponent("Library/LaunchAgents"),
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            home.appendingPathComponent(".ssh"),
            home.appendingPathComponent(".zshrc"),
            home.appendingPathComponent(".zshenv"),
            home.appendingPathComponent(".zprofile"),
            "/etc/hosts",
            "/etc/sudoers.d",
        ]
        #else
        return ["/etc/hosts", "/etc/crontab", "/etc/sudoers.d"]
        #endif
    }

    // MARK: - Deterministic Snapshot & Diff (Cross-Platform & Unit-Testable)

    nonisolated public static func snapshotPaths(_ paths: [String]) -> [String: FIMFileSnapshot] {
        let fm = FileManager.default
        var result: [String: FIMFileSnapshot] = [:]

        for root in paths {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: root, isDirectory: &isDir) else { continue }
            if isDir.boolValue {
                guard let entries = try? fm.contentsOfDirectory(atPath: root) else { continue }
                for name in entries where !name.hasPrefix(".") || name == ".zshrc" || name == ".zshenv" {
                    let full = (root as NSString).appendingPathComponent(name)
                    if let snap = snapshotSingleFile(full, fm: fm) {
                        result[full] = snap
                    }
                }
            } else if let snap = snapshotSingleFile(root, fm: fm) {
                result[root] = snap
            }
        }
        return result
    }

    nonisolated private static func snapshotSingleFile(_ path: String, fm: FileManager) -> FIMFileSnapshot? {
        guard let attrs = try? fm.attributesOfItem(atPath: path) else { return nil }
        let fileType = attrs[.type] as? FileAttributeType
        guard fileType == .typeRegular else { return nil }
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        let mtime = (attrs[.modificationDate] as? Date).map { Int64($0.timeIntervalSince1970) } ?? 0
        let sha: String? = size <= 16 * 1024 * 1024 ? HostSecurityAuditor.sha256Hex(forFileAtPath: path, maxBytes: 16 * 1024 * 1024) : nil
        return FIMFileSnapshot(path: path, size: size, mtimeEpoch: mtime, sha256: sha)
    }

    nonisolated public static func diffSnapshots(
        previous: [String: FIMFileSnapshot],
        current: [String: FIMFileSnapshot],
        at timestamp: Date = Date()
    ) -> [FIMEvent] {
        var events: [FIMEvent] = []

        for (path, cur) in current {
            guard let prev = previous[path] else {
                events.append(FIMEvent(
                    id: "fim-create|\(path)|\(Int64(timestamp.timeIntervalSince1970))",
                    changeType: .created,
                    path: path,
                    previousSHA256: nil,
                    currentSHA256: cur.sha256,
                    severity: severityForPath(path, change: .created),
                    detectedAt: timestamp
                ))
                continue
            }
            if prev.sha256 != cur.sha256 || prev.size != cur.size || prev.mtimeEpoch != cur.mtimeEpoch {
                if prev.sha256 != cur.sha256 || prev.size != cur.size {
                    let modTag = cur.sha256.map { String($0.prefix(12)) } ?? String(cur.mtimeEpoch)
                    events.append(FIMEvent(
                        id: "fim-mod|\(path)|\(modTag)",
                        changeType: .modified,
                        path: path,
                        previousSHA256: prev.sha256,
                        currentSHA256: cur.sha256,
                        severity: severityForPath(path, change: .modified),
                        detectedAt: timestamp
                    ))
                }
            }
        }

        for (path, prev) in previous where current[path] == nil {
            events.append(FIMEvent(
                id: "fim-del|\(path)|\(Int64(timestamp.timeIntervalSince1970))",
                changeType: .deleted,
                path: path,
                previousSHA256: prev.sha256,
                currentSHA256: nil,
                severity: severityForPath(path, change: .deleted),
                detectedAt: timestamp
            ))
        }

        return events.sorted { $0.severity > $1.severity }
    }

    nonisolated private static func severityForPath(_ path: String, change: FIMChangeType) -> AnomalySeverity {
        let lower = path.lowercased()
        if lower.contains("/library/launchdaemons") || lower.contains("/etc/sudoers") || lower.contains("authorized_keys") {
            return change == .deleted ? .high : .critical
        }
        if lower.contains("launchagents") || lower.contains("/etc/hosts") || lower.contains(".zsh") || lower.contains(".bash") {
            return .high
        }
        return .medium
    }

    // MARK: - Live kqueue Watching

    public func startWatching(
        paths: [String] = FileIntegrityMonitor.defaultWatchedPaths(),
        onChange: @escaping @Sendable ([FIMEvent]) -> Void
    ) {
        stopWatching()
        lock.lock()
        watchedRoots = paths
        onChangeHandler = onChange
        isRunning = true
        lock.unlock()

        queue.async { [weak self] in
            guard let self else { return }
            let initial = Self.snapshotPaths(paths)
            self.lock.lock()
            self.baseline = initial
            self.lock.unlock()
            #if os(macOS)
            for path in paths {
                self.armSource(for: path)
            }
            #endif
        }
    }

    public func stopWatching() {
        lock.lock()
        isRunning = false
        pendingDebounce?.cancel()
        pendingDebounce = nil
        let activeSources = Array(sources.values)
        sources.removeAll()
        onChangeHandler = nil
        lock.unlock()

        for src in activeSources {
            src.cancel()
        }
    }

    #if os(macOS)
    private func armSource(for path: String) {
        lock.lock()
        guard isRunning else {
            lock.unlock()
            return
        }
        lock.unlock()

        let fd = Darwin.open(path, O_EVTONLY)
        guard fd >= 0 else { return }

        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .extend, .attrib, .delete, .rename, .link],
            queue: queue
        )

        src.setEventHandler { [weak self] in
            guard let self else { return }
            let flags = src.data
            if flags.contains(.delete) || flags.contains(.rename) {
                src.cancel()
                self.lock.lock()
                self.sources.removeValue(forKey: path)
                self.lock.unlock()
                // Re-arm after atomic rename replacement
                self.queue.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                    self?.armSource(for: path)
                }
            }
            self.scheduleDiff()
        }

        src.setCancelHandler {
            Darwin.close(fd)
        }

        lock.lock()
        sources[path]?.cancel()
        sources[path] = src
        lock.unlock()
        src.resume()
    }

    private func scheduleDiff() {
        lock.lock()
        pendingDebounce?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let roots = self.watchedRoots
            let prev = self.baseline
            let handler = self.onChangeHandler
            guard self.isRunning else {
                self.lock.unlock()
                return
            }
            self.lock.unlock()

            let current = Self.snapshotPaths(roots)
            let events = Self.diffSnapshots(previous: prev, current: current)
            self.lock.lock()
            self.baseline = current
            self.lock.unlock()

            if !events.isEmpty {
                handler?(events)
            }
        }
        pendingDebounce = work
        lock.unlock()
        queue.asyncAfter(deadline: .now() + 0.25, execute: work)
    }
    #endif
}
