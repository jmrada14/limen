//
//  SandboxStageAuditService.swift
//  limen
//
//  Pre-copy ARM64 NEON malware & supply-chain security gate for sandbox stage-out (`cp` / `task`)
//  plus container workspace / directory tree diffing (`limen sandbox diff` & Desktop UI).
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Stage-Out NEON Security Gate Models

public struct SandboxAuditedFile: Identifiable, Codable, Equatable, Sendable {
    public var id: String { relativePath }
    public let relativePath: String
    public let sizeBytes: UInt64
    public let sha256: String?
    public let isExecutable: Bool
    public let isSymlink: Bool
    public let matchedSignatures: [String]
    public let iocHitLabel: String?

    public var isFlagged: Bool {
        isSymlink || iocHitLabel != nil || !matchedSignatures.isEmpty
    }

    nonisolated public init(
        relativePath: String,
        sizeBytes: UInt64,
        sha256: String?,
        isExecutable: Bool,
        isSymlink: Bool,
        matchedSignatures: [String] = [],
        iocHitLabel: String? = nil
    ) {
        self.relativePath = relativePath
        self.sizeBytes = sizeBytes
        self.sha256 = sha256
        self.isExecutable = isExecutable
        self.isSymlink = isSymlink
        self.matchedSignatures = matchedSignatures
        self.iocHitLabel = iocHitLabel
    }
}

public struct SandboxStageOutAuditReport: Codable, Equatable, Sendable {
    public let passed: Bool
    public let scannedFileCount: Int
    public let totalBytes: UInt64
    public let scanDurationMs: Double
    public let manifest: [SandboxAuditedFile]
    public let blockedSymlinks: [String]
    public let threatFindings: [String]
    public let executableFiles: [String]
    public let blockReason: String?

    nonisolated public init(
        passed: Bool,
        scannedFileCount: Int,
        totalBytes: UInt64,
        scanDurationMs: Double,
        manifest: [SandboxAuditedFile],
        blockedSymlinks: [String],
        threatFindings: [String],
        executableFiles: [String],
        blockReason: String?
    ) {
        self.passed = passed
        self.scannedFileCount = scannedFileCount
        self.totalBytes = totalBytes
        self.scanDurationMs = scanDurationMs
        self.manifest = manifest
        self.blockedSymlinks = blockedSymlinks
        self.threatFindings = threatFindings
        self.executableFiles = executableFiles
        self.blockReason = blockReason
    }
}

// MARK: - Directory / Workspace Diff Models

public enum SandboxDiffChangeKind: String, Codable, Equatable, Sendable {
    case added
    case modified
    case deleted
    case unchanged
    case containerOnly = "container_only"
}

public struct SandboxDiffEntry: Identifiable, Codable, Equatable, Sendable {
    public var id: String { relativePath }
    public let relativePath: String
    public let changeKind: SandboxDiffChangeKind
    public let sizeBytes: UInt64?
    public let isSymlink: Bool
    public let isExecutable: Bool
    public let containerSHA256: String?
    public let hostSHA256: String?

    nonisolated public init(
        relativePath: String,
        changeKind: SandboxDiffChangeKind,
        sizeBytes: UInt64? = nil,
        isSymlink: Bool = false,
        isExecutable: Bool = false,
        containerSHA256: String? = nil,
        hostSHA256: String? = nil
    ) {
        self.relativePath = relativePath
        self.changeKind = changeKind
        self.sizeBytes = sizeBytes
        self.isSymlink = isSymlink
        self.isExecutable = isExecutable
        self.containerSHA256 = containerSHA256
        self.hostSHA256 = hostSHA256
    }
}

public struct SandboxDirectoryDiffReport: Codable, Equatable, Sendable {
    public let sandboxName: String
    public let containerPath: String
    public let hostBaselinePath: String?
    public let scannedAt: Date
    public let addedCount: Int
    public let modifiedCount: Int
    public let deletedCount: Int
    public let unchangedCount: Int
    public let symlinkCount: Int
    public let executableCount: Int
    public let entries: [SandboxDiffEntry]

    nonisolated public init(
        sandboxName: String,
        containerPath: String,
        hostBaselinePath: String?,
        scannedAt: Date = Date(),
        entries: [SandboxDiffEntry]
    ) {
        self.sandboxName = sandboxName
        self.containerPath = containerPath
        self.hostBaselinePath = hostBaselinePath
        self.scannedAt = scannedAt
        self.entries = entries
        self.addedCount = entries.filter { $0.changeKind == .added }.count
        self.modifiedCount = entries.filter { $0.changeKind == .modified }.count
        self.deletedCount = entries.filter { $0.changeKind == .deleted }.count
        self.unchangedCount = entries.filter { $0.changeKind == .unchanged }.count
        self.symlinkCount = entries.filter(\.isSymlink).count
        self.executableCount = entries.filter(\.isExecutable).count
    }
}

// MARK: - Stage-Out Gate & Diff Engine

extension AppleContainerService {
    /// Audits untrusted files/directories extracted from a sandbox using `lstat` (never following symlinks),
    /// SHA-256 Threat Intel IOC matching, and 50 GB/s ARM64 NEON payload signature scanning.
    nonisolated public static func auditStagedOutput(
        at stagedPath: String,
        blockExecutables: Bool = false,
        allowFlaggedPayloads: Bool = false,
        maxScanBytesPerFile: Int = 32 * 1024 * 1024
    ) -> SandboxStageOutAuditReport {
        let t0 = DispatchTime.now().uptimeNanoseconds
        var manifest: [SandboxAuditedFile] = []
        var blockedSymlinks: [String] = []
        var threatFindings: [String] = []
        var executableFiles: [String] = []
        var totalBytes: UInt64 = 0
        var scannedCount = 0

        func inspectNode(fullPath: String, relPath: String) {
            var st = stat()
            guard lstat(fullPath, &st) == 0 else { return }
            let fileType = st.st_mode & S_IFMT

            if fileType == S_IFLNK {
                blockedSymlinks.append(relPath)
                manifest.append(SandboxAuditedFile(
                    relativePath: relPath,
                    sizeBytes: 0,
                    sha256: nil,
                    isExecutable: false,
                    isSymlink: true
                ))
                return
            }

            if fileType == S_IFDIR {
                let children = (try? FileManager.default.contentsOfDirectory(atPath: fullPath))?.sorted() ?? []
                for child in children {
                    let childFull = (fullPath as NSString).appendingPathComponent(child)
                    let childRel = relPath.isEmpty ? child : "\(relPath)/\(child)"
                    inspectNode(fullPath: childFull, relPath: childRel)
                }
                return
            }

            guard fileType == S_IFREG else {
                // Reject special files (FIFOs, device nodes, sockets) in untrusted container stage-out.
                threatFindings.append("\(relPath): non-regular special file blocked")
                return
            }

            scannedCount += 1
            let size = UInt64(max(0, st.st_size))
            totalBytes += size
            let modeExec = (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0

            var data = Data()
            if let fh = FileHandle(forReadingAtPath: fullPath) {
                data = (try? fh.read(upToCount: maxScanBytesPerFile)) ?? Data()
                try? fh.close()
            }

            let isExec = modeExec || hasExecutableBinaryOrShebangHeader(data)
            let displayRel = relPath.isEmpty ? (fullPath as NSString).lastPathComponent : relPath
            if isExec {
                executableFiles.append(displayRel)
            }

            let neon = ThreatIntelService.scanData(data)
            let fullSHA: String? = size <= UInt64(maxScanBytesPerFile)
                ? neon.sha256
                : HostSecurityAuditor.sha256Hex(forFileAtPath: fullPath)
            let iocHit = fullSHA.flatMap { ThreatIntelService.shared.matchSHA256($0) } ?? neon.intelHit

            if let hit = iocHit {
                threatFindings.append("\(displayRel): Threat Intel IOC match (\(hit.label))")
            }
            if !neon.matchedSignatures.isEmpty {
                threatFindings.append("\(displayRel): NEON payload signature(s) [\(neon.matchedSignatures.joined(separator: ", "))]")
            }

            manifest.append(SandboxAuditedFile(
                relativePath: displayRel,
                sizeBytes: size,
                sha256: fullSHA,
                isExecutable: isExec,
                isSymlink: false,
                matchedSignatures: neon.matchedSignatures,
                iocHitLabel: iocHit?.label
            ))
        }

        var rootSt = stat()
        if lstat(stagedPath, &rootSt) == 0 {
            let rootType = rootSt.st_mode & S_IFMT
            if rootType == S_IFDIR {
                inspectNode(fullPath: stagedPath, relPath: "")
            } else {
                inspectNode(fullPath: stagedPath, relPath: (stagedPath as NSString).lastPathComponent)
            }
        }

        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
        var reasons: [String] = []
        if !blockedSymlinks.isEmpty {
            reasons.append("Symlink(s) blocked in untrusted container output: \(blockedSymlinks.prefix(3).joined(separator: ", "))")
        }
        if !allowFlaggedPayloads && !threatFindings.isEmpty {
            reasons.append(threatFindings.prefix(3).joined(separator: "; "))
        }
        if blockExecutables && !executableFiles.isEmpty {
            reasons.append("Executable artifact(s) blocked by policy: \(executableFiles.prefix(3).joined(separator: ", "))")
        }

        let passed = reasons.isEmpty
        return SandboxStageOutAuditReport(
            passed: passed,
            scannedFileCount: scannedCount,
            totalBytes: totalBytes,
            scanDurationMs: elapsedMs,
            manifest: manifest,
            blockedSymlinks: blockedSymlinks,
            threatFindings: threatFindings,
            executableFiles: executableFiles,
            blockReason: passed ? nil : reasons.joined(separator: " | ")
        )
    }

    nonisolated private static func hasExecutableBinaryOrShebangHeader(_ data: Data) -> Bool {
        guard data.count >= 2 else { return false }
        let b = Array(data.prefix(4))
        // `#!` shebang script
        if b[0] == 0x23 && b[1] == 0x21 { return true }
        guard b.count >= 4 else { return false }
        // ELF `\x7FELF`
        if b[0] == 0x7F && b[1] == 0x45 && b[2] == 0x4C && b[3] == 0x46 { return true }
        // Mach-O 64/32/FAT big & little endian
        let magic = (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
        switch magic {
        case 0xFEED_FACF, 0xCFFA_EDFE, 0xFEED_FACE, 0xCEFA_EDFE, 0xCAFE_BABE, 0xBEBA_FECA:
            return true
        default:
            return false
        }
    }

    /// Compares two local file/directory trees without following symlinks (unit-testable diff engine).
    nonisolated public static func compareLocalTrees(
        sandboxName: String = "local",
        containerPath: String,
        candidateRoot: String,
        hostBaselineRoot: String?
    ) -> SandboxDirectoryDiffReport {
        let candidateMap = snapshotLocalTree(at: candidateRoot)
        guard let hostBaselineRoot, FileManager.default.fileExists(atPath: hostBaselineRoot) else {
            let entries = candidateMap.keys.sorted().compactMap { key -> SandboxDiffEntry? in
                guard let c = candidateMap[key] else { return nil }
                return SandboxDiffEntry(
                    relativePath: key,
                    changeKind: .containerOnly,
                    sizeBytes: c.size,
                    isSymlink: c.isSymlink,
                    isExecutable: c.isExec,
                    containerSHA256: c.sha256,
                    hostSHA256: nil
                )
            }
            return SandboxDirectoryDiffReport(
                sandboxName: sandboxName,
                containerPath: containerPath,
                hostBaselinePath: nil,
                entries: entries
            )
        }

        let baselineMap = snapshotLocalTree(at: hostBaselineRoot)
        let allKeys = Set(candidateMap.keys).union(baselineMap.keys).sorted()
        var entries: [SandboxDiffEntry] = []
        for key in allKeys {
            switch (candidateMap[key], baselineMap[key]) {
            case (.some(let c), .none):
                entries.append(SandboxDiffEntry(
                    relativePath: key,
                    changeKind: .added,
                    sizeBytes: c.size,
                    isSymlink: c.isSymlink,
                    isExecutable: c.isExec,
                    containerSHA256: c.sha256,
                    hostSHA256: nil
                ))
            case (.none, .some(let h)):
                entries.append(SandboxDiffEntry(
                    relativePath: key,
                    changeKind: .deleted,
                    sizeBytes: h.size,
                    isSymlink: h.isSymlink,
                    isExecutable: h.isExec,
                    containerSHA256: nil,
                    hostSHA256: h.sha256
                ))
            case (.some(let c), .some(let h)):
                let same = (c.isSymlink == h.isSymlink) && (c.sha256 != nil && c.sha256 == h.sha256)
                entries.append(SandboxDiffEntry(
                    relativePath: key,
                    changeKind: same ? .unchanged : .modified,
                    sizeBytes: c.size,
                    isSymlink: c.isSymlink,
                    isExecutable: c.isExec,
                    containerSHA256: c.sha256,
                    hostSHA256: h.sha256
                ))
            case (.none, .none):
                break
            }
        }

        return SandboxDirectoryDiffReport(
            sandboxName: sandboxName,
            containerPath: containerPath,
            hostBaselinePath: hostBaselineRoot,
            entries: entries
        )
    }

    private struct LocalNodeMeta {
        let size: UInt64
        let isSymlink: Bool
        let isExec: Bool
        let sha256: String?
    }

    nonisolated private static func snapshotLocalTree(at rootPath: String, maxDepth: Int = 5) -> [String: LocalNodeMeta] {
        var result: [String: LocalNodeMeta] = [:]

        func walk(fullPath: String, relPath: String, depth: Int) {
            guard depth <= maxDepth else { return }
            var st = stat()
            guard lstat(fullPath, &st) == 0 else { return }
            let kind = st.st_mode & S_IFMT
            if kind == S_IFLNK {
                let key = relPath.isEmpty ? (fullPath as NSString).lastPathComponent : relPath
                result[key] = LocalNodeMeta(size: 0, isSymlink: true, isExec: false, sha256: nil)
                return
            }
            if kind == S_IFDIR {
                let children = (try? FileManager.default.contentsOfDirectory(atPath: fullPath))?.sorted() ?? []
                for child in children where child != ".git" {
                    let nextFull = (fullPath as NSString).appendingPathComponent(child)
                    let nextRel = relPath.isEmpty ? child : "\(relPath)/\(child)"
                    walk(fullPath: nextFull, relPath: nextRel, depth: depth + 1)
                }
                return
            }
            if kind == S_IFREG {
                let key = relPath.isEmpty ? (fullPath as NSString).lastPathComponent : relPath
                let size = UInt64(max(0, st.st_size))
                let isExec = (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0
                let sha = size <= 32 * 1024 * 1024 ? HostSecurityAuditor.sha256Hex(forFileAtPath: fullPath) : nil
                result[key] = LocalNodeMeta(size: size, isSymlink: false, isExec: isExec, sha256: sha)
            }
        }

        walk(fullPath: rootPath, relPath: "", depth: 0)
        return result
    }

    /// Inspects files inside a running sandbox directory (`containerPath`) and optionally diffs them
    /// against a host baseline folder (`hostBaselinePath`) by SHA-256 hash.
    nonisolated public static func diffSandboxDirectory(
        name: String,
        containerPath: String = "/workspace",
        hostBaselinePath: String? = nil,
        maxEntries: Int = 300
    ) -> Result<SandboxDirectoryDiffReport, SandboxServiceError> {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty else {
            return .failure(.validationFailed("Sandbox name cannot be empty."))
        }
        let cleanContainer = containerPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleanContainer.hasPrefix("/") else {
            return .failure(.validationFailed("Container path '\(containerPath)' must start with '/'."))
        }

        var validatedBaseline: String? = nil
        if let hostBaselinePath, !hostBaselinePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            switch validateHostMountPath(hostBaselinePath) {
            case .success(let resolved):
                guard FileManager.default.fileExists(atPath: resolved) else {
                    return .failure(.validationFailed("Host baseline directory does not exist: '\(resolved)'."))
                }
                validatedBaseline = resolved
            case .failure(let err):
                return .failure(err)
            }
        }

        guard let bin = locateBinary() else {
            return .failure(.runtimeUnavailable("Apple `container` CLI is not installed."))
        }

        let posixInventoryScript = """
        root="$1"
        limit="$2"
        [ -e "$root" ] || { echo "LIMEN_PATH_MISSING" >&2; exit 2; }
        count=0
        find "$root" -maxdepth 4 ! -path '*/.git/*' \\( -type f -o -type l \\) 2>/dev/null | sort | while IFS= read -r p; do
          if [ "$p" = "$root" ]; then
            rel=$(basename "$p")
          else
            rel="${p#"$root"/}"
          fi
          count=$((count + 1))
          [ "$count" -gt "$limit" ] && break
          if [ -L "$p" ]; then
            printf 'L\\t0\\t0\\t-\\t%s\\n' "$rel"
          elif [ -f "$p" ]; then
            ex=0; [ -x "$p" ] && ex=1
            sz=$(wc -c < "$p" 2>/dev/null | tr -d ' ')
            sha=$(sha256sum "$p" 2>/dev/null | awk '{print $1}')
            [ -z "$sha" ] && sha="-"
            printf 'F\\t%s\\t%s\\t%s\\t%s\\n' "$ex" "${sz:-0}" "$sha" "$rel"
          fi
        done
        """

        let args = ["exec", cleanName, "/bin/sh", "-c", posixInventoryScript, "limen-diff", cleanContainer, "\(max(1, maxEntries))"]
        let res = runCommand(executable: bin, arguments: args, timeoutSeconds: 20.0)
        if res.exitCode != 0 {
            if res.stderr.contains("LIMEN_PATH_MISSING") {
                return .failure(.validationFailed("Path '\(cleanContainer)' does not exist inside sandbox '\(cleanName)'."))
            }
            let err = (res.stderr + "\n" + res.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.commandFailed(err.isEmpty ? "Failed to inspect '\(cleanContainer)' in '\(cleanName)'." : err))
        }

        var containerMap: [String: LocalNodeMeta] = [:]
        for line in res.stdout.split(whereSeparator: \.isNewline) {
            let cols = line.split(separator: "\t", maxSplits: 4, omittingEmptySubsequences: false).map(String.init)
            guard cols.count == 5 else { continue }
            let kind = cols[0]
            let isExec = cols[1] == "1"
            let size = UInt64(cols[2]) ?? 0
            let sha = (cols[3] == "-" || cols[3].isEmpty) ? nil : cols[3].lowercased()
            let rel = cols[4]
            guard !rel.isEmpty else { continue }
            containerMap[rel] = LocalNodeMeta(
                size: size,
                isSymlink: kind == "L",
                isExec: isExec,
                sha256: sha
            )
        }

        guard let baseline = validatedBaseline else {
            let entries = containerMap.keys.sorted().compactMap { key -> SandboxDiffEntry? in
                guard let c = containerMap[key] else { return nil }
                return SandboxDiffEntry(
                    relativePath: key,
                    changeKind: .containerOnly,
                    sizeBytes: c.size,
                    isSymlink: c.isSymlink,
                    isExecutable: c.isExec,
                    containerSHA256: c.sha256,
                    hostSHA256: nil
                )
            }
            return .success(SandboxDirectoryDiffReport(
                sandboxName: cleanName,
                containerPath: cleanContainer,
                hostBaselinePath: nil,
                entries: entries
            ))
        }

        let baselineMap = snapshotLocalTree(at: baseline)
        let allKeys = Set(containerMap.keys).union(baselineMap.keys).sorted()
        var entries: [SandboxDiffEntry] = []
        for key in allKeys {
            switch (containerMap[key], baselineMap[key]) {
            case (.some(let c), .none):
                entries.append(SandboxDiffEntry(
                    relativePath: key,
                    changeKind: .added,
                    sizeBytes: c.size,
                    isSymlink: c.isSymlink,
                    isExecutable: c.isExec,
                    containerSHA256: c.sha256,
                    hostSHA256: nil
                ))
            case (.none, .some(let h)):
                entries.append(SandboxDiffEntry(
                    relativePath: key,
                    changeKind: .deleted,
                    sizeBytes: h.size,
                    isSymlink: h.isSymlink,
                    isExecutable: h.isExec,
                    containerSHA256: nil,
                    hostSHA256: h.sha256
                ))
            case (.some(let c), .some(let h)):
                let same = (c.isSymlink == h.isSymlink) && (c.sha256 != nil && c.sha256 == h.sha256)
                entries.append(SandboxDiffEntry(
                    relativePath: key,
                    changeKind: same ? .unchanged : .modified,
                    sizeBytes: c.size,
                    isSymlink: c.isSymlink,
                    isExecutable: c.isExec,
                    containerSHA256: c.sha256,
                    hostSHA256: h.sha256
                ))
            case (.none, .none):
                break
            }
        }

        return .success(SandboxDirectoryDiffReport(
            sandboxName: cleanName,
            containerPath: cleanContainer,
            hostBaselinePath: baseline,
            entries: entries
        ))
    }
}
