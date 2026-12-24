//
//  ProcessProvider.swift
//  limen
//
//  Cross-platform implementation of process monitoring using libproc on macOS
//  and /proc on Linux, with metadata caching and real delta CPU% calculation.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

#if os(macOS)
// Constants not exposed directly in Swift
private let PROC_PIDPATHINFO_MAXSIZE: Int = 4096
#endif

private struct ProcCacheKey: Hashable {
    let pid: Int32
    let startToken: UInt64
}

private struct StaticProcMeta {
    let name: String
    let path: String?
    let command: String?
}

private struct CpuSample {
    let cpuNanoseconds: UInt64
    let uptimeSeconds: TimeInterval
}

/// Cross-platform implementation of ProcessProviding
public final class ProcessProvider: ProcessProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var userCache: [UInt32: String] = [:]
    private var staticMetaCache: [ProcCacheKey: StaticProcMeta] = [:]
    private var cpuSampleCache: [ProcCacheKey: CpuSample] = [:]
    private let totalMemory: UInt64
    #if os(macOS)
    private let machTimebaseNumer: UInt64
    private let machTimebaseDenom: UInt64
    #elseif os(Linux)
    private let clockTicksPerSecond: UInt64
    private let pageSizeBytes: UInt64
    private let bootTimeSeconds: TimeInterval
    #endif

    public init() {
        self.totalMemory = Self.getPhysicalMemory()
        #if os(macOS)
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        self.machTimebaseNumer = info.numer == 0 ? 1 : UInt64(info.numer)
        self.machTimebaseDenom = info.denom == 0 ? 1 : UInt64(info.denom)
        #elseif os(Linux)
        let ticks = sysconf(Int32(_SC_CLK_TCK))
        self.clockTicksPerSecond = ticks > 0 ? UInt64(ticks) : 100
        let pageSize = sysconf(Int32(_SC_PAGESIZE))
        self.pageSizeBytes = pageSize > 0 ? UInt64(pageSize) : 4096
        self.bootTimeSeconds = Self.readLinuxBootTime()
        #endif
    }

    // MARK: - ProcessProviding

    public func listProcesses() async throws -> [Process] {
        try await Task.detached(priority: .userInitiated) {
            try self.fetchAllProcesses()
        }.value
    }

    public func getProcess(pid: Int32) async throws -> Process? {
        try await Task.detached(priority: .userInitiated) {
            try self.fetchProcess(pid: pid)
        }.value
    }

    public func getChildren(of pid: Int32) async throws -> [Process] {
        let allProcesses = try await listProcesses()
        return allProcesses.filter { $0.parentId == pid }
    }

    public func searchProcesses(matching query: String) async throws -> [Process] {
        let allProcesses = try await listProcesses()
        let lowercaseQuery = query.lowercased()
        return allProcesses.filter {
            $0.name.lowercased().contains(lowercaseQuery) ||
            ($0.command?.lowercased().contains(lowercaseQuery) ?? false)
        }
    }

    public func getProcessTree() async throws -> [ProcessTreeNode] {
        let allProcesses = try await listProcesses()
        return buildProcessTree(from: allProcesses)
    }

    /// Wait up to `timeoutMs` for a PID to exit after receiving a termination signal.
    /// When `expectedStartTime` is provided, a PID reused by a different process counts as exited.
    public func waitForExit(pid: Int32, timeoutMs: Int = 800, expectedStartTime: Date? = nil) async -> Bool {
        guard pid > 1 else { return false }
        let stepNs: UInt64 = 25_000_000  // 25ms
        let maxSteps = max(1, (timeoutMs + 24) / 25)
        for _ in 0..<maxSteps {
            if hasProcessExited(pid: pid, expectedStartTime: expectedStartTime) {
                return true
            }
            try? await Task.sleep(nanoseconds: stepNs)
        }
        return hasProcessExited(pid: pid, expectedStartTime: expectedStartTime)
    }

    private func hasProcessExited(pid: Int32, expectedStartTime: Date?) -> Bool {
        if kill(pid, 0) != 0 && errno == ESRCH {
            return true
        }
        guard let proc = try? fetchProcess(pid: pid) else {
            return kill(pid, 0) != 0 && errno == ESRCH
        }
        if proc.status == .zombie {
            return true
        }
        if let expected = expectedStartTime, let actual = proc.startTime,
           abs(actual.timeIntervalSince(expected)) > 1.0 {
            return true
        }
        return false
    }

    // MARK: - Process Control (Kill)

    public func terminateProcess(pid: Int32, force: Bool = false) async -> KillResult {
        let validation = await validateKill(pid: pid, force: force)

        switch validation {
        case .blocked, .requiresConfirmation, .accessDenied, .processNotFound, .failed:
            return validation
        case .success:
            break
        }

        return await performKill(pid: pid, signal: SIGTERM)
    }

    public func forceQuitProcess(pid: Int32) async -> KillResult {
        let validation = await validateKill(pid: pid, force: true)

        switch validation {
        case .blocked, .requiresConfirmation, .accessDenied, .processNotFound, .failed:
            return validation
        case .success:
            break
        }

        return await performKill(pid: pid, signal: SIGKILL)
    }

    public func validateKill(pid: Int32, force: Bool = false) async -> KillResult {
        guard let process = try? await getProcess(pid: pid) else {
            return .processNotFound
        }

        if kill(pid, 0) != 0 {
            let err = errno
            if err == EPERM {
                return .accessDenied
            } else if err == ESRCH {
                return .processNotFound
            }
        }

        return ProcessSafety.validateKill(
            name: process.name,
            pid: pid,
            userId: process.userId,
            force: force
        )
    }

    /// Execute a confirmed kill - only call after confirmation received
    public func executeConfirmedKill(pid: Int32, signal: Int32 = SIGTERM) async -> KillResult {
        await executeConfirmedKill(pid: pid, signal: signal, expectedStartTime: nil)
    }

    /// Execute a confirmed kill verifying `(pid, expectedStartTime)` when available to
    /// prevent signaling a recycled PID (TOCTOU protection).
    public func executeConfirmedKill(pid: Int32, signal: Int32, expectedStartTime: Date?) async -> KillResult {
        if let process = try? await getProcess(pid: pid) {
            if let expected = expectedStartTime, let actual = process.startTime,
               abs(actual.timeIntervalSince(expected)) > 1.0 {
                return .failed(error: "PID \(pid) exited and was reused by '\(process.name)' — aborted signal")
            }
            let level = ProcessSafety.classify(name: process.name, pid: pid, userId: process.userId)
            if level == .critical {
                return .blocked(reason: "Critical system process - kill blocked for safety")
            }
        } else if kill(pid, 0) != 0 && errno == ESRCH {
            return .processNotFound
        }

        return await performKill(pid: pid, signal: signal)
    }

    /// Send `SIGTERM` (or `SIGKILL` when `forceQuit`), verify exit within `graceTimeoutMs`,
    /// and optionally escalate from `SIGTERM` to `SIGKILL` if the process stays alive.
    public func terminateAndVerify(
        pid: Int32,
        forceQuit: Bool,
        expectedStartTime: Date? = nil,
        escalate: Bool = false,
        graceTimeoutMs: Int = 800
    ) async -> KillResult {
        let initialSignal = forceQuit ? SIGKILL : SIGTERM
        let initialResult = await executeConfirmedKill(
            pid: pid,
            signal: initialSignal,
            expectedStartTime: expectedStartTime
        )

        if case .processNotFound = initialResult {
            return .processNotFound
        }
        guard case .success = initialResult else {
            return initialResult
        }

        let waitTimeout = forceQuit ? min(graceTimeoutMs, 400) : graceTimeoutMs
        if await waitForExit(pid: pid, timeoutMs: waitTimeout, expectedStartTime: expectedStartTime) {
            return .success
        }

        if !forceQuit && escalate {
            let killRes = await executeConfirmedKill(
                pid: pid,
                signal: SIGKILL,
                expectedStartTime: expectedStartTime
            )
            if case .processNotFound = killRes {
                return .success
            }
            guard case .success = killRes else {
                return killRes
            }
            let exited = await waitForExit(pid: pid, timeoutMs: 400, expectedStartTime: expectedStartTime)
            return exited ? .success : .failed(error: "Process \(pid) did not exit after SIGKILL")
        }

        let sigLabel = forceQuit ? "SIGKILL" : "SIGTERM"
        return .failed(error: "Process \(pid) is still running after \(sigLabel) (pass --force or --escalate)")
    }

    private func performKill(pid: Int32, signal: Int32) async -> KillResult {
        guard pid > 1 else {
            return .blocked(reason: "Cannot kill system process with PID \(pid)")
        }

        let result = kill(pid, signal)

        if result == 0 {
            return .success
        } else {
            let err = errno
            switch err {
            case EPERM:
                return .accessDenied
            case ESRCH:
                return .processNotFound
            default:
                return .failed(error: String(cString: strerror(err)))
            }
        }
    }

    // MARK: - Shared Cache Helpers

    private func cachedMeta(for key: ProcCacheKey) -> StaticProcMeta? {
        lock.lock()
        defer { lock.unlock() }
        return staticMetaCache[key]
    }

    private func storeMeta(_ meta: StaticProcMeta, for key: ProcCacheKey) {
        lock.lock()
        staticMetaCache[key] = meta
        lock.unlock()
    }

    private func computeCpuPercent(
        for key: ProcCacheKey,
        totalCpuNanoseconds: UInt64,
        uptimeNow: TimeInterval,
        startTime: Date?
    ) -> Double {
        let previous: CpuSample?
        lock.lock()
        previous = cpuSampleCache[key]
        cpuSampleCache[key] = CpuSample(cpuNanoseconds: totalCpuNanoseconds, uptimeSeconds: uptimeNow)
        lock.unlock()

        if let prev = previous {
            let deltaWall = uptimeNow - prev.uptimeSeconds
            if deltaWall >= 0.005 && deltaWall <= 30.0 && totalCpuNanoseconds >= prev.cpuNanoseconds {
                let deltaCpuSec = Double(totalCpuNanoseconds - prev.cpuNanoseconds) / 1_000_000_000.0
                return max(0, (deltaCpuSec / deltaWall) * 100.0)
            }
        }

        // Cold-start fallback: lifetime average CPU% since process start.
        let totalCpuSec = Double(totalCpuNanoseconds) / 1_000_000_000.0
        if let start = startTime {
            let ageSec = max(Date().timeIntervalSince(start), 0.1)
            return max(0, (totalCpuSec / ageSec) * 100.0)
        }
        return 0
    }

    private func pruneCaches(keeping activeKeys: Set<ProcCacheKey>) {
        lock.lock()
        staticMetaCache = staticMetaCache.filter { activeKeys.contains($0.key) }
        cpuSampleCache = cpuSampleCache.filter { activeKeys.contains($0.key) }
        lock.unlock()
    }

    private func getUsername(uid: UInt32) -> String {
        lock.lock()
        if let cached = userCache[uid] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        var pwd = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var bufSize = max(Int(sysconf(Int32(_SC_GETPW_R_SIZE_MAX))), 1024)
        var resolvedName: String?
        while bufSize <= 65536 {
            var buffer = [CChar](repeating: 0, count: bufSize)
            let rc = getpwuid_r(uid, &pwd, &buffer, buffer.count, &result)
            if rc == 0, let res = result {
                resolvedName = String(cString: res.pointee.pw_name)
                break
            } else if rc == ERANGE {
                bufSize *= 2
            } else {
                break
            }
        }
        let username = resolvedName ?? "\(uid)"

        lock.lock()
        userCache[uid] = username
        lock.unlock()
        return username
    }

    // MARK: - macOS Implementation (libproc)

    #if os(macOS)
    private func fetchAllProcesses() throws -> [Process] {
        var bytesNeeded = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard bytesNeeded > 0 else {
            return []
        }

        let estimatedCount = max(Int(bytesNeeded) / MemoryLayout<Int32>.size + 32, 64)
        var pids = [Int32](repeating: 0, count: estimatedCount)
        let bufferBytes = Int32(pids.count * MemoryLayout<Int32>.size)

        bytesNeeded = pids.withUnsafeMutableBufferPointer { buffer in
            proc_listpids(UInt32(PROC_ALL_PIDS), 0, buffer.baseAddress, bufferBytes)
        }

        let count = Int(bytesNeeded) / MemoryLayout<Int32>.size
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        let nowDate = Date()

        // Snapshot caches once under lock to avoid ~2,000 lock/unlock calls per scan.
        lock.lock()
        let prevMeta = staticMetaCache
        let prevCpu = cpuSampleCache
        var localUsers = userCache
        lock.unlock()

        var nextMeta: [ProcCacheKey: StaticProcMeta] = [:]
        var nextCpu: [ProcCacheKey: CpuSample] = [:]
        var processes: [Process] = []
        nextMeta.reserveCapacity(count)
        nextCpu.reserveCapacity(count)
        processes.reserveCapacity(count)

        let taskAllSize = Int32(MemoryLayout<proc_taskallinfo>.size)
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        let invTotalMemory = totalMemory > 0 ? (100.0 / Double(totalMemory)) : 0

        for i in 0..<count {
            let pid = pids[i]
            guard pid > 0 else { continue }

            // Single PROC_PIDTASKALLINFO syscall returns both proc_bsdinfo and proc_taskinfo.
            var allInfo = proc_taskallinfo()
            let gotAll = proc_pidinfo(pid, PROC_PIDTASKALLINFO, 0, &allInfo, taskAllSize) == taskAllSize
            let bsdInfo: proc_bsdinfo
            let hasTask: Bool
            if gotAll {
                bsdInfo = allInfo.pbsd
                hasTask = true
            } else {
                var fallbackBsd = proc_bsdinfo()
                guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &fallbackBsd, bsdSize) == bsdSize else {
                    continue
                }
                bsdInfo = fallbackBsd
                hasTask = false
            }

            let key = ProcCacheKey(pid: pid, startToken: UInt64(bsdInfo.pbi_start_tvsec))
            let meta: StaticProcMeta
            if let cached = prevMeta[key] {
                meta = cached
            } else {
                meta = StaticProcMeta(
                    name: getProcessName(pid: pid, bsdInfo: bsdInfo),
                    path: getProcessPath(pid: pid),
                    command: getProcessCommand(pid: pid)
                )
            }
            nextMeta[key] = meta

            let memoryBytes: UInt64
            let threadCount: Int32
            let totalCpuNs: UInt64
            if hasTask {
                let taskInfo = allInfo.ptinfo
                memoryBytes = taskInfo.pti_resident_size
                threadCount = Int32(taskInfo.pti_threadnum)
                let totalTicks = taskInfo.pti_total_user &+ taskInfo.pti_total_system
                totalCpuNs = (totalTicks / machTimebaseDenom) * machTimebaseNumer
                    + ((totalTicks % machTimebaseDenom) * machTimebaseNumer) / machTimebaseDenom
            } else {
                memoryBytes = 0
                threadCount = 0
                totalCpuNs = 0
            }

            let startTime = Date(timeIntervalSince1970: TimeInterval(bsdInfo.pbi_start_tvsec))
            let cpuUsage: Double
            if let prev = prevCpu[key] {
                let deltaWall = uptimeNow - prev.uptimeSeconds
                if deltaWall >= 0.005 && deltaWall <= 30.0 && totalCpuNs >= prev.cpuNanoseconds {
                    let deltaCpuSec = Double(totalCpuNs - prev.cpuNanoseconds) / 1_000_000_000.0
                    cpuUsage = max(0, (deltaCpuSec / deltaWall) * 100.0)
                } else {
                    let ageSec = max(nowDate.timeIntervalSince(startTime), 0.1)
                    cpuUsage = max(0, (Double(totalCpuNs) / 1_000_000_000.0 / ageSec) * 100.0)
                }
            } else {
                let ageSec = max(nowDate.timeIntervalSince(startTime), 0.1)
                cpuUsage = max(0, (Double(totalCpuNs) / 1_000_000_000.0 / ageSec) * 100.0)
            }
            nextCpu[key] = CpuSample(cpuNanoseconds: totalCpuNs, uptimeSeconds: uptimeNow)

            let uid = bsdInfo.pbi_uid
            let username: String
            if let cachedUser = localUsers[uid] {
                username = cachedUser
            } else {
                let resolved = getUsername(uid: uid)
                localUsers[uid] = resolved
                username = resolved
            }

            processes.append(Process(
                id: pid,
                parentId: Int32(bsdInfo.pbi_ppid),
                name: meta.name,
                path: meta.path,
                user: username,
                userId: uid,
                groupId: bsdInfo.pbi_gid,
                status: mapProcessStatus(bsdInfo.pbi_status),
                cpuUsage: cpuUsage,
                memoryBytes: memoryBytes,
                memoryPercent: Double(memoryBytes) * invTotalMemory,
                threadCount: threadCount,
                startTime: startTime,
                command: meta.command
            ))
        }

        lock.lock()
        staticMetaCache = nextMeta
        cpuSampleCache = nextCpu
        lock.unlock()

        return processes.sorted { $0.cpuUsage > $1.cpuUsage }
    }

    private func fetchProcess(pid: Int32) throws -> Process? {
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        return try fetchProcessWithKey(pid: pid, uptimeNow: uptimeNow)?.process
    }

    private func fetchProcessWithKey(pid: Int32, uptimeNow: TimeInterval) throws -> (process: Process, key: ProcCacheKey)? {
        var allInfo = proc_taskallinfo()
        let taskAllSize = Int32(MemoryLayout<proc_taskallinfo>.size)
        let gotAll = proc_pidinfo(pid, PROC_PIDTASKALLINFO, 0, &allInfo, taskAllSize) == taskAllSize

        let info: proc_bsdinfo
        let hasTask: Bool
        if gotAll {
            info = allInfo.pbsd
            hasTask = true
        } else {
            var fallback = proc_bsdinfo()
            let infoSize = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &fallback, infoSize) == infoSize else {
                return nil
            }
            info = fallback
            hasTask = false
        }

        let key = ProcCacheKey(pid: pid, startToken: UInt64(info.pbi_start_tvsec))
        let meta: StaticProcMeta
        if let cached = cachedMeta(for: key) {
            meta = cached
        } else {
            let resolved = StaticProcMeta(
                name: getProcessName(pid: pid, bsdInfo: info),
                path: getProcessPath(pid: pid),
                command: getProcessCommand(pid: pid)
            )
            storeMeta(resolved, for: key)
            meta = resolved
        }

        let memoryBytes: UInt64
        let threadCount: Int32
        let totalCpuNs: UInt64

        if hasTask {
            let taskInfo = allInfo.ptinfo
            memoryBytes = taskInfo.pti_resident_size
            threadCount = Int32(taskInfo.pti_threadnum)
            let totalTicks = taskInfo.pti_total_user &+ taskInfo.pti_total_system
            totalCpuNs = (totalTicks / machTimebaseDenom) * machTimebaseNumer
                + ((totalTicks % machTimebaseDenom) * machTimebaseNumer) / machTimebaseDenom
        } else {
            memoryBytes = 0
            threadCount = 0
            totalCpuNs = 0
        }

        let startTime = Date(timeIntervalSince1970: TimeInterval(info.pbi_start_tvsec))
        let cpuUsage = computeCpuPercent(
            for: key,
            totalCpuNanoseconds: totalCpuNs,
            uptimeNow: uptimeNow,
            startTime: startTime
        )
        let memoryPercent = totalMemory > 0 ? (Double(memoryBytes) / Double(totalMemory)) * 100.0 : 0
        let username = getUsername(uid: info.pbi_uid)
        let status = mapProcessStatus(info.pbi_status)

        let process = Process(
            id: pid,
            parentId: Int32(info.pbi_ppid),
            name: meta.name,
            path: meta.path,
            user: username,
            userId: info.pbi_uid,
            groupId: info.pbi_gid,
            status: status,
            cpuUsage: cpuUsage,
            memoryBytes: memoryBytes,
            memoryPercent: memoryPercent,
            threadCount: threadCount,
            startTime: startTime,
            command: meta.command
        )
        return (process, key)
    }

    private func getProcessName(pid: Int32, bsdInfo: proc_bsdinfo) -> String {
        var nameBuffer = [CChar](repeating: 0, count: Int(MAXCOMLEN) + 1)
        let nameLength = proc_name(pid, &nameBuffer, UInt32(nameBuffer.count))
        if nameLength > 0 {
            return String(cString: nameBuffer)
        }
        return withUnsafePointer(to: bsdInfo.pbi_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) { charPtr in
                String(cString: charPtr)
            }
        }
    }

    private func getProcessPath(pid: Int32) -> String? {
        var pathBuffer = [CChar](repeating: 0, count: Int(PROC_PIDPATHINFO_MAXSIZE))
        let pathLength = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
        guard pathLength > 0 else { return nil }
        return String(cString: pathBuffer)
    }

    private func getProcessCommand(pid: Int32) -> String? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: Int = 0

        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return nil
        }

        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return nil
        }

        let argc: Int32 = buffer.withUnsafeBytes { raw in
            raw.loadUnaligned(as: Int32.self)
        }
        var offset = MemoryLayout<Int32>.size

        // Skip executable path.
        while offset < size && buffer[offset] != 0 {
            offset += 1
        }
        // Skip padding NUL bytes.
        while offset < size && buffer[offset] == 0 {
            offset += 1
        }

        // Decode UTF-8 argument slices cleanly up to argc (or first empty string).
        let maxArgs = max(0, min(Int(argc), 64))
        var args: [String] = []
        args.reserveCapacity(maxArgs)

        while offset < size && args.count < maxArgs {
            let start = offset
            while offset < size && buffer[offset] != 0 {
                offset += 1
            }
            if offset > start {
                args.append(String(decoding: buffer[start..<offset], as: UTF8.self))
            } else {
                break
            }
            offset += 1
        }

        return args.isEmpty ? nil : args.joined(separator: " ")
    }

    private func mapProcessStatus(_ status: UInt32) -> Process.ProcessStatus {
        switch status {
        case UInt32(SIDL): return .idle
        case UInt32(SRUN): return .running
        case UInt32(SSLEEP): return .sleeping
        case UInt32(SSTOP): return .stopped
        case UInt32(SZOMB): return .zombie
        default: return .unknown
        }
    }

    private static func getPhysicalMemory() -> UInt64 {
        var size = MemoryLayout<UInt64>.size
        var memory: UInt64 = 0
        sysctlbyname("hw.memsize", &memory, &size, nil, 0)
        return memory
    }
    #endif

    // MARK: - Linux Implementation (/proc)

    #if os(Linux)
    private func fetchAllProcesses() throws -> [Process] {
        guard let dir = opendir("/proc") else { return [] }
        defer { closedir(dir) }

        let uptimeNow = ProcessInfo.processInfo.systemUptime
        var processes: [Process] = []
        var activeKeys: Set<ProcCacheKey> = []

        while let entry = readdir(dir) {
            let name = withUnsafePointer(to: entry.pointee.d_name) { ptr -> String in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(NAME_MAX) + 1) {
                    String(cString: $0)
                }
            }
            guard let pid = Int32(name), pid > 0 else { continue }
            if let (process, key) = try? fetchProcessWithKey(pid: pid, uptimeNow: uptimeNow) {
                processes.append(process)
                activeKeys.insert(key)
            }
        }

        pruneCaches(keeping: activeKeys)
        return processes.sorted { $0.cpuUsage > $1.cpuUsage }
    }

    private func fetchProcess(pid: Int32) throws -> Process? {
        let uptimeNow = ProcessInfo.processInfo.systemUptime
        return try fetchProcessWithKey(pid: pid, uptimeNow: uptimeNow)?.process
    }

    private func fetchProcessWithKey(pid: Int32, uptimeNow: TimeInterval) throws -> (process: Process, key: ProcCacheKey)? {
        let procDir = "/proc/\(pid)"
        guard let statContent = try? String(contentsOfFile: "\(procDir)/stat", encoding: .utf8),
              let openParen = statContent.firstIndex(of: "("),
              let closeParen = statContent.lastIndex(of: ")"),
              openParen < closeParen else {
            return nil
        }

        let comm = String(statContent[statContent.index(after: openParen)..<closeParen])
        let afterParen = statContent[statContent.index(after: closeParen)...]
        let fields = afterParen.split(separator: " ", omittingEmptySubsequences: true)
        guard fields.count >= 22 else { return nil }

        let stateChar = fields[0]
        let ppid = Int32(fields[1]) ?? 0
        let utimeTicks = UInt64(fields[11]) ?? 0
        let stimeTicks = UInt64(fields[12]) ?? 0
        let numThreads = Int32(fields[17]) ?? 0
        let startTimeTicks = UInt64(fields[19]) ?? 0
        let rssPages = UInt64(max(0, Int64(fields[21]) ?? 0))

        var st = stat()
        guard stat(procDir, &st) == 0 else { return nil }
        let uid = st.st_uid
        let gid = st.st_gid

        let key = ProcCacheKey(pid: pid, startToken: startTimeTicks)
        let meta: StaticProcMeta
        if let cached = cachedMeta(for: key) {
            meta = cached
        } else {
            let exePath = readLinuxSymlink("\(procDir)/exe")
            let cmdline = readLinuxCmdline("\(procDir)/cmdline")
            let resolved = StaticProcMeta(name: comm, path: exePath, command: cmdline)
            storeMeta(resolved, for: key)
            meta = resolved
        }

        let totalTicks = utimeTicks &+ stimeTicks
        let totalCpuNs = (totalTicks / clockTicksPerSecond) * 1_000_000_000
            + ((totalTicks % clockTicksPerSecond) * 1_000_000_000) / clockTicksPerSecond

        let startTime: Date?
        if bootTimeSeconds > 0 {
            let startSec = bootTimeSeconds + (Double(startTimeTicks) / Double(clockTicksPerSecond))
            startTime = Date(timeIntervalSince1970: startSec)
        } else {
            startTime = nil
        }

        let cpuUsage = computeCpuPercent(
            for: key,
            totalCpuNanoseconds: totalCpuNs,
            uptimeNow: uptimeNow,
            startTime: startTime
        )
        let memoryBytes = rssPages &* pageSizeBytes
        let memoryPercent = totalMemory > 0 ? (Double(memoryBytes) / Double(totalMemory)) * 100.0 : 0
        let username = getUsername(uid: uid)
        let status = mapLinuxProcessStatus(stateChar)

        let process = Process(
            id: pid,
            parentId: ppid,
            name: meta.name,
            path: meta.path,
            user: username,
            userId: uid,
            groupId: gid,
            status: status,
            cpuUsage: cpuUsage,
            memoryBytes: memoryBytes,
            memoryPercent: memoryPercent,
            threadCount: numThreads,
            startTime: startTime,
            command: meta.command
        )
        return (process, key)
    }

    private func readLinuxSymlink(_ path: String) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        let len = readlink(path, &buf, buf.count - 1)
        guard len > 0 else { return nil }
        buf[len] = 0
        return String(cString: buf)
    }

    private func readLinuxCmdline(_ path: String) -> String? {
        guard let data = FileManager.default.contents(atPath: path), !data.isEmpty else {
            return nil
        }
        let parts = data.split(separator: 0).map { String(decoding: $0, as: UTF8.self) }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    private func mapLinuxProcessStatus(_ state: Substring) -> Process.ProcessStatus {
        switch state.first {
        case "R": return .running
        case "S", "D": return .sleeping
        case "I": return .idle
        case "T", "t": return .stopped
        case "Z": return .zombie
        default: return .unknown
        }
    }

    private static func getPhysicalMemory() -> UInt64 {
        guard let content = try? String(contentsOfFile: "/proc/meminfo", encoding: .utf8) else {
            return 0
        }
        for line in content.split(separator: "\n") {
            if line.hasPrefix("MemTotal:") {
                let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
                if parts.count >= 2, let kb = UInt64(parts[1]) {
                    return kb * 1024
                }
            }
        }
        return 0
    }

    private static func readLinuxBootTime() -> TimeInterval {
        guard let content = try? String(contentsOfFile: "/proc/stat", encoding: .utf8) else {
            return 0
        }
        for line in content.split(separator: "\n") {
            if line.hasPrefix("btime ") {
                let parts = line.split(separator: " ")
                if parts.count >= 2, let btime = TimeInterval(parts[1]) {
                    return btime
                }
            }
        }
        return 0
    }
    #endif

    // MARK: - Process Tree

    private func buildProcessTree(from processes: [Process]) -> [ProcessTreeNode] {
        var processMap: [Int32: Process] = [:]
        var childrenMap: [Int32: [Int32]] = [:]

        for process in processes {
            processMap[process.id] = process
            childrenMap[process.parentId, default: []].append(process.id)
        }

        func buildNode(pid: Int32) -> ProcessTreeNode? {
            guard let process = processMap[pid] else { return nil }
            let childPids = childrenMap[pid] ?? []
            let childNodes = childPids.compactMap { buildNode(pid: $0) }
            return ProcessTreeNode(process: process, children: childNodes)
        }

        let rootPids = processes.filter { process in
            process.parentId == 0 ||
            process.parentId == 1 ||
            processMap[process.parentId] == nil
        }.map { $0.id }

        return rootPids.compactMap { buildNode(pid: $0) }
    }
}
