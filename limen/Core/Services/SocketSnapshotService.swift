//
//  SocketSnapshotService.swift
//  limen
//
//  Unified, TTL-cached socket snapshot engine.
//  Uses `lsof -F pufcnPtT` on macOS and zero-subprocess `/proc/net` on Linux.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Complete socket and port snapshot derived from a single system scan.
public struct SocketSnapshot: Sendable {
    public let timestamp: Date
    public let connections: [NetworkConnection]
    public let allPorts: [Port]
    public let listeningPorts: [Port]

    public init(
        timestamp: Date = Date(),
        connections: [NetworkConnection],
        allPorts: [Port],
        listeningPorts: [Port]
    ) {
        self.timestamp = timestamp
        self.connections = connections
        self.allPorts = allPorts
        self.listeningPorts = listeningPorts
    }
}

/// Internal parsed socket record preserving UID metadata from lsof / procfs.
struct SocketRecord: Sendable {
    let connection: NetworkConnection
    let userId: UInt32?
}

/// Thread-safe, short-TTL single-flight cached socket scanner shared across providers.
public final class SocketSnapshotService: @unchecked Sendable {
    public static let shared = SocketSnapshotService()

    private let lock = NSLock()
    private let ttl: TimeInterval
    private let customScanner: (@Sendable () throws -> [SocketRecord])?
    private var cachedSnapshot: SocketSnapshot?
    private var generation: UInt64 = 0
    private var inFlight: (generation: UInt64, task: Task<SocketSnapshot, Error>)?

    public init(ttl: TimeInterval = 0.30) {
        self.ttl = ttl
        self.customScanner = nil
    }

    init(ttl: TimeInterval = 0.30, customScanner: (@Sendable () throws -> [SocketRecord])?) {
        self.ttl = ttl
        self.customScanner = customScanner
    }

    /// Clear the cached snapshot and drop any in-flight scan so the next call refreshes.
    public func invalidate() {
        lock.lock()
        generation &+= 1
        cachedSnapshot = nil
        inFlight = nil
        lock.unlock()
    }

    /// Return a socket snapshot synchronously, reusing the cached value if within TTL.
    public func snapshot(forceRefresh: Bool = false) throws -> SocketSnapshot {
        if !forceRefresh, let cached = readValidCache() {
            return cached
        }

        let gen = currentGeneration(bumpIfForce: forceRefresh)
        let fresh = try captureFreshSnapshot()
        finishSnapshotTask(generation: gen, snapshot: fresh)
        return fresh
    }

    /// Return a socket snapshot asynchronously with single-flight coalescing so concurrent
    /// cold-cache callers share a single underlying scan.
    public func snapshotAsync(forceRefresh: Bool = false) async throws -> SocketSnapshot {
        switch acquireSnapshotTask(forceRefresh: forceRefresh) {
        case .cached(let snapshot):
            return snapshot
        case .existing(let task):
            return try await task.value
        case .created(let gen, let task):
            do {
                let fresh = try await task.value
                finishSnapshotTask(generation: gen, snapshot: fresh)
                return fresh
            } catch {
                failSnapshotTask(generation: gen)
                throw error
            }
        }
    }

    private enum SnapshotAcquisition {
        case cached(SocketSnapshot)
        case existing(Task<SocketSnapshot, Error>)
        case created(generation: UInt64, task: Task<SocketSnapshot, Error>)
    }

    private func readValidCache() -> SocketSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        guard let cached = cachedSnapshot else { return nil }
        if Date().timeIntervalSince(cached.timestamp) <= ttl {
            return cached
        }
        return nil
    }

    private func currentGeneration(bumpIfForce: Bool) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        if bumpIfForce {
            generation &+= 1
            inFlight = nil
        }
        return generation
    }

    private func acquireSnapshotTask(forceRefresh: Bool) -> SnapshotAcquisition {
        lock.lock()
        defer { lock.unlock() }

        if !forceRefresh {
            if let cached = cachedSnapshot, Date().timeIntervalSince(cached.timestamp) <= ttl {
                return .cached(cached)
            }
            if let active = inFlight, active.generation == generation {
                return .existing(active.task)
            }
        } else {
            generation &+= 1
            inFlight = nil
        }

        let gen = generation
        let task = Task.detached(priority: .userInitiated) {
            try self.captureFreshSnapshot()
        }
        inFlight = (gen, task)
        return .created(generation: gen, task: task)
    }

    private func finishSnapshotTask(generation gen: UInt64, snapshot: SocketSnapshot) {
        lock.lock()
        defer { lock.unlock() }
        guard generation == gen else { return }
        cachedSnapshot = snapshot
        if inFlight?.generation == gen {
            inFlight = nil
        }
    }

    private func failSnapshotTask(generation gen: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        if inFlight?.generation == gen {
            inFlight = nil
        }
    }

    private func captureFreshSnapshot() throws -> SocketSnapshot {
        let records: [SocketRecord]
        if let customScanner {
            records = try customScanner()
        } else {
            #if os(macOS)
            let native = fetchUsingDarwinLibproc()
            if !native.isEmpty {
                records = native
            } else {
                records = (try? fetchUsingLsof(path: "/usr/sbin/lsof")) ?? []
            }
            #elseif os(Linux)
            if FileManager.default.fileExists(atPath: "/proc/net/tcp") {
                records = fetchUsingLinuxProcfs()
            } else {
                records = (try? fetchUsingLsof(path: "/usr/bin/lsof")) ?? []
            }
            #else
            records = []
            #endif
        }

        let connections = records.map(\.connection)
        let aggregated = Self.aggregatePorts(from: records)
        return SocketSnapshot(
            timestamp: Date(),
            connections: connections,
            allPorts: aggregated.allPorts,
            listeningPorts: aggregated.listeningPorts
        )
    }

    // MARK: - lsof -F Field Output Parser (macOS + Cross-Platform Tests)

    private func fetchUsingLsof(path: String) throws -> [SocketRecord] {
        let result = try SubprocessRunner.run(
            executable: path,
            arguments: ["-i", "-n", "-P", "+c", "0", "-F", "pufcnPtT"]
        )
        // lsof returns exit code 1 when no matching network files exist.
        guard result.exitCode == 0 || !result.output.isEmpty else {
            return []
        }
        return Self.parseLsofFieldRecords(result.output)
    }

    /// Parse `lsof -i -n -P +c 0 -F pufcnPtT` machine-readable output into connections.
    public static func parseLsofFieldOutput(_ output: String) -> [NetworkConnection] {
        parseLsofFieldRecords(output).map(\.connection)
    }

    static func parseLsofFieldRecords(_ output: String) -> [SocketRecord] {
        var records: [SocketRecord] = []

        var currentPid: Int32?
        var currentCommand: String?
        var currentUid: UInt32?

        var hasOpenFD = false
        var fdType: Substring?
        var fdProto: Substring?
        var fdName: Substring?
        var fdState: NetworkConnection.ConnectionState?

        func flushFD() {
            defer {
                hasOpenFD = false
                fdType = nil
                fdProto = nil
                fdName = nil
                fdState = nil
            }

            guard hasOpenFD, let nameSub = fdName, !nameSub.isEmpty else { return }

            let protoStr = fdProto.map { $0.uppercased() } ?? ""
            let isIPv6 = (fdType?.contains("6") ?? false) || nameSub.contains("[")
            let proto: NetworkConnection.NetworkProtocol
            if protoStr.contains("TCP") {
                proto = isIPv6 ? .tcp6 : .tcp
            } else if protoStr.contains("UDP") {
                proto = isIPv6 ? .udp6 : .udp
            } else {
                return
            }

            let nameStr = String(nameSub)
            let localPart: Substring
            let remotePart: Substring?
            if let arrow = nameStr.range(of: "->") {
                localPart = nameStr[..<arrow.lowerBound]
                remotePart = nameStr[arrow.upperBound...]
            } else {
                localPart = nameStr[...]
                remotePart = nil
            }

            let (localAddress, localPort) = parseEndpoint(localPart)
            let (remoteAddress, remotePort) = remotePart.map(parseEndpoint) ?? ("*", 0)

            let resolvedState: NetworkConnection.ConnectionState
            if let st = fdState {
                resolvedState = st
            } else if proto == .udp || proto == .udp6 {
                resolvedState = remotePort > 0 ? .established : .none
            } else {
                resolvedState = remotePort > 0 ? .established : .unknown
            }

            let connection = NetworkConnection(
                protocol: proto,
                localAddress: localAddress,
                localPort: localPort,
                remoteAddress: remoteAddress,
                remotePort: remotePort,
                state: resolvedState,
                pid: currentPid,
                processName: currentCommand
            )
            records.append(SocketRecord(connection: connection, userId: currentUid))
        }

        for rawLine in output.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            guard let tag = rawLine.first else { continue }
            let value = rawLine.dropFirst()

            switch tag {
            case "p":
                flushFD()
                currentPid = Int32(value)
                currentCommand = nil
                currentUid = nil
            case "c":
                currentCommand = String(value)
            case "u":
                currentUid = UInt32(value)
            case "f":
                flushFD()
                hasOpenFD = true
            case "t":
                fdType = value
            case "P":
                fdProto = value
            case "n":
                fdName = value
            case "T":
                if value.hasPrefix("ST=") {
                    fdState = parseConnectionState(value.dropFirst(3))
                }
            default:
                continue
            }
        }

        flushFD()
        return records
    }

    // MARK: - Port Aggregation

    /// Aggregate raw connections into all-port and listening-port views.
    public static func aggregatePorts(from connections: [NetworkConnection]) -> (allPorts: [Port], listeningPorts: [Port]) {
        aggregatePorts(from: connections.map { SocketRecord(connection: $0, userId: nil) })
    }

    static func aggregatePorts(from records: [SocketRecord]) -> (allPorts: [Port], listeningPorts: [Port]) {
        struct PortGroupKey: Hashable {
            let number: UInt16
            let proto: Port.PortProtocol
            let pid: Int32?
            let addressWhenUnknownPid: String?
        }

        struct ConnCountKey: Hashable {
            let localPort: UInt16
            let isUDP: Bool
            let pid: Int32?
        }

        struct ConnCountNoPidKey: Hashable {
            let localPort: UInt16
            let isUDP: Bool
        }

        var establishedByPid: [ConnCountKey: Int] = [:]
        var establishedTotal: [ConnCountNoPidKey: Int] = [:]

        for record in records {
            let conn = record.connection
            guard conn.state == .established, conn.localPort > 0 else { continue }
            let isUDP = conn.protocol == .udp || conn.protocol == .udp6
            establishedByPid[ConnCountKey(localPort: conn.localPort, isUDP: isUDP, pid: conn.pid), default: 0] += 1
            establishedTotal[ConnCountNoPidKey(localPort: conn.localPort, isUDP: isUDP), default: 0] += 1
        }

        struct PortEntry {
            var number: UInt16
            var proto: Port.PortProtocol
            var state: Port.PortState
            var address: String
            var pid: Int32?
            var processName: String?
            var userId: UInt32?
            var isUDP: Bool
        }

        var groups: [PortGroupKey: PortEntry] = [:]

        for record in records {
            let conn = record.connection
            guard conn.localPort > 0 else { continue }

            let proto = mapProtocol(conn.protocol)
            let isUDP = proto == .udp || proto == .udp6
            let candidateState = mapPortState(from: conn, isUDP: isUDP)

            let key = PortGroupKey(
                number: conn.localPort,
                proto: proto,
                pid: conn.pid,
                addressWhenUnknownPid: conn.pid == nil ? conn.localAddress : nil
            )

            if var existing = groups[key] {
                // `.listening` always wins over `.established` / `.bound`.
                if statePriority(candidateState) > statePriority(existing.state) {
                    existing.state = candidateState
                    existing.address = conn.localAddress
                }
                if existing.processName == nil { existing.processName = conn.processName }
                if existing.userId == nil { existing.userId = record.userId }
                groups[key] = existing
            } else {
                groups[key] = PortEntry(
                    number: conn.localPort,
                    proto: proto,
                    state: candidateState,
                    address: conn.localAddress,
                    pid: conn.pid,
                    processName: conn.processName,
                    userId: record.userId,
                    isUDP: isUDP
                )
            }
        }

        let allPorts: [Port] = groups.values.map { entry in
            let activeConns: Int
            if let pid = entry.pid {
                activeConns = establishedByPid[ConnCountKey(localPort: entry.number, isUDP: entry.isUDP, pid: pid)] ?? 0
            } else {
                activeConns = establishedTotal[ConnCountNoPidKey(localPort: entry.number, isUDP: entry.isUDP)] ?? 0
            }

            return Port(
                number: entry.number,
                protocol: entry.proto,
                state: entry.state,
                address: entry.address,
                pid: entry.pid,
                processName: entry.processName,
                serviceName: Port.commonServiceName(for: entry.number),
                connectionCount: activeConns,
                userId: entry.userId
            )
        }.sorted { lhs, rhs in
            if lhs.number != rhs.number { return lhs.number < rhs.number }
            if lhs.protocol.rawValue != rhs.protocol.rawValue { return lhs.protocol.rawValue < rhs.protocol.rawValue }
            let lPid = lhs.pid ?? -1
            let rPid = rhs.pid ?? -1
            if lPid != rPid { return lPid < rPid }
            return lhs.address < rhs.address
        }

        let listeningPorts = allPorts.filter { $0.state == .listening }
        return (allPorts, listeningPorts)
    }

    private static func statePriority(_ state: Port.PortState) -> Int {
        switch state {
        case .listening: return 3
        case .bound: return 2
        case .established: return 1
        case .closed: return 0
        }
    }

    private static func mapProtocol(_ proto: NetworkConnection.NetworkProtocol) -> Port.PortProtocol {
        switch proto {
        case .tcp: return .tcp
        case .udp: return .udp
        case .tcp6: return .tcp6
        case .udp6: return .udp6
        }
    }

    private static func mapPortState(from conn: NetworkConnection, isUDP: Bool) -> Port.PortState {
        if conn.state == .listen {
            return .listening
        }
        if isUDP && conn.remotePort == 0 && (conn.remoteAddress == "*" || conn.remoteAddress == "0.0.0.0" || conn.remoteAddress == "::" || conn.remoteAddress.isEmpty) {
            return .listening
        }
        if conn.state == .established {
            return .established
        }
        if conn.state == .closed {
            return .closed
        }
        return .bound
    }

    // MARK: - Endpoint & State Helpers

    static func parseEndpoint(_ raw: Substring) -> (address: String, port: UInt16) {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return ("*", 0) }

        if trimmed.hasPrefix("[") {
            if let closeBracket = trimmed.lastIndex(of: "]") {
                let addr = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket])
                let after = trimmed.index(after: closeBracket)
                if after < trimmed.endIndex && trimmed[after] == ":" {
                    let portStr = trimmed[trimmed.index(after: after)...]
                    return (addr.isEmpty ? "::" : addr, UInt16(portStr) ?? 0)
                }
                return (addr.isEmpty ? "::" : addr, 0)
            }
        }

        if let lastColon = trimmed.lastIndex(of: ":") {
            let addr = String(trimmed[..<lastColon])
            let portStr = trimmed[trimmed.index(after: lastColon)...]
            return (addr.isEmpty ? "*" : addr, UInt16(portStr) ?? 0)
        }

        return (trimmed, 0)
    }

    static func parseConnectionState(_ raw: Substring) -> NetworkConnection.ConnectionState {
        switch raw.uppercased() {
        case "ESTABLISHED": return .established
        case "LISTEN": return .listen
        case "TIME_WAIT": return .timeWait
        case "CLOSE_WAIT": return .closeWait
        case "FIN_WAIT_1", "FIN_WAIT1": return .finWait1
        case "FIN_WAIT_2", "FIN_WAIT2": return .finWait2
        case "SYN_SENT": return .synSent
        case "SYN_RECV", "SYN_RECEIVED": return .synReceived
        case "LAST_ACK": return .lastAck
        case "CLOSING": return .closing
        case "CLOSED": return .closed
        default: return .unknown
        }
    }

    // MARK: - Linux Zero-Subprocess `/proc/net` Scanner

    #if os(Linux)
    private func fetchUsingLinuxProcfs() -> [SocketRecord] {
        let inodeOwners = scanLinuxSocketInodes()

        let sources: [(path: String, proto: NetworkConnection.NetworkProtocol, isIPv6: Bool, isUDP: Bool)] = [
            ("/proc/net/tcp", .tcp, false, false),
            ("/proc/net/tcp6", .tcp6, true, false),
            ("/proc/net/udp", .udp, false, true),
            ("/proc/net/udp6", .udp6, true, true),
        ]

        var records: [SocketRecord] = []
        records.reserveCapacity(64)

        for source in sources {
            guard let contents = try? String(contentsOfFile: source.path, encoding: .utf8) else {
                continue
            }
            for line in contents.split(separator: "\n").dropFirst() {
                let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
                guard cols.count >= 10 else { continue }

                guard let (localAddr, localPort) = parseProcNetEndpoint(cols[1], isIPv6: source.isIPv6),
                      let (remoteAddr, remotePort) = parseProcNetEndpoint(cols[2], isIPv6: source.isIPv6) else {
                    continue
                }

                let stateHex = cols[3]
                let state = mapLinuxSocketState(stateHex, isUDP: source.isUDP, remotePort: remotePort)
                let uid = UInt32(cols[7])
                let inode = String(cols[9])

                let owner = inodeOwners[inode]
                let conn = NetworkConnection(
                    protocol: source.proto,
                    localAddress: localAddr,
                    localPort: localPort,
                    remoteAddress: remoteAddr,
                    remotePort: remotePort,
                    state: state,
                    pid: owner?.pid,
                    processName: owner?.name
                )
                records.append(SocketRecord(connection: conn, userId: owner?.uid ?? uid))
            }
        }

        return records
    }

    private func scanLinuxSocketInodes() -> [String: (pid: Int32, name: String, uid: UInt32?)] {
        var map: [String: (pid: Int32, name: String, uid: UInt32?)] = [:]
        guard let procDir = opendir("/proc") else { return map }
        defer { closedir(procDir) }

        var linkBuf = [CChar](repeating: 0, count: 128)

        while let entry = readdir(procDir) {
            let name = withUnsafePointer(to: entry.pointee.d_name) { ptr -> String in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(NAME_MAX) + 1) {
                    String(cString: $0)
                }
            }
            guard let pid = Int32(name), pid > 0 else { continue }

            let fdDirPath = "/proc/\(pid)/fd"
            guard let fdDir = opendir(fdDirPath) else { continue }
            defer { closedir(fdDir) }

            var procName: String?
            var procUid: UInt32?

            while let fdEntry = readdir(fdDir) {
                let fdName = withUnsafePointer(to: fdEntry.pointee.d_name) { ptr -> String in
                    ptr.withMemoryRebound(to: CChar.self, capacity: Int(NAME_MAX) + 1) {
                        String(cString: $0)
                    }
                }
                guard fdName != "." && fdName != ".." else { continue }

                let fdPath = "\(fdDirPath)/\(fdName)"
                let len = readlink(fdPath, &linkBuf, linkBuf.count - 1)
                guard len > 0 else { continue }
                linkBuf[len] = 0
                let target = String(cString: linkBuf)

                guard target.hasPrefix("socket:["), target.hasSuffix("]") else { continue }
                let inodeStart = target.index(target.startIndex, offsetBy: 8)
                let inodeEnd = target.index(before: target.endIndex)
                let inode = String(target[inodeStart..<inodeEnd])

                if procName == nil {
                    procName = readLinuxComm(pid: pid)
                    var st = stat()
                    if stat("/proc/\(pid)", &st) == 0 {
                        procUid = st.st_uid
                    }
                }

                map[inode] = (pid: pid, name: procName ?? "\(pid)", uid: procUid)
            }
        }

        return map
    }

    private func readLinuxComm(pid: Int32) -> String? {
        guard let raw = try? String(contentsOfFile: "/proc/\(pid)/comm", encoding: .utf8) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func parseProcNetEndpoint(_ token: Substring, isIPv6: Bool) -> (address: String, port: UInt16)? {
        guard let colon = token.firstIndex(of: ":") else { return nil }
        let addrHex = token[..<colon]
        let portHex = token[token.index(after: colon)...]
        guard let port = UInt16(portHex, radix: 16) else { return nil }

        if !isIPv6 {
            guard addrHex.count == 8, let raw = UInt32(addrHex, radix: 16) else { return nil }
            var addr = in_addr(s_addr: raw)
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil else { return nil }
            return (String(cString: buf), port)
        } else {
            guard addrHex.count == 32 else { return nil }
            var words = [UInt32](repeating: 0, count: 4)
            var idx = addrHex.startIndex
            for i in 0..<4 {
                let next = addrHex.index(idx, offsetBy: 8)
                guard let word = UInt32(addrHex[idx..<next], radix: 16) else { return nil }
                words[i] = word
                idx = next
            }
            var addr6 = in6_addr()
            words.withUnsafeBytes { src in
                withUnsafeMutableBytes(of: &addr6) { dst in
                    dst.copyMemory(from: src)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr6, &buf, socklen_t(buf.count)) != nil else { return nil }
            return (String(cString: buf), port)
        }
    }

    private func mapLinuxSocketState(_ hex: Substring, isUDP: Bool, remotePort: UInt16) -> NetworkConnection.ConnectionState {
        if isUDP {
            switch hex.uppercased() {
            case "01": return .established
            case "07": return remotePort > 0 ? .established : .none
            default: return .none
            }
        }
        switch hex.uppercased() {
        case "01": return .established
        case "02": return .synSent
        case "03": return .synReceived
        case "04": return .finWait1
        case "05": return .finWait2
        case "06": return .timeWait
        case "07": return .closed
        case "08": return .closeWait
        case "09": return .lastAck
        case "0A": return .listen
        case "0B": return .closing
        default: return .unknown
        }
    }
    #endif

    // MARK: - macOS Zero-Subprocess `libproc` Scanner

    #if os(macOS)
    private func fetchUsingDarwinLibproc() -> [SocketRecord] {
        let initialBytes = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard initialBytes > 0 else { return [] }

        let capacity = max(Int(initialBytes) / MemoryLayout<pid_t>.stride + 32, 64)
        var pids = [pid_t](repeating: 0, count: capacity)
        let pidBytes = proc_listpids(
            UInt32(PROC_ALL_PIDS),
            0,
            &pids,
            Int32(pids.count * MemoryLayout<pid_t>.stride)
        )
        guard pidBytes > 0 else { return [] }
        let pidCount = min(Int(pidBytes) / MemoryLayout<pid_t>.stride, pids.count)

        var records: [SocketRecord] = []
        records.reserveCapacity(128)
        let fdStride = MemoryLayout<proc_fdinfo>.stride
        let socketInfoSize = Int32(MemoryLayout<socket_fdinfo>.stride)

        // Reuse a single FD scratch buffer across all PIDs to avoid ~600 probe syscalls and heap allocations.
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: 256)
        var seenHandles: Set<UInt64> = []
        seenHandles.reserveCapacity(32)

        for i in 0..<pidCount {
            let pid = pids[i]
            guard pid > 0 else { continue }

            var returnedBytes = fds.withUnsafeMutableBytes { buf in
                proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf.baseAddress, Int32(buf.count))
            }
            if returnedBytes == Int32(fds.count * fdStride) {
                let neededBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
                if neededBytes > returnedBytes {
                    let newCap = Int(neededBytes) / fdStride + 32
                    fds = [proc_fdinfo](repeating: proc_fdinfo(), count: newCap)
                    returnedBytes = fds.withUnsafeMutableBytes { buf in
                        proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf.baseAddress, Int32(buf.count))
                    }
                }
            }
            guard returnedBytes >= Int32(fdStride) else { continue }

            let fdCount = min(Int(returnedBytes) / fdStride, fds.count)
            seenHandles.removeAll(keepingCapacity: true)
            var resolvedMeta: (name: String?, uid: UInt32?)?

            for f in 0..<fdCount {
                let fd = fds[f]
                guard fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) else { continue }

                var si = socket_fdinfo()
                let readBytes = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, socketInfoSize)
                guard readBytes == socketInfoSize else { continue }

                let handle = si.psi.soi_so
                if handle != 0 && !seenHandles.insert(handle).inserted {
                    continue
                }

                let kind = si.psi.soi_kind
                let ini: in_sockinfo
                let isUDP: Bool
                let state: NetworkConnection.ConnectionState

                if kind == Int32(SOCKINFO_TCP) {
                    let tcp = si.psi.soi_proto.pri_tcp
                    ini = tcp.tcpsi_ini
                    isUDP = false
                    state = mapDarwinTCPState(tcp.tcpsi_state)
                } else if kind == Int32(SOCKINFO_IN),
                          si.psi.soi_protocol == IPPROTO_UDP || si.psi.soi_type == SOCK_DGRAM {
                    ini = si.psi.soi_proto.pri_in
                    isUDP = true
                    let remotePort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
                    state = remotePort > 0 ? .established : .none
                } else {
                    continue
                }

                let localPort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport))
                let remotePort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
                guard localPort > 0 || remotePort > 0 else { continue }

                let isIPv6 = (ini.insi_vflag & UInt8(INI_IPV6)) != 0 || si.psi.soi_family == AF_INET6
                let proto: NetworkConnection.NetworkProtocol
                if isUDP {
                    proto = isIPv6 ? .udp6 : .udp
                } else {
                    proto = isIPv6 ? .tcp6 : .tcp
                }

                let localRaw = isIPv6 ? formatIPv6(ini.insi_laddr.ina_6) : formatIPv4(ini.insi_laddr.ina_46.i46a_addr4)
                let remoteRaw = isIPv6 ? formatIPv6(ini.insi_faddr.ina_6) : formatIPv4(ini.insi_faddr.ina_46.i46a_addr4)
                let localAddr = normalizeWildcard(localRaw)
                let remoteAddr = remotePort == 0 ? normalizeWildcard(remoteRaw) : remoteRaw

                if resolvedMeta == nil {
                    resolvedMeta = resolveDarwinProcessMeta(pid: pid)
                }

                let conn = NetworkConnection(
                    protocol: proto,
                    localAddress: localAddr,
                    localPort: localPort,
                    remoteAddress: remoteAddr,
                    remotePort: remotePort,
                    state: state,
                    pid: pid,
                    processName: resolvedMeta?.name
                )
                records.append(SocketRecord(connection: conn, userId: resolvedMeta?.uid))
            }
        }

        return records
    }

    private func resolveDarwinProcessMeta(pid: pid_t) -> (name: String?, uid: UInt32?) {
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let hasBsd = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize
        let uid: UInt32? = hasBsd ? bsd.pbi_uid : nil

        // Prefer executable basename from proc_pidpath for full untruncated names (zero URL allocation).
        let baseName: String? = withUnsafeTemporaryAllocation(of: CChar.self, capacity: 4096) { buf in
            let len = proc_pidpath(pid, buf.baseAddress, UInt32(buf.count))
            guard len > 0, let base = buf.baseAddress else { return nil }
            let count = min(Int(len), buf.count - 1)
            base[count] = 0
            if let slash = strrchr(base, Int32(UInt8(ascii: "/"))) {
                let next = slash.advanced(by: 1)
                if next.pointee != 0 {
                    return String(cString: next)
                }
            }
            return String(cString: base)
        }
        if let baseName, !baseName.isEmpty {
            return (baseName, uid)
        }

        var nameBuf = [CChar](repeating: 0, count: Int(MAXCOMLEN) + 1)
        if proc_name(pid, &nameBuf, UInt32(nameBuf.count)) > 0 {
            let procName = String(cString: nameBuf)
            if !procName.isEmpty {
                return (procName, uid)
            }
        }

        if hasBsd {
            let fallback = withUnsafePointer(to: bsd.pbi_name) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) {
                    String(cString: $0)
                }
            }
            if !fallback.isEmpty {
                return (fallback, uid)
            }
        }

        return (nil, uid)
    }

    private func formatIPv4(_ addr: in_addr) -> String {
        let raw = addr.s_addr
        if raw == 0 { return "0.0.0.0" }
        let b0 = UInt8(truncatingIfNeeded: raw)
        let b1 = UInt8(truncatingIfNeeded: raw >> 8)
        let b2 = UInt8(truncatingIfNeeded: raw >> 16)
        let b3 = UInt8(truncatingIfNeeded: raw >> 24)
        return "\(b0).\(b1).\(b2).\(b3)"
    }

    private func formatIPv6(_ addr: in6_addr) -> String {
        var copy = addr
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &copy, &buf, socklen_t(buf.count)) != nil else { return "*" }
        return String(cString: buf)
    }

    private func normalizeWildcard(_ address: String) -> String {
        (address.isEmpty || address == "0.0.0.0" || address == "::") ? "*" : address
    }

    private func mapDarwinTCPState(_ state: Int32) -> NetworkConnection.ConnectionState {
        switch state {
        case Int32(TSI_S_CLOSED): return .closed
        case Int32(TSI_S_LISTEN): return .listen
        case Int32(TSI_S_SYN_SENT): return .synSent
        case Int32(TSI_S_SYN_RECEIVED): return .synReceived
        case Int32(TSI_S_ESTABLISHED): return .established
        case Int32(TSI_S__CLOSE_WAIT): return .closeWait
        case Int32(TSI_S_FIN_WAIT_1): return .finWait1
        case Int32(TSI_S_CLOSING): return .closing
        case Int32(TSI_S_LAST_ACK): return .lastAck
        case Int32(TSI_S_FIN_WAIT_2): return .finWait2
        case Int32(TSI_S_TIME_WAIT): return .timeWait
        default: return .unknown
        }
    }
    #endif
}
