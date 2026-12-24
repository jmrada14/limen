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

/// Thread-safe, short-TTL cached socket scanner shared across providers.
public final class SocketSnapshotService: @unchecked Sendable {
    public static let shared = SocketSnapshotService()

    private let lock = NSLock()
    private let ttl: TimeInterval
    private var cachedSnapshot: SocketSnapshot?

    public init(ttl: TimeInterval = 0.30) {
        self.ttl = ttl
    }

    /// Clear the cached snapshot so the next call performs a fresh system scan.
    public func invalidate() {
        lock.lock()
        cachedSnapshot = nil
        lock.unlock()
    }

    /// Return a socket snapshot, reusing the cached value if within TTL.
    public func snapshot(forceRefresh: Bool = false) throws -> SocketSnapshot {
        if !forceRefresh {
            if let cached = readValidCache() {
                return cached
            }
        }

        let fresh = try captureFreshSnapshot()
        writeCache(fresh)
        return fresh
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

    private func writeCache(_ snapshot: SocketSnapshot) {
        lock.lock()
        cachedSnapshot = snapshot
        lock.unlock()
    }

    private func captureFreshSnapshot() throws -> SocketSnapshot {
        #if os(macOS)
        let records = try fetchUsingLsof(path: "/usr/sbin/lsof")
        #elseif os(Linux)
        let records: [SocketRecord]
        if FileManager.default.fileExists(atPath: "/proc/net/tcp") {
            records = fetchUsingLinuxProcfs()
        } else {
            records = (try? fetchUsingLsof(path: "/usr/bin/lsof")) ?? []
        }
        #else
        let records: [SocketRecord] = []
        #endif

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
}
