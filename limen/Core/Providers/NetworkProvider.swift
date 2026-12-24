//
//  NetworkProvider.swift
//  limen
//
//  Cross-platform network monitoring using SocketSnapshotService and
//  zero-subprocess interface statistics (getifaddrs/if_data on macOS, /proc/net/dev on Linux).
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if os(macOS) && canImport(CoreWLAN)
import CoreWLAN
#endif

/// Cross-platform implementation of NetworkProviding
public final class NetworkProvider: NetworkProviding, @unchecked Sendable {
    private let lock = NSLock()
    private let socketService: SocketSnapshotService
    private var previousStats: (timestamp: Date, bytesIn: UInt64, bytesOut: UInt64)?
    private var hostnameCache: [String: String] = [:]

    public init(socketService: SocketSnapshotService = .shared) {
        self.socketService = socketService
    }

    // MARK: - NetworkProviding

    public func listConnections() async throws -> [NetworkConnection] {
        try await socketService.snapshotAsync().connections
    }

    public func listConnections(state: NetworkConnection.ConnectionState) async throws -> [NetworkConnection] {
        let all = try await listConnections()
        return all.filter { $0.state == state }
    }

    public func getConnections(forPid pid: Int32) async throws -> [NetworkConnection] {
        let all = try await listConnections()
        return all.filter { $0.pid == pid }
    }

    public func listInterfaces() async throws -> [NetworkInterface] {
        await Task.detached(priority: .userInitiated) {
            self.fetchInterfaces()
        }.value
    }

    public func getStats() async throws -> NetworkStats {
        async let ifacesTask = listInterfaces()
        async let snapshotTask = socketService.snapshotAsync()
        let (interfaces, snapshot) = try await (ifacesTask, snapshotTask)
        return buildStats(interfaces: interfaces, snapshot: snapshot)
    }

    public func resolveHostname(for address: String) async -> String? {
        if let cached = cachedHostname(for: address) {
            return cached
        }

        return await Task.detached(priority: .utility) {
            self.performReverseLookup(for: address)
        }.value
    }

    // MARK: - Locked Cache Helpers (Sync only for Swift 6 safety)

    private func cachedHostname(for address: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return hostnameCache[address]
    }

    private func storeCachedHostname(_ name: String, for address: String) {
        lock.lock()
        hostnameCache[address] = name
        lock.unlock()
    }

    private func updatePreviousStats(now: Date, totalBytesIn: UInt64, totalBytesOut: UInt64) -> (bytesInPerSecond: Double, bytesOutPerSecond: Double) {
        lock.lock()
        defer { lock.unlock() }

        var bytesInPerSecond: Double = 0
        var bytesOutPerSecond: Double = 0

        if let previous = previousStats {
            let elapsed = now.timeIntervalSince(previous.timestamp)
            if elapsed > 0 {
                // Guard against unsigned underflow when interfaces reset or disconnect.
                bytesInPerSecond = totalBytesIn >= previous.bytesIn
                    ? Double(totalBytesIn - previous.bytesIn) / elapsed
                    : 0
                bytesOutPerSecond = totalBytesOut >= previous.bytesOut
                    ? Double(totalBytesOut - previous.bytesOut) / elapsed
                    : 0
            }
        }

        previousStats = (now, totalBytesIn, totalBytesOut)
        return (bytesInPerSecond, bytesOutPerSecond)
    }

    private func performReverseLookup(for address: String) -> String? {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST
        hints.ai_family = AF_UNSPEC

        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(address, nil, &hints, &result) == 0, let info = result else {
            return nil
        }
        defer { freeaddrinfo(result) }

        var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let status = getnameinfo(
            info.pointee.ai_addr,
            info.pointee.ai_addrlen,
            &hostname,
            socklen_t(hostname.count),
            nil,
            0,
            0
        )

        guard status == 0 else { return nil }
        let name = String(cString: hostname)
        guard name != address else { return nil }
        storeCachedHostname(name, for: address)
        return name
    }

    // MARK: - Interfaces (Zero Subprocesses)

    private struct InterfaceAccum {
        var ipv4: [String] = []
        var ipv6: [String] = []
        var mac: String?
        var flags: UInt32
        var mtu: Int32 = 0
        var bytesIn: UInt64 = 0
        var bytesOut: UInt64 = 0
        var packetsIn: UInt64 = 0
        var packetsOut: UInt64 = 0
        var errorsIn: UInt64 = 0
        var errorsOut: UInt64 = 0
        var dropsIn: UInt64 = 0
        var dropsOut: UInt64 = 0
        var collisions: UInt64 = 0
        var isWireless: Bool = false
    }

    private func fetchInterfaces() -> [NetworkInterface] {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0 else { return [] }
        defer { freeifaddrs(ifaddr) }

        #if os(macOS) && canImport(CoreWLAN)
        let wirelessNames = Set(CWWiFiClient.shared().interfaceNames() ?? [])
        #endif

        var interfaceData: [String: InterfaceAccum] = [:]
        var current = ifaddr

        while let addr = current {
            defer { current = addr.pointee.ifa_next }
            guard let ifaAddr = addr.pointee.ifa_addr else { continue }

            let name = String(cString: addr.pointee.ifa_name)
            let family = Int32(ifaAddr.pointee.sa_family)
            let flags = UInt32(addr.pointee.ifa_flags)

            var entry = interfaceData[name] ?? InterfaceAccum(flags: flags)
            entry.flags |= flags

            if family == AF_INET {
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(
                    ifaAddr,
                    socklen_t(MemoryLayout<sockaddr_in>.size),
                    &hostname,
                    socklen_t(hostname.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                ) == 0 {
                    entry.ipv4.append(String(cString: hostname))
                }
            } else if family == AF_INET6 {
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(
                    ifaAddr,
                    socklen_t(MemoryLayout<sockaddr_in6>.size),
                    &hostname,
                    socklen_t(hostname.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                ) == 0 {
                    let ipv6 = String(cString: hostname)
                    let cleanIpv6 = ipv6.split(separator: "%").first.map(String.init) ?? ipv6
                    entry.ipv6.append(cleanIpv6)
                }
            }
            #if os(macOS)
            #if canImport(CoreWLAN)
            if wirelessNames.contains(name) {
                entry.isWireless = true
            }
            #endif
            if family == AF_LINK {
                let rawPtr = UnsafeRawPointer(ifaAddr)
                let linkAddr = rawPtr.assumingMemoryBound(to: sockaddr_dl.self)
                let macLength = Int(linkAddr.pointee.sdl_alen)
                let nameLength = Int(linkAddr.pointee.sdl_nlen)
                let sdlLen = Int(linkAddr.pointee.sdl_len)

                if macLength == 6, let dataOffset = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data) {
                    let macStart = dataOffset + nameLength
                    if macStart + 6 <= sdlLen {
                        let ptr = rawPtr.assumingMemoryBound(to: UInt8.self).advanced(by: macStart)
                        let lut: [UInt8] = Array("0123456789abcdef".utf8)
                        let mac = String(unsafeUninitializedCapacity: 17) { dst in
                            var pos = 0
                            for i in 0..<6 {
                                if i > 0 {
                                    dst[pos] = 0x3A // ':'
                                    pos += 1
                                }
                                let b = Int(ptr[i])
                                dst[pos] = lut[b >> 4]
                                dst[pos + 1] = lut[b & 0x0F]
                                pos += 2
                            }
                            return pos
                        }
                        if !mac.isEmpty {
                            entry.mac = mac
                        }
                    }
                }

                if let rawData = addr.pointee.ifa_data {
                    let ifData = rawData.assumingMemoryBound(to: if_data.self).pointee
                    entry.bytesIn = UInt64(ifData.ifi_ibytes)
                    entry.bytesOut = UInt64(ifData.ifi_obytes)
                    entry.packetsIn = UInt64(ifData.ifi_ipackets)
                    entry.packetsOut = UInt64(ifData.ifi_opackets)
                    entry.errorsIn = UInt64(ifData.ifi_ierrors)
                    entry.errorsOut = UInt64(ifData.ifi_oerrors)
                    entry.dropsIn = UInt64(ifData.ifi_iqdrops)
                    entry.collisions = UInt64(ifData.ifi_collisions)
                    entry.mtu = Int32(ifData.ifi_mtu)
                }
            }
            #endif

            interfaceData[name] = entry
        }

        #if os(Linux)
        let linuxStats = readLinuxInterfaceStats()
        for (name, stat) in linuxStats {
            var entry = interfaceData[name] ?? InterfaceAccum(flags: 0)
            entry.bytesIn = stat.bytesIn
            entry.bytesOut = stat.bytesOut
            entry.packetsIn = stat.packetsIn
            entry.packetsOut = stat.packetsOut
            entry.errorsIn = stat.errorsIn
            entry.errorsOut = stat.errorsOut
            entry.dropsIn = stat.dropsIn
            entry.dropsOut = stat.dropsOut
            entry.collisions = stat.collisions
            interfaceData[name] = entry
        }
        let fm = FileManager.default
        for name in Array(interfaceData.keys) {
            if let mtu = readLinuxInterfaceMTU(name: name) {
                interfaceData[name]?.mtu = mtu
            }
            if interfaceData[name]?.mac == nil, let mac = readLinuxInterfaceMAC(name: name) {
                interfaceData[name]?.mac = mac
            }
            if fm.fileExists(atPath: "/sys/class/net/\(name)/wireless")
                || fm.fileExists(atPath: "/sys/class/net/\(name)/phy80211") {
                interfaceData[name]?.isWireless = true
            }
        }
        #endif

        return interfaceData.map { name, data in
            NetworkInterface(
                id: name,
                name: name,
                displayName: getInterfaceDisplayName(name, isWireless: data.isWireless),
                macAddress: data.mac,
                ipv4Addresses: data.ipv4,
                ipv6Addresses: data.ipv6,
                isUp: (data.flags & UInt32(IFF_UP)) != 0,
                isLoopback: (data.flags & UInt32(IFF_LOOPBACK)) != 0,
                mtu: data.mtu,
                bytesIn: data.bytesIn,
                bytesOut: data.bytesOut,
                packetsIn: data.packetsIn,
                packetsOut: data.packetsOut,
                errorsIn: data.errorsIn,
                errorsOut: data.errorsOut,
                dropsIn: data.dropsIn,
                dropsOut: data.dropsOut,
                collisions: data.collisions,
                isWireless: data.isWireless
            )
        }.sorted { $0.name < $1.name }
    }

    #if os(Linux)
    private struct LinuxInterfaceStat {
        let bytesIn: UInt64
        let bytesOut: UInt64
        let packetsIn: UInt64
        let packetsOut: UInt64
        let errorsIn: UInt64
        let errorsOut: UInt64
        let dropsIn: UInt64
        let dropsOut: UInt64
        let collisions: UInt64
    }

    private func readLinuxInterfaceStats() -> [String: LinuxInterfaceStat] {
        guard let content = try? String(contentsOfFile: "/proc/net/dev", encoding: .utf8) else {
            return [:]
        }
        var stats: [String: LinuxInterfaceStat] = [:]
        for line in content.split(separator: "\n").dropFirst(2) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces)
            let cols = line[line.index(after: colon)...].split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard cols.count >= 10,
                  let bytesIn = UInt64(cols[0]),
                  let packetsIn = UInt64(cols[1]),
                  let bytesOut = UInt64(cols[8]),
                  let packetsOut = UInt64(cols[9]) else {
                continue
            }
            let errorsIn = UInt64(cols[2]) ?? 0
            let dropsIn = UInt64(cols[3]) ?? 0
            let errorsOut = cols.count > 10 ? (UInt64(cols[10]) ?? 0) : 0
            let dropsOut = cols.count > 11 ? (UInt64(cols[11]) ?? 0) : 0
            let collisions = cols.count >= 14 ? (UInt64(cols[13]) ?? 0) : 0
            stats[name] = LinuxInterfaceStat(
                bytesIn: bytesIn,
                bytesOut: bytesOut,
                packetsIn: packetsIn,
                packetsOut: packetsOut,
                errorsIn: errorsIn,
                errorsOut: errorsOut,
                dropsIn: dropsIn,
                dropsOut: dropsOut,
                collisions: collisions
            )
        }
        return stats
    }

    private func readLinuxInterfaceMTU(name: String) -> Int32? {
        guard let raw = try? String(contentsOfFile: "/sys/class/net/\(name)/mtu", encoding: .utf8) else {
            return nil
        }
        return Int32(raw.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private func readLinuxInterfaceMAC(name: String) -> String? {
        guard let raw = try? String(contentsOfFile: "/sys/class/net/\(name)/address", encoding: .utf8) else {
            return nil
        }
        let mac = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !mac.isEmpty, mac != "00:00:00:00:00:00" else { return nil }
        return mac
    }
    #endif

    private func getInterfaceDisplayName(_ name: String, isWireless: Bool = false) -> String {
        if isWireless {
            return name == "en0" ? "Wi-Fi" : "Wi-Fi \(name)"
        }
        switch name {
        case "lo", "lo0": return "Loopback"
        case "en0": return "Wi-Fi"
        case "en1": return "Ethernet"
        case "eth0": return "Ethernet"
        case "bridge0": return "Bridge"
        case "awdl0": return "AirDrop"
        case "llw0": return "Low Latency WLAN"
        case "utun0", "utun1", "utun2", "utun3": return "VPN Tunnel"
        default:
            if name.hasPrefix("enp") || name.hasPrefix("eno") || name.hasPrefix("ens") {
                return "Ethernet \(name)"
            }
            if name.hasPrefix("en") || name.hasPrefix("eth") { return "Ethernet \(name)" }
            if name.hasPrefix("wl") { return "Wi-Fi \(name)" }
            if name.hasPrefix("utun") || name.hasPrefix("tun") { return "Tunnel \(name)" }
            return name
        }
    }

    private func buildStats(interfaces: [NetworkInterface], snapshot: SocketSnapshot) -> NetworkStats {
        let totalBytesIn = interfaces.reduce(0) { $0 + $1.bytesIn }
        let totalBytesOut = interfaces.reduce(0) { $0 + $1.bytesOut }
        let totalPacketsIn = interfaces.reduce(0) { $0 + $1.packetsIn }
        let totalPacketsOut = interfaces.reduce(0) { $0 + $1.packetsOut }

        let now = Date()
        let rates = updatePreviousStats(now: now, totalBytesIn: totalBytesIn, totalBytesOut: totalBytesOut)

        return NetworkStats(
            timestamp: now,
            totalBytesIn: totalBytesIn,
            totalBytesOut: totalBytesOut,
            totalPacketsIn: totalPacketsIn,
            totalPacketsOut: totalPacketsOut,
            activeConnections: snapshot.connections.count,
            bytesInPerSecond: max(0, rates.bytesInPerSecond),
            bytesOutPerSecond: max(0, rates.bytesOutPerSecond)
        )
    }
}
