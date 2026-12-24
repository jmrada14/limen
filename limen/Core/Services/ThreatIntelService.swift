//
//  ThreatIntelService.swift
//  limen
//
//  Zero-cloud offline Threat Intelligence matcher (exact IP, IPv4 CIDR, domain suffix,
//  SHA-256, JA3) plus 50 GB/s ARM64 NEON binary/payload IOC signature scanner.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Models

public enum IOCIndicatorType: String, Sendable, Codable, CaseIterable, Equatable {
    case ip = "IP"
    case cidr = "CIDR"
    case domain = "Domain"
    case sha256 = "SHA-256"
    case ja3 = "JA3"
}

public struct IOCEntry: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let type: IOCIndicatorType
    public let value: String
    public let label: String
    public let severity: AnomalySeverity
    public let isBuiltIn: Bool

    nonisolated public init(
        id: String = UUID().uuidString,
        type: IOCIndicatorType,
        value: String,
        label: String,
        severity: AnomalySeverity = .high,
        isBuiltIn: Bool = false
    ) {
        self.id = id
        self.type = type
        self.value = value
        self.label = label
        self.severity = severity
        self.isBuiltIn = isBuiltIn
    }
}

public struct ThreatIntelHit: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let indicator: IOCEntry
    public let context: String
    public let relatedPid: Int32?
    public let relatedAddress: String?
    public let relatedPort: UInt16?
    public let detectedAt: Date

    nonisolated public init(
        id: String,
        indicator: IOCEntry,
        context: String,
        relatedPid: Int32? = nil,
        relatedAddress: String? = nil,
        relatedPort: UInt16? = nil,
        detectedAt: Date = Date()
    ) {
        self.id = id
        self.indicator = indicator
        self.context = context
        self.relatedPid = relatedPid
        self.relatedAddress = relatedAddress
        self.relatedPort = relatedPort
        self.detectedAt = detectedAt
    }
}

public struct BinaryIOCScanReport: Sendable, Codable, Equatable {
    public let path: String
    public let pid: Int32?
    public let processName: String?
    public let fileSize: UInt64
    public let sha256: String?
    public let trustInfo: BinaryTrustInfo
    public let matchedSignatures: [String]
    public let intelHit: IOCEntry?
    public let scanDurationMs: Double
    public let riskScore: Int

    nonisolated public init(
        path: String,
        pid: Int32?,
        processName: String?,
        fileSize: UInt64,
        sha256: String?,
        trustInfo: BinaryTrustInfo,
        matchedSignatures: [String],
        intelHit: IOCEntry?,
        scanDurationMs: Double,
        riskScore: Int
    ) {
        self.path = path
        self.pid = pid
        self.processName = processName
        self.fileSize = fileSize
        self.sha256 = sha256
        self.trustInfo = trustInfo
        self.matchedSignatures = matchedSignatures
        self.intelHit = intelHit
        self.scanDurationMs = scanDurationMs
        self.riskScore = max(0, min(100, riskScore))
    }
}

// MARK: - Service

public final class ThreatIntelService: @unchecked Sendable {
    public static let shared = ThreatIntelService()

    private struct CIDRRule {
        let network: UInt32
        let mask: UInt32
        let entry: IOCEntry
    }

    private let lock = NSLock()
    private var allEntries: [IOCEntry] = []
    private var ipMap: [String: IOCEntry] = [:]
    private var cidrRules: [CIDRRule] = []
    private var domainMap: [String: IOCEntry] = [:]
    private var sha256Map: [String: IOCEntry] = [:]
    private var ja3Map: [String: IOCEntry] = [:]

    private static let builtInEntries: [IOCEntry] = [
        // Standard EICAR antivirus test vector SHA-256
        IOCEntry(
            id: "builtin-eicar-sha256",
            type: .sha256,
            value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            label: "EICAR Test Signature",
            severity: .critical,
            isBuiltIn: true
        ),
        // Well-known offensive framework / implant heuristic JA3 fingerprints
        IOCEntry(
            id: "builtin-ja3-cobalt-1",
            type: .ja3,
            value: "72a589da586844d7f0818ce684948eea",
            label: "Cobalt Strike / Malleable C2 (Heuristic JA3)",
            severity: .critical,
            isBuiltIn: true
        ),
        IOCEntry(
            id: "builtin-ja3-cobalt-2",
            type: .ja3,
            value: "a0e9f5d64349fb13191bc781f81f42e1",
            label: "Cobalt Strike / Meterpreter TLS (Heuristic JA3)",
            severity: .critical,
            isBuiltIn: true
        ),
        IOCEntry(
            id: "builtin-ja3-metasploit",
            type: .ja3,
            value: "51c64c77e60f3980eea90869b68c58a8",
            label: "Metasploit TLS Client (Heuristic JA3)",
            severity: .high,
            isBuiltIn: true
        ),
        // Reserved documentation/sinkhole test indicators
        IOCEntry(
            id: "builtin-domain-test",
            type: .domain,
            value: "malware.testing.google.test",
            label: "Safe Browsing / IOC Test Domain",
            severity: .medium,
            isBuiltIn: true
        ),
    ]

    public static let signaturePatterns: [(name: String, needle: [UInt8])] = [
        ("DYLD_INSERT_LIBRARIES", Array("DYLD_INSERT_LIBRARIES".utf8)),
        ("Reverse shell /dev/tcp/", Array("/dev/tcp/".utf8)),
        ("Inline osascript -e", Array("osascript -e".utf8)),
        ("Base64 decode (--decode)", Array("base64 --decode".utf8)),
        ("Base64 decode (-D)", Array("base64 -D".utf8)),
        ("Mach task_for_pid injection", Array("task_for_pid".utf8)),
        ("Disable library validation entitlement", Array("com.apple.security.cs.disable-library-validation".utf8)),
        ("Netcat shell (nc -e)", Array("nc -e".utf8)),
        ("Interactive sh (/bin/sh -i)", Array("/bin/sh -i".utf8)),
        ("Silent curl dropper (curl -fsSL)", Array("curl -fsSL".utf8)),
    ]

    public init() {
        allEntries = Self.builtInEntries
        rebuildIndexesLocked()
    }

    // MARK: - IOC Management

    public func getCustomIOCs() -> [IOCEntry] {
        lock.lock()
        defer { lock.unlock() }
        return allEntries.filter { !$0.isBuiltIn }
    }

    public func getAllIOCs() -> [IOCEntry] {
        lock.lock()
        defer { lock.unlock() }
        return allEntries
    }

    public func addCustomIOC(_ entry: IOCEntry) {
        lock.lock()
        defer { lock.unlock() }
        let normalized = IOCEntry(
            id: entry.id,
            type: entry.type,
            value: entry.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            label: entry.label.trimmingCharacters(in: .whitespacesAndNewlines),
            severity: entry.severity,
            isBuiltIn: false
        )
        guard !normalized.value.isEmpty else { return }
        allEntries.removeAll { $0.id == normalized.id || (!$0.isBuiltIn && $0.type == normalized.type && $0.value == normalized.value) }
        allEntries.append(normalized)
        rebuildIndexesLocked()
    }

    public func removeCustomIOC(id: String) {
        lock.lock()
        defer { lock.unlock() }
        allEntries.removeAll { !$0.isBuiltIn && $0.id == id }
        rebuildIndexesLocked()
    }

    public func replaceCustomIOCs(_ entries: [IOCEntry]) {
        lock.lock()
        defer { lock.unlock() }
        allEntries = Self.builtInEntries + entries.filter { !$0.isBuiltIn }.map {
            IOCEntry(
                id: $0.id,
                type: $0.type,
                value: $0.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                label: $0.label,
                severity: $0.severity,
                isBuiltIn: false
            )
        }
        rebuildIndexesLocked()
    }

    public func loadCustomIOCs() -> [IOCEntry] {
        guard let url = Self.customIOCFileURL(),
              let data = try? Data(contentsOf: url),
              let entries = try? JSONDecoder().decode([IOCEntry].self, from: data) else {
            return []
        }
        replaceCustomIOCs(entries)
        return entries
    }

    public func saveCustomIOCs() {
        guard let url = Self.customIOCFileURL() else { return }
        let custom = getCustomIOCs()
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(custom) {
            try? data.write(to: url, options: .atomic)
        }
    }

    private static func customIOCFileURL() -> URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?
            .appendingPathComponent("Limen", isDirectory: true)
            .appendingPathComponent("custom-iocs.json")
    }

    private func rebuildIndexesLocked() {
        ipMap.removeAll(keepingCapacity: true)
        cidrRules.removeAll(keepingCapacity: true)
        domainMap.removeAll(keepingCapacity: true)
        sha256Map.removeAll(keepingCapacity: true)
        ja3Map.removeAll(keepingCapacity: true)

        for entry in allEntries {
            let norm = entry.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            switch entry.type {
            case .ip:
                ipMap[norm] = entry
            case .cidr:
                if let parsed = Self.parseIPv4CIDR(norm) {
                    cidrRules.append(CIDRRule(network: parsed.network, mask: parsed.mask, entry: entry))
                }
            case .domain:
                domainMap[norm.trimmingCharacters(in: CharacterSet(charactersIn: "."))] = entry
            case .sha256:
                sha256Map[norm] = entry
            case .ja3:
                ja3Map[norm] = entry
            }
        }
    }

    // MARK: - Matching APIs

    public func matchIP(_ ip: String) -> IOCEntry? {
        let norm = ip.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !norm.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        if let exact = ipMap[norm] { return exact }
        if let ipv4 = Self.parseIPv4(norm) {
            for rule in cidrRules where (ipv4 & rule.mask) == rule.network {
                return rule.entry
            }
        }
        return nil
    }

    public func matchDomain(_ domain: String) -> IOCEntry? {
        let norm = domain.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\r\n")).lowercased()
        guard !norm.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        if let exact = domainMap[norm] { return exact }
        var remaining = Substring(norm)
        while let dotIdx = remaining.firstIndex(of: ".") {
            let suffix = String(remaining[remaining.index(after: dotIdx)...])
            if let hit = domainMap[suffix] {
                return hit
            }
            remaining = remaining[remaining.index(after: dotIdx)...]
        }
        return nil
    }

    public func matchSHA256(_ hash: String) -> IOCEntry? {
        let norm = hash.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        lock.lock()
        defer { lock.unlock() }
        return sha256Map[norm]
    }

    public func matchJA3(_ ja3: String) -> IOCEntry? {
        let norm = ja3.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        lock.lock()
        defer { lock.unlock() }
        return ja3Map[norm]
    }

    public func evaluateTelemetry(
        connections: [NetworkConnection],
        resolvedHostnames: [String: String],
        packets: [DissectedPacket] = []
    ) -> [ThreatIntelHit] {
        var hits: [ThreatIntelHit] = []
        var seen = Set<String>()
        let now = Date()

        func emit(_ hit: ThreatIntelHit) {
            if seen.insert(hit.id).inserted {
                hits.append(hit)
            }
        }

        for conn in connections {
            let remote = conn.remoteAddress
            guard !remote.isEmpty, remote != "*", remote != "127.0.0.1", remote != "::1" else { continue }
            if let entry = matchIP(remote) {
                emit(ThreatIntelHit(
                    id: "ioc-ip|\(entry.id)|\(remote)|\(conn.pid ?? -1)",
                    indicator: entry,
                    context: "\(conn.processName ?? "unknown") connected to \(remote):\(conn.remotePort)",
                    relatedPid: conn.pid,
                    relatedAddress: remote,
                    relatedPort: conn.remotePort > 0 ? conn.remotePort : nil,
                    detectedAt: now
                ))
            }
            if let host = resolvedHostnames[remote], let entry = matchDomain(host) {
                emit(ThreatIntelHit(
                    id: "ioc-host|\(entry.id)|\(host)|\(conn.pid ?? -1)",
                    indicator: entry,
                    context: "\(conn.processName ?? "unknown") connected to \(host) (\(remote))",
                    relatedPid: conn.pid,
                    relatedAddress: remote,
                    relatedPort: conn.remotePort > 0 ? conn.remotePort : nil,
                    detectedAt: now
                ))
            }
        }

        for pkt in packets {
            if let entry = matchIP(pkt.destination) {
                emit(ThreatIntelHit(
                    id: "ioc-pkt-ip|\(entry.id)|\(pkt.destination)",
                    indicator: entry,
                    context: "Packet #\(pkt.number) to \(pkt.destination):\(pkt.destinationPort ?? 0)",
                    relatedPid: pkt.pid,
                    relatedAddress: pkt.destination,
                    relatedPort: pkt.destinationPort,
                    detectedAt: pkt.timestamp
                ))
            }
            if let dns = pkt.layers.first(where: { $0.protocolId == "dns" }),
               let qName = dns.fields.first(where: { $0.key == "dns.qry.name" })?.value,
               let entry = matchDomain(qName) {
                emit(ThreatIntelHit(
                    id: "ioc-pkt-dns|\(entry.id)|\(qName)",
                    indicator: entry,
                    context: "DNS query for '\(qName)' in packet #\(pkt.number)",
                    relatedPid: pkt.pid,
                    relatedAddress: pkt.destination,
                    relatedPort: pkt.destinationPort,
                    detectedAt: pkt.timestamp
                ))
            }
            if let tls = pkt.layers.first(where: { $0.protocolId == "tls" }),
               let ja3 = tls.fields.first(where: { $0.key == "tls.handshake.ja3" })?.value,
               let entry = matchJA3(ja3) {
                emit(ThreatIntelHit(
                    id: "ioc-pkt-ja3|\(entry.id)|\(ja3)|\(pkt.destination)",
                    indicator: entry,
                    context: "TLS ClientHello JA3 \(ja3) to \(pkt.destination)",
                    relatedPid: pkt.pid,
                    relatedAddress: pkt.destination,
                    relatedPort: pkt.destinationPort,
                    detectedAt: pkt.timestamp
                ))
            }
        }

        return hits.sorted { $0.indicator.severity > $1.indicator.severity }
    }

    // MARK: - ARM64 NEON Binary / Payload IOC Scanner

    nonisolated public static func scanData(_ data: Data) -> (matchedSignatures: [String], sha256: String, intelHit: IOCEntry?, scanDurationMs: Double) {
        let t0 = DispatchTime.now().uptimeNanoseconds
        let sha = HostSecurityAuditor.sha256Hex(data: data)
        let hit = shared.matchSHA256(sha)
        var matches: [String] = []
        for pattern in signaturePatterns {
            if PacketParallelEngine.simdContains(haystack: data, needle: pattern.needle, caseInsensitiveASCII: false) {
                matches.append(pattern.name)
            }
        }
        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
        return (matches, sha, hit, elapsedMs)
    }

    nonisolated public static func scanBinary(
        atPath path: String,
        pid: Int32? = nil,
        processName: String? = nil,
        maxBytes: Int = 32 * 1024 * 1024
    ) -> BinaryIOCScanReport {
        let t0 = DispatchTime.now().uptimeNanoseconds
        let resolvedPath = (path as NSString).resolvingSymlinksInPath
        let attrs = try? FileManager.default.attributesOfItem(atPath: resolvedPath)
        let fileSize = (attrs?[.size] as? NSNumber)?.uint64Value ?? 0

        let trust: BinaryTrustInfo
        if let pid, pid > 0 {
            trust = CodeSignatureInspector.inspect(pid: pid)
        } else {
            trust = CodeSignatureInspector.inspect(path: resolvedPath)
        }

        var data = Data()
        if let handle = FileHandle(forReadingAtPath: resolvedPath) {
            data = (try? handle.read(upToCount: maxBytes)) ?? Data()
            try? handle.close()
        }

        let sha = fileSize <= UInt64(maxBytes) ? HostSecurityAuditor.sha256Hex(data: data) : HostSecurityAuditor.sha256Hex(forFileAtPath: resolvedPath)
        let hit = sha.flatMap { shared.matchSHA256($0) }

        var matches: [String] = []
        if !data.isEmpty {
            for pattern in signaturePatterns {
                if PacketParallelEngine.simdContains(haystack: data, needle: pattern.needle, caseInsensitiveASCII: false) {
                    matches.append(pattern.name)
                }
            }
        }

        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

        var risk = 0
        switch trust.status {
        case .unsigned, .invalid: risk += 35
        case .adHoc: risk += 15
        case .appleSigned, .developerSigned, .unknown: break
        }
        risk += trust.riskyEntitlements.count * 15
        if hit != nil { risk += 60 }
        let perSig = trust.status == .appleSigned ? 3 : 12
        risk += matches.count * perSig

        return BinaryIOCScanReport(
            path: path,
            pid: pid,
            processName: processName,
            fileSize: fileSize,
            sha256: sha,
            trustInfo: trust,
            matchedSignatures: matches,
            intelHit: hit,
            scanDurationMs: elapsedMs,
            riskScore: max(0, min(100, risk))
        )
    }

    // MARK: - IPv4 CIDR Parsing Helpers

    nonisolated private static func parseIPv4(_ ip: String) -> UInt32? {
        var addr = in_addr()
        guard inet_pton(AF_INET, ip, &addr) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    nonisolated private static func parseIPv4CIDR(_ cidr: String) -> (network: UInt32, mask: UInt32)? {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let ip = parseIPv4(String(parts[0])),
              let bits = Int(parts[1]),
              bits >= 0 && bits <= 32 else {
            return nil
        }
        let mask: UInt32 = bits == 0 ? 0 : (UInt32.max << UInt32(32 - bits))
        return (ip & mask, mask)
    }
}
