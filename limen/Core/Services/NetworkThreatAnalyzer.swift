//
//  NetworkThreatAnalyzer.swift
//  limen
//
//  Zeek-class passive NIDS detectors running over dissected packets, live sockets,
//  and Wi-Fi link reports: DNS DGA/tunneling entropy, vDSP C2 beaconing, JA3 hits,
//  inbound TCP SYN port-scan sweeps, ARP spoofing, cleartext auth, and Evil-Twin APs.
//

import Foundation
#if canImport(Accelerate)
import Accelerate
#endif

// MARK: - Models

public enum NetworkThreatKind: String, Sendable, Codable, Equatable, CaseIterable {
    case dnsDGA = "DNS DGA"
    case dnsTunneling = "DNS Tunneling"
    case c2Beaconing = "C2 Beaconing"
    case maliciousJA3 = "Suspicious JA3"
    case inboundPortScan = "Inbound Port Scan"
    case arpSpoofing = "ARP Spoofing"
    case wifiEvilTwin = "Wi-Fi Downgrade / Evil Twin"
    case cleartextAuth = "Cleartext Credential"
}

public struct NetworkThreatFinding: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let kind: NetworkThreatKind
    public let severity: AnomalySeverity
    public let title: String
    public let detail: String
    public let relatedPid: Int32?
    public let relatedPort: UInt16?
    public let relatedAddress: String?
    public let indicator: String?
    public let detectedAt: Date

    nonisolated public init(
        id: String,
        kind: NetworkThreatKind,
        severity: AnomalySeverity,
        title: String,
        detail: String,
        relatedPid: Int32? = nil,
        relatedPort: UInt16? = nil,
        relatedAddress: String? = nil,
        indicator: String? = nil,
        detectedAt: Date = Date()
    ) {
        self.id = id
        self.kind = kind
        self.severity = severity
        self.title = title
        self.detail = detail
        self.relatedPid = relatedPid
        self.relatedPort = relatedPort
        self.relatedAddress = relatedAddress
        self.indicator = indicator
        self.detectedAt = detectedAt
    }
}

// MARK: - Stateless Domain / Entropy & Packet NIDS Helpers

public enum NetworkThreatAnalyzer {
    private static let benignSuffixes = [
        ".local", ".arpa", "._tcp", "._udp",
        "apple.com", "icloud.com", "mzstatic.com", "akadns.net",
        "cloudflare.com", "googleapis.com", "gstatic.com", "amazonaws.com",
    ]

    /// Computes exact Shannon entropy in bits per byte: -Σ p_i log2(p_i).
    nonisolated public static func shannonEntropy(_ text: String) -> Double {
        let bytes = Array(text.utf8)
        let n = bytes.count
        guard n > 0 else { return 0 }
        var counts = [Int](repeating: 0, count: 256)
        for b in bytes {
            counts[Int(b)] += 1
        }
        let invN = 1.0 / Double(n)
        var entropy = 0.0
        for c in counts where c > 0 {
            let p = Double(c) * invN
            entropy -= p * log2(p)
        }
        return entropy
    }

    /// Evaluates a DNS query domain for DGA (high-entropy random label) or tunneling indicators.
    nonisolated public static func analyzeDomain(
        _ domain: String,
        recordType: String? = nil,
        detectedAt: Date = Date()
    ) -> NetworkThreatFinding? {
        let cleaned = domain.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\r\n")).lowercased()
        guard cleaned.count >= 8 else { return nil }

        for suffix in benignSuffixes {
            if cleaned == suffix || cleaned.hasSuffix(suffix) {
                if suffix.hasPrefix(".") || suffix.hasPrefix("._") {
                    return nil
                }
                // Still inspect very long tunneling-like subdomains even on cloud/CDN roots
                if cleaned.count < 72 {
                    return nil
                }
            }
        }

        let labels = cleaned.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return nil }

        let longestLabel = labels.max(by: { $0.count < $1.count }) ?? ""
        let longestEntropy = shannonEntropy(longestLabel)
        let leftmost = labels[0]
        let leftEntropy = shannonEntropy(leftmost)
        let upperType = recordType?.uppercased() ?? ""
        let subdomainLen = labels.dropLast(2).joined(separator: ".").count

        // 1. DNS Tunneling heuristic
        let isLongHighEntropy = (cleaned.count >= 58 || longestLabel.count >= 32) && longestEntropy >= 3.6
        let isSuspiciousTXT = (upperType == "TXT" || upperType == "NULL") && subdomainLen >= 28
        if isLongHighEntropy || isSuspiciousTXT {
            return NetworkThreatFinding(
                id: "dns-tunnel|\(cleaned)",
                kind: .dnsTunneling,
                severity: .high,
                title: "Possible DNS Tunneling: \(String(cleaned.prefix(42)))",
                detail: "Domain length \(cleaned.count), label entropy \(String(format: "%.2f", longestEntropy)) bits\(upperType.isEmpty ? "" : ", type \(upperType)").",
                indicator: cleaned,
                detectedAt: detectedAt
            )
        }

        // 2. DGA heuristic (long random-looking leftmost label)
        if leftmost.count >= 15 && leftEntropy >= 3.85 {
            let vowels = Set<Character>(["a", "e", "i", "o", "u"])
            let nonVowelCount = leftmost.filter { !vowels.contains($0) && ($0.isLetter || $0.isNumber) }.count
            let density = Double(nonVowelCount) / Double(max(1, leftmost.count))
            if density >= 0.72 {
                return NetworkThreatFinding(
                    id: "dns-dga|\(cleaned)",
                    kind: .dnsDGA,
                    severity: leftEntropy >= 4.1 ? .high : .medium,
                    title: "Possible DGA Domain: \(leftmost)",
                    detail: "Subdomain '\(leftmost)' (\(leftmost.count) chars) has entropy \(String(format: "%.2f", leftEntropy)) and \(Int(density * 100))% consonant/digit density.",
                    indicator: cleaned,
                    detectedAt: detectedAt
                )
            }
        }

        return nil
    }

    /// Computes (mean, stdDev) using Accelerate vDSP on Apple platforms with pure-Swift fallback.
    nonisolated public static func meanAndStdDev(_ values: [Double]) -> (mean: Double, stdDev: Double) {
        let count = values.count
        guard count > 0 else { return (0, 0) }
        guard count > 1 else { return (values[0], 0) }

        #if canImport(Accelerate)
        var mean: Double = 0
        var meanSq: Double = 0
        vDSP_meanvD(values, 1, &mean, vDSP_Length(count))
        vDSP_measqvD(values, 1, &meanSq, vDSP_Length(count))
        let variance = max(0, meanSq - (mean * mean))
        return (mean, sqrt(variance))
        #else
        let mean = values.reduce(0, +) / Double(count)
        let variance = values.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / Double(count)
        return (mean, sqrt(max(0, variance)))
        #endif
    }

    /// Analyzes a batch of dissected packets for DNS DGA/tunneling, malicious JA3,
    /// cleartext credentials, inbound TCP SYN port scans, ARP spoofing, and packet-level beaconing.
    nonisolated public static func analyzePackets(
        _ packets: [DissectedPacket],
        localIPs: Set<String> = []
    ) -> [NetworkThreatFinding] {
        var findings: [NetworkThreatFinding] = []
        var seenIDs = Set<String>()
        func emit(_ finding: NetworkThreatFinding) {
            if seenIDs.insert(finding.id).inserted {
                findings.append(finding)
            }
        }

        var synPortsBySource: [String: Set<UInt16>] = [:]
        var arpClaims: [String: String] = [:]
        var flowTimestamps: [String: (src: String, dst: String, port: UInt16?, pid: Int32?, times: [Double])] = [:]

        for pkt in packets {
            // 1. DNS DGA / Tunneling
            if let dns = pkt.layers.first(where: { $0.protocolId == "dns" }),
               let qName = dns.fields.first(where: { $0.key == "dns.qry.name" })?.value {
                let qType = dns.fields.first(where: { $0.key == "dns.qry.type" })?.value
                if var finding = analyzeDomain(qName, recordType: qType, detectedAt: pkt.timestamp) {
                    finding = NetworkThreatFinding(
                        id: finding.id,
                        kind: finding.kind,
                        severity: finding.severity,
                        title: finding.title,
                        detail: finding.detail,
                        relatedPid: pkt.pid,
                        relatedPort: pkt.destinationPort,
                        relatedAddress: pkt.destination,
                        indicator: finding.indicator,
                        detectedAt: pkt.timestamp
                    )
                    emit(finding)
                }
            }

            // 2. TLS JA3 Threat Intel check
            if let tls = pkt.layers.first(where: { $0.protocolId == "tls" }),
               let ja3 = tls.fields.first(where: { $0.key == "tls.handshake.ja3" })?.value,
               let entry = ThreatIntelService.shared.matchJA3(ja3) {
                emit(NetworkThreatFinding(
                    id: "ja3|\(ja3)|\(pkt.destination)",
                    kind: .maliciousJA3,
                    severity: entry.severity,
                    title: "Suspicious TLS JA3: \(entry.label)",
                    detail: "ClientHello JA3 \(ja3) to \(pkt.destination):\(pkt.destinationPort ?? 443) matched offline intel.",
                    relatedPid: pkt.pid,
                    relatedPort: pkt.destinationPort,
                    relatedAddress: pkt.destination,
                    indicator: ja3,
                    detectedAt: pkt.timestamp
                ))
            }

            // 3. Cleartext Credentials (HTTP Auth header or FTP/Telnet ports)
            if let http = pkt.layers.first(where: { $0.protocolId == "http" }) {
                let isLoopback = pkt.destination == "127.0.0.1" || pkt.destination == "::1"
                if !isLoopback && http.fields.contains(where: {
                    $0.key.lowercased().contains("authorization") || $0.label.lowercased() == "authorization"
                }) {
                    emit(NetworkThreatFinding(
                        id: "cleartext-http|\(pkt.destination):\(pkt.destinationPort ?? 80)",
                        kind: .cleartextAuth,
                        severity: .high,
                        title: "Cleartext HTTP Authorization",
                        detail: "Unencrypted Authorization header sent to \(pkt.destination):\(pkt.destinationPort ?? 80).",
                        relatedPid: pkt.pid,
                        relatedPort: pkt.destinationPort,
                        relatedAddress: pkt.destination,
                        detectedAt: pkt.timestamp
                    ))
                }
            }

            // 4. Inbound TCP SYN Port Scan
            if let dp = pkt.destinationPort, let meta = pkt.tcpMeta, meta.isSYN && !meta.isACK {
                let isInbound = localIPs.isEmpty || localIPs.contains(pkt.destination)
                let srcIsLocal = localIPs.contains(pkt.source)
                if isInbound && !srcIsLocal {
                    var set = synPortsBySource[pkt.source] ?? []
                    set.insert(dp)
                    synPortsBySource[pkt.source] = set
                }
            }

            // 5. ARP Spoofing
            if let arp = pkt.layers.first(where: { $0.protocolId == "arp" }),
               let spa = arp.fields.first(where: { $0.key == "arp.src.proto_ipv4" })?.value,
               let sha = arp.fields.first(where: { $0.key == "arp.src.hw_mac" })?.value,
               spa != "0.0.0.0", sha != "00:00:00:00:00:00" {
                let normMAC = sha.lowercased()
                if let prevMAC = arpClaims[spa], prevMAC != normMAC {
                    emit(NetworkThreatFinding(
                        id: "arp-spoof|\(spa)|\(normMAC)",
                        kind: .arpSpoofing,
                        severity: .critical,
                        title: "ARP Spoofing Conflict: \(spa)",
                        detail: "IP \(spa) changed MAC claim from \(prevMAC) to \(normMAC).",
                        relatedAddress: spa,
                        indicator: normMAC,
                        detectedAt: pkt.timestamp
                    ))
                } else {
                    arpClaims[spa] = normMAC
                }
            }

            // 6. Packet-level C2 beaconing candidate tracking
            if pkt.destination != "127.0.0.1" && pkt.destination != "::1" && pkt.destinationPort != 123 {
                if pkt.topProtocol == "TCP" || pkt.topProtocol == "TLS" || pkt.topProtocol == "HTTP" || pkt.topProtocol == "HTTPS" {
                    let key = "\(pkt.source)->\(pkt.destination):\(pkt.destinationPort ?? 0)"
                    var entry = flowTimestamps[key] ?? (pkt.source, pkt.destination, pkt.destinationPort, pkt.pid, [])
                    if let last = entry.times.last {
                        if pkt.relativeSeconds - last >= 0.5 {
                            entry.times.append(pkt.relativeSeconds)
                        }
                    } else {
                        entry.times.append(pkt.relativeSeconds)
                    }
                    flowTimestamps[key] = entry
                }
            }
        }

        // Evaluate TCP SYN sweeps
        for (srcIP, ports) in synPortsBySource where ports.count >= 6 {
            let preview = ports.sorted().prefix(8).map(String.init).joined(separator: ", ")
            emit(NetworkThreatFinding(
                id: "syn-scan|\(srcIP)",
                kind: .inboundPortScan,
                severity: .high,
                title: "Inbound TCP SYN Port Scan from \(srcIP)",
                detail: "Probed \(ports.count) distinct destination ports (\(preview)\(ports.count > 8 ? ", …" : "")).",
                relatedAddress: srcIP
            ))
        }

        // Evaluate packet-level periodic beaconing (≥5 intervals, mean 1.5..600s, CV < 0.12)
        for (_, flow) in flowTimestamps where flow.times.count >= 6 {
            var intervals: [Double] = []
            intervals.reserveCapacity(flow.times.count - 1)
            for i in 1..<flow.times.count {
                intervals.append(flow.times[i] - flow.times[i - 1])
            }
            let (mean, stdDev) = meanAndStdDev(intervals)
            guard mean >= 1.5 && mean <= 600.0 else { continue }
            let cv = stdDev / mean
            if cv < 0.12 {
                emit(NetworkThreatFinding(
                    id: "beacon|\(flow.dst):\(flow.port ?? 0)",
                    kind: .c2Beaconing,
                    severity: .high,
                    title: "Periodic C2 Beaconing: \(flow.dst)",
                    detail: "Periodic callback every \(String(format: "%.1fs", mean)) (jitter \(String(format: "%.1f%%", cv * 100))) across \(intervals.count) intervals.",
                    relatedPid: flow.pid,
                    relatedPort: flow.port,
                    relatedAddress: flow.dst
                ))
            }
        }

        return findings.sorted { $0.severity > $1.severity }
    }
}

// MARK: - Stateful Live Beaconing & Wi-Fi Integrity Trackers

public final class BeaconingTracker: @unchecked Sendable {
    private struct FlowKey: Hashable {
        let processName: String
        let remoteAddress: String
        let remotePort: UInt16
    }

    private let lock = NSLock()
    private var previousActive: Set<FlowKey> = []
    private var arrivalHistory: [FlowKey: [TimeInterval]] = [:]
    private var flowPid: [FlowKey: Int32] = [:]
    private let maxSamplesPerFlow = 20

    public init() {}

    /// Records a live socket snapshot and flags flows whose re-opening intervals exhibit low jitter (CV < 0.12).
    public func recordSnapshot(
        connections: [NetworkConnection],
        at timestamp: Date = Date()
    ) -> [NetworkThreatFinding] {
        lock.lock()
        defer { lock.unlock() }

        let nowSec = timestamp.timeIntervalSince1970
        var currentActive = Set<FlowKey>()

        for conn in connections where conn.state == .established {
            let remote = conn.remoteAddress
            guard !remote.isEmpty, remote != "*", remote != "127.0.0.1", remote != "::1",
                  !remote.hasPrefix("127."), conn.remotePort != 123, conn.remotePort > 0 else {
                continue
            }
            let key = FlowKey(
                processName: conn.processName ?? "unknown",
                remoteAddress: remote,
                remotePort: conn.remotePort
            )
            currentActive.insert(key)
            if let pid = conn.pid { flowPid[key] = pid }
        }

        // Only record newly appeared connections so a single long-lived HTTPS stream isn't misread as beaconing.
        for key in currentActive where !previousActive.contains(key) {
            var times = arrivalHistory[key] ?? []
            times.append(nowSec)
            if times.count > maxSamplesPerFlow {
                times.removeFirst(times.count - maxSamplesPerFlow)
            }
            arrivalHistory[key] = times
        }
        previousActive = currentActive

        // Bound map growth
        if arrivalHistory.count > 1024 {
            let cutoff = nowSec - 1800
            arrivalHistory = arrivalHistory.filter { ($0.value.last ?? 0) >= cutoff }
        }

        return evaluateLocked(at: timestamp)
    }

    /// Feeds explicit event timestamps (primarily for deterministic unit testing and packet hooks).
    public func recordObservation(
        processName: String,
        remoteAddress: String,
        remotePort: UInt16,
        pid: Int32? = nil,
        at timestamp: Date
    ) -> [NetworkThreatFinding] {
        lock.lock()
        defer { lock.unlock() }
        let key = FlowKey(processName: processName, remoteAddress: remoteAddress, remotePort: remotePort)
        if let pid { flowPid[key] = pid }
        var times = arrivalHistory[key] ?? []
        times.append(timestamp.timeIntervalSince1970)
        if times.count > maxSamplesPerFlow {
            times.removeFirst(times.count - maxSamplesPerFlow)
        }
        arrivalHistory[key] = times
        return evaluateLocked(at: timestamp)
    }

    private func evaluateLocked(at timestamp: Date) -> [NetworkThreatFinding] {
        var findings: [NetworkThreatFinding] = []
        for (key, times) in arrivalHistory where times.count >= 6 {
            var intervals: [Double] = []
            intervals.reserveCapacity(times.count - 1)
            for i in 1..<times.count {
                let dt = times[i] - times[i - 1]
                if dt > 0 { intervals.append(dt) }
            }
            guard intervals.count >= 5 else { continue }
            let (mean, stdDev) = NetworkThreatAnalyzer.meanAndStdDev(intervals)
            guard mean >= 1.5 && mean <= 600.0 else { continue }
            let cv = stdDev / mean
            if cv < 0.12 {
                findings.append(NetworkThreatFinding(
                    id: "beacon-live|\(key.processName)|\(key.remoteAddress):\(key.remotePort)",
                    kind: .c2Beaconing,
                    severity: .high,
                    title: "C2 Beaconing Pattern: \(key.processName)",
                    detail: "Periodic callback to \(key.remoteAddress):\(key.remotePort) every \(String(format: "%.1fs", mean)) (jitter \(String(format: "%.1f%%", cv * 100))).",
                    relatedPid: flowPid[key],
                    relatedPort: key.remotePort,
                    relatedAddress: key.remoteAddress,
                    detectedAt: timestamp
                ))
            }
        }
        return findings
    }
}

public final class SpoofingAndScanTracker: @unchecked Sendable {
    private struct PinnedWiFi {
        var security: String
        var bssids: Set<String>
    }

    private let lock = NSLock()
    private var pinnedSSIDs: [String: PinnedWiFi] = [:]

    public init() {}

    /// Pins observed SSID security levels and alerts if a WPA2/WPA3 network downgrades to Open/None/WEP.
    public func checkWiFiIntegrity(report: WiFiAnalysisReport?) -> [NetworkThreatFinding] {
        guard let report else { return [] }
        lock.lock()
        defer { lock.unlock() }

        var findings: [NetworkThreatFinding] = []
        let now = Date()

        func isStrong(_ sec: String) -> Bool {
            let l = sec.lowercased()
            return l.contains("wpa2") || l.contains("wpa3")
        }
        func isWeakOrOpen(_ sec: String) -> Bool {
            let l = sec.lowercased()
            return l.contains("open") || l.contains("none") || l.contains("wep")
        }

        if let link = report.currentInterface,
           let ssid = link.ssid, !ssid.isEmpty,
           let sec = link.security, !sec.isEmpty {
            if let pinned = pinnedSSIDs[ssid] {
                if isStrong(pinned.security) && isWeakOrOpen(sec) {
                    findings.append(NetworkThreatFinding(
                        id: "wifi-downgrade|\(ssid)|\(sec)",
                        kind: .wifiEvilTwin,
                        severity: .critical,
                        title: "Wi-Fi Security Downgrade: \(ssid)",
                        detail: "SSID '\(ssid)' downgraded from \(pinned.security) to \(sec) — possible Evil-Twin AP.",
                        indicator: link.bssid,
                        detectedAt: now
                    ))
                }
                var updated = pinned
                if let bssid = link.bssid { updated.bssids.insert(bssid.lowercased()) }
                pinnedSSIDs[ssid] = updated
            } else {
                var set = Set<String>()
                if let bssid = link.bssid { set.insert(bssid.lowercased()) }
                pinnedSSIDs[ssid] = PinnedWiFi(security: sec, bssids: set)
            }
        }

        for net in report.nearbyNetworks {
            guard let ssid = net.ssid, !ssid.isEmpty, !net.security.isEmpty else { continue }
            let sec = net.security.joined(separator: ", ")
            if let pinned = pinnedSSIDs[ssid], isStrong(pinned.security) && isWeakOrOpen(sec) {
                findings.append(NetworkThreatFinding(
                    id: "wifi-eviltwin|\(ssid)|\(net.bssid ?? "unknown")",
                    kind: .wifiEvilTwin,
                    severity: .critical,
                    title: "Evil-Twin AP Detected: \(ssid)",
                    detail: "Nearby AP (\(net.bssid ?? "unknown BSSID")) advertises '\(ssid)' as \(sec) while pinned as \(pinned.security).",
                    indicator: net.bssid,
                    detectedAt: now
                ))
            }
        }

        return findings
    }
}
