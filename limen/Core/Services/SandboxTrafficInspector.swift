//
//  SandboxTrafficInspector.swift
//  limen
//
//  "Glass-Box" live packet attribution, DNS/SNI/JA3/HTTP destination extraction,
//  Little-Snitch-style rule learning suggestions, vmnet bridge interface detection,
//  and automatic threat-triggered PF quarantine evaluation for Agent Sandboxes.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct SandboxObservedDestination: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let remoteIP: String
    public var hostname: String?
    public var ja3: String?
    public let port: UInt16?
    public let proto: String
    public var appProtocol: String
    public var packetCount: Int
    public var totalBytes: Int
    public var firstSeen: Date
    public var lastSeen: Date
    public var isThreatFlagged: Bool
    public var threatReason: String?

    /// Best rule target for 1-click `+ Allow` / `+ Block` (`hostname` when known from SNI/DNS/HTTP, else `remoteIP`).
    public var suggestedRuleTarget: String {
        if let hostname, SandboxNetworkPolicy.isValidHostname(hostname) {
            return hostname
        }
        return remoteIP
    }

    public var displayEndpoint: String {
        let label = hostname.map { "\($0) (\(remoteIP))" } ?? remoteIP
        if let port {
            return "\(label):\(port)/\(proto)"
        }
        return "\(label) (\(proto))"
    }
}

public struct SandboxTrafficAnalysisSummary: Codable, Equatable, Sendable {
    public let vmIP: String
    public let totalPackets: Int
    public let totalBytes: Int
    public let destinations: [SandboxObservedDestination]
    public let threats: [NetworkThreatFinding]
    public let shouldAutoQuarantine: Bool
    public let autoQuarantineReason: String?
}

public enum SandboxTrafficInspector {
    /// Auto-detects the macOS `bridge*` / `vmenet*` capture interface carrying traffic for a sandbox VM IP/gateway.
    nonisolated public static func detectCaptureInterface(
        gatewayIP: String?,
        vmIP: String?,
        availableDevices: [CaptureDeviceInfo] = []
    ) -> String {
        #if os(macOS)
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifaddrPtr) == 0, let head = ifaddrPtr {
            defer { freeifaddrs(head) }
            let vmPrefix = vmIP.flatMap { ip -> String? in
                let parts = ip.split(separator: ".")
                guard parts.count == 4 else { return nil }
                return "\(parts[0]).\(parts[1]).\(parts[2])."
            }

            var prefixMatch: String?
            var bridgeFallback: String?
            var cur: UnsafeMutablePointer<ifaddrs>? = head
            while let node = cur {
                let name = String(cString: node.pointee.ifa_name)
                let flags = Int32(node.pointee.ifa_flags)
                let isUp = (flags & IFF_UP) != 0
                if isUp, let sa = node.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET) {
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    let sin = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self)
                    var addr = sin.pointee.sin_addr
                    if inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil {
                        let ip = String(cString: buf)
                        if let gw = gatewayIP, !gw.isEmpty, ip == gw {
                            return name
                        }
                        if let pfx = vmPrefix, ip.hasPrefix(pfx) {
                            prefixMatch = name
                        }
                    }
                }
                if isUp && (name.hasPrefix("bridge10") || name.hasPrefix("vmenet")) && bridgeFallback == nil {
                    bridgeFallback = name
                }
                cur = node.pointee.ifa_next
            }
            if let prefixMatch { return prefixMatch }
            if let bridgeFallback { return bridgeFallback }
        }
        #endif

        if let bridgeDev = availableDevices.first(where: {
            $0.isUp && ($0.name.hasPrefix("bridge10") || $0.name.hasPrefix("vmenet"))
        }) {
            return bridgeDev.name
        }
        if let bridgeAny = availableDevices.first(where: { $0.isUp && $0.name.hasPrefix("bridge") }) {
            return bridgeAny.name
        }
        return "en0"
    }

    /// Analyzes dissected packets for a specific sandbox VM IP, extracting DNS/TLS-SNI/JA3/HTTP destinations
    /// for 1-click rule learning and checking NIDS + offline Threat Intel for auto-quarantine triggers.
    nonisolated public static func analyze(
        packets: [DissectedPacket],
        forVMIP rawVMIP: String,
        gatewayIP: String? = nil,
        resolvedHostnames: [String: String] = [:]
    ) -> SandboxTrafficAnalysisSummary {
        let vmIP = rawVMIP.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !vmIP.isEmpty else {
            return SandboxTrafficAnalysisSummary(
                vmIP: vmIP,
                totalPackets: 0,
                totalBytes: 0,
                destinations: [],
                threats: [],
                shouldAutoQuarantine: false,
                autoQuarantineReason: nil
            )
        }

        let matching = packets.filter { $0.source == vmIP || $0.destination == vmIP }
        guard !matching.isEmpty else {
            return SandboxTrafficAnalysisSummary(
                vmIP: vmIP,
                totalPackets: 0,
                totalBytes: 0,
                destinations: [],
                threats: [],
                shouldAutoQuarantine: false,
                autoQuarantineReason: nil
            )
        }

        // Map IP -> learned hostname from DNS answers, TLS SNI, HTTP Host, or reverse-DNS cache.
        var ipToHost = resolvedHostnames
        var dnsQueriedDomains: [String: (count: Int, bytes: Int, first: Date, last: Date)] = [:]

        for pkt in matching {
            for layer in pkt.layers {
                switch layer.protocolId {
                case "dns":
                    var qname: String?
                    var answers: [String] = []
                    for f in layer.fields {
                        if f.key == "dns.qry.name" && !f.value.isEmpty {
                            qname = f.value.lowercased()
                        } else if (f.key == "dns.a" || f.key == "dns.aaaa") && !f.value.isEmpty {
                            for token in f.value.split(separator: ",") {
                                let clean = token.trimmingCharacters(in: .whitespaces)
                                if !clean.isEmpty { answers.append(clean) }
                            }
                        }
                    }
                    if let q = qname {
                        for ansIP in answers {
                            ipToHost[ansIP] = q
                        }
                        if pkt.source == vmIP {
                            var entry = dnsQueriedDomains[q] ?? (0, 0, pkt.timestamp, pkt.timestamp)
                            entry.count += 1
                            entry.bytes += pkt.wireLength
                            if pkt.timestamp < entry.first { entry.first = pkt.timestamp }
                            if pkt.timestamp > entry.last { entry.last = pkt.timestamp }
                            dnsQueriedDomains[q] = entry
                        }
                    }
                case "tls":
                    if pkt.source == vmIP {
                        if let sni = layer.fields.first(where: { $0.key == "tls.handshake.extensions_server_name" })?.value,
                           !sni.isEmpty {
                            ipToHost[pkt.destination] = sni.lowercased()
                        }
                    }
                case "http":
                    if pkt.source == vmIP {
                        if let rawHost = layer.fields.first(where: { $0.key == "http.host" || $0.key == "http.header.host" })?.value,
                           !rawHost.isEmpty {
                            let hostOnly = rawHost.split(separator: ":").first.map(String.init) ?? rawHost
                            ipToHost[pkt.destination] = hostOnly.lowercased()
                        }
                    }
                default:
                    break
                }
            }
        }

        // Run passive NIDS + offline Threat Intel over the VM's packets.
        let nidsThreats = NetworkThreatAnalyzer.analyzePackets(matching)
        var flaggedIPs: [String: String] = [:]
        var flaggedDomains: [String: String] = [:]
        var quarantineTrigger: String? = nil

        for threat in nidsThreats {
            if let addr = threat.relatedAddress {
                flaggedIPs[addr] = threat.title
            }
            if threat.severity >= .high && quarantineTrigger == nil {
                quarantineTrigger = "\(threat.kind.rawValue): \(threat.title)"
            }
        }

        // Check offline Threat Intel IOCs against every remote IP, learned domain, and JA3 seen from the VM.
        for (ip, host) in ipToHost {
            if let entry = ThreatIntelService.shared.matchDomain(host) {
                flaggedDomains[host] = "IOC: \(entry.label)"
                flaggedIPs[ip] = "IOC: \(entry.label)"
                if quarantineTrigger == nil {
                    quarantineTrigger = "Threat Intel Hit (\(host)): \(entry.label)"
                }
            }
        }

        var destMap: [String: SandboxObservedDestination] = [:]
        var totalBytes = 0

        for pkt in matching {
            totalBytes += pkt.wireLength
            let isOutbound = (pkt.source == vmIP)
            let remoteIP = isOutbound ? pkt.destination : pkt.source
            guard !remoteIP.isEmpty, remoteIP != vmIP else { continue }

            let remotePort = isOutbound ? pkt.destinationPort : pkt.sourcePort
            let hasTCP = pkt.layers.contains(where: { $0.protocolId == "tcp" })
            let hasUDP = pkt.layers.contains(where: { $0.protocolId == "udp" })
            let proto = hasTCP ? "tcp" : (hasUDP ? "udp" : pkt.topProtocol.lowercased())

            if let entry = ThreatIntelService.shared.matchIP(remoteIP) {
                flaggedIPs[remoteIP] = "IOC: \(entry.label)"
                if quarantineTrigger == nil {
                    quarantineTrigger = "Threat Intel Hit (\(remoteIP)): \(entry.label)"
                }
            }

            var packetJA3: String? = nil
            if let tlsLayer = pkt.layers.first(where: { $0.protocolId == "tls" }),
               let ja3 = tlsLayer.fields.first(where: { $0.key == "tls.handshake.ja3" })?.value,
               !ja3.isEmpty {
                packetJA3 = ja3
                if let entry = ThreatIntelService.shared.matchJA3(ja3) {
                    flaggedIPs[remoteIP] = "Malicious JA3: \(entry.label)"
                    if quarantineTrigger == nil {
                        quarantineTrigger = "Malicious TLS JA3 (\(ja3.prefix(12))…): \(entry.label)"
                    }
                }
            }

            // Skip pure gateway DNS packets as raw IP rows when we already surface queried domains cleanly below,
            // unless it's non-53 traffic to the gateway.
            if let gw = gatewayIP, remoteIP == gw, remotePort == 53, !dnsQueriedDomains.isEmpty {
                continue
            }

            let host = ipToHost[remoteIP]
            let key = "\(host ?? remoteIP):\(remotePort ?? 0)/\(proto)"
            let threatNote = flaggedIPs[remoteIP] ?? (host.flatMap { flaggedDomains[$0] })

            if var existing = destMap[key] {
                existing.packetCount += 1
                existing.totalBytes += pkt.wireLength
                if pkt.timestamp < existing.firstSeen { existing.firstSeen = pkt.timestamp }
                if pkt.timestamp > existing.lastSeen { existing.lastSeen = pkt.timestamp }
                if existing.hostname == nil, let host { existing.hostname = host }
                if existing.ja3 == nil, let packetJA3 { existing.ja3 = packetJA3 }
                if let threatNote {
                    existing.isThreatFlagged = true
                    existing.threatReason = threatNote
                }
                destMap[key] = existing
            } else {
                destMap[key] = SandboxObservedDestination(
                    id: key,
                    remoteIP: remoteIP,
                    hostname: host,
                    ja3: packetJA3,
                    port: remotePort,
                    proto: (proto == "tcp" || proto == "udp") ? proto : "any",
                    appProtocol: pkt.topProtocol.uppercased(),
                    packetCount: 1,
                    totalBytes: pkt.wireLength,
                    firstSeen: pkt.timestamp,
                    lastSeen: pkt.timestamp,
                    isThreatFlagged: threatNote != nil,
                    threatReason: threatNote
                )
            }
        }

        // Also surface DNS-queried domains that haven't opened a TCP/UDP data socket yet (e.g. blocked or NXDOMAIN).
        let coveredHosts = Set(destMap.values.compactMap(\.hostname))
        for (domain, meta) in dnsQueriedDomains where !coveredHosts.contains(domain) {
            if let entry = ThreatIntelService.shared.matchDomain(domain) {
                flaggedDomains[domain] = "IOC: \(entry.label)"
                if quarantineTrigger == nil {
                    quarantineTrigger = "Threat Intel DNS Hit (\(domain)): \(entry.label)"
                }
            }
            let key = "dns:\(domain):443/tcp"
            let threatNote = flaggedDomains[domain]
            destMap[key] = SandboxObservedDestination(
                id: key,
                remoteIP: gatewayIP ?? "dns",
                hostname: domain,
                ja3: nil,
                port: 443,
                proto: "tcp",
                appProtocol: "DNS",
                packetCount: meta.count,
                totalBytes: meta.bytes,
                firstSeen: meta.first,
                lastSeen: meta.last,
                isThreatFlagged: threatNote != nil,
                threatReason: threatNote
            )
        }

        let sortedDestinations = destMap.values.sorted { lhs, rhs in
            if lhs.isThreatFlagged != rhs.isThreatFlagged { return lhs.isThreatFlagged && !rhs.isThreatFlagged }
            if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
            return lhs.displayEndpoint < rhs.displayEndpoint
        }

        return SandboxTrafficAnalysisSummary(
            vmIP: vmIP,
            totalPackets: matching.count,
            totalBytes: totalBytes,
            destinations: sortedDestinations,
            threats: nidsThreats,
            shouldAutoQuarantine: quarantineTrigger != nil,
            autoQuarantineReason: quarantineTrigger
        )
    }
}
