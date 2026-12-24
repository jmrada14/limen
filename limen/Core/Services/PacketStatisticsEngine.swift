//
//  PacketStatisticsEngine.swift
//  limen
//
//  Wireshark-style statistics engine: Protocol Hierarchy, Conversations, Endpoints,
//  I/O Graphs (Accelerate vDSP-accelerated on macOS), and DNS/TLS/HTTP summaries.
//

import Foundation
#if os(macOS) && canImport(Accelerate)
import Accelerate
#endif

public struct ProtocolHierarchyEntry: Sendable, Codable, Equatable {
    public let protocolId: String
    public let depth: Int
    public let packets: Int
    public let packetPercent: Double
    public let bytes: Int
    public let bytePercent: Double
}

public struct ConversationEntry: Sendable, Codable, Equatable {
    public let transport: String
    public let endpointA: String
    public let endpointB: String
    public let packetsAtoB: Int
    public let bytesAtoB: Int
    public let packetsBtoA: Int
    public let bytesBtoA: Int
    public let totalPackets: Int
    public let totalBytes: Int
    public let durationSeconds: Double
    public let bitsPerSecond: Double
    public let processName: String?
}

public struct EndpointEntry: Sendable, Codable, Equatable {
    public let address: String
    public let txPackets: Int
    public let txBytes: Int
    public let rxPackets: Int
    public let rxBytes: Int
    public let totalPackets: Int
    public let totalBytes: Int
    public let peerCount: Int
    public let protocols: [String]
}

public struct IOGraphBucket: Sendable, Codable, Equatable {
    public let bucketIndex: Int
    public let startSeconds: Double
    public let endSeconds: Double
    public let packets: Int
    public let bytes: Int
    public let bytesPerSecond: Double
}

public struct DNSStatisticsSummary: Sendable, Codable, Equatable {
    public let queries: Int
    public let responses: Int
    public let rcodeCounts: [String: Int]
    public let qtypeCounts: [String: Int]
    public let avgResponseTimeMs: Double?
    public let maxResponseTimeMs: Double?
    public let topDomains: [String]
}

public struct TLSStatisticsSummary: Sendable, Codable, Equatable {
    public let clientHellos: Int
    public let serverHellos: Int
    public let versionCounts: [String: Int]
    public let topSNI: [String]
    public let alpnCounts: [String: Int]
    public let cipherCounts: [String: Int]
}

public struct HTTPStatisticsSummary: Sendable, Codable, Equatable {
    public let requests: Int
    public let responses: Int
    public let methodCounts: [String: Int]
    public let statusCounts: [String: Int]
    public let topHosts: [String]
}

public struct PacketStatisticsReport: Sendable, Codable {
    public let totalPackets: Int
    public let totalBytes: Int
    public let durationSeconds: Double
    public let avgBytesPerSecond: Double
    public let peakBytesPerSecond: Double
    public let protocolHierarchy: [ProtocolHierarchyEntry]
    public let conversations: [ConversationEntry]
    public let endpoints: [EndpointEntry]
    public let ioGraph: [IOGraphBucket]
    public let dns: DNSStatisticsSummary
    public let tls: TLSStatisticsSummary
    public let http: HTTPStatisticsSummary
}

public enum PacketStatisticsEngine {
    public static func analyze(
        packets: [DissectedPacket],
        ioBucketSeconds: Double? = nil,
        topLimit: Int = 20
    ) -> PacketStatisticsReport {
        guard !packets.isEmpty else {
            return PacketStatisticsReport(
                totalPackets: 0, totalBytes: 0, durationSeconds: 0,
                avgBytesPerSecond: 0, peakBytesPerSecond: 0,
                protocolHierarchy: [], conversations: [], endpoints: [], ioGraph: [],
                dns: DNSStatisticsSummary(queries: 0, responses: 0, rcodeCounts: [:], qtypeCounts: [:], avgResponseTimeMs: nil, maxResponseTimeMs: nil, topDomains: []),
                tls: TLSStatisticsSummary(clientHellos: 0, serverHellos: 0, versionCounts: [:], topSNI: [], alpnCounts: [:], cipherCounts: [:]),
                http: HTTPStatisticsSummary(requests: 0, responses: 0, methodCounts: [:], statusCounts: [:], topHosts: [])
            )
        }

        let totalPackets = packets.count
        let totalBytes = packets.reduce(0) { $0 + $1.wireLength }
        let minRel = packets.map(\.relativeSeconds).min() ?? 0
        let maxRel = packets.map(\.relativeSeconds).max() ?? minRel
        let duration = max(0, maxRel - minRel)

        // 1. Protocol Hierarchy Tree
        final class ProtoNode {
            let id: String
            var packets = 0
            var bytes = 0
            var children: [String: ProtoNode] = [:]
            init(_ id: String) { self.id = id }
        }
        let root = ProtoNode("root")
        for pkt in packets {
            var cur = root
            for layer in pkt.layers {
                let child = cur.children[layer.protocolId] ?? {
                    let n = ProtoNode(layer.protocolId)
                    cur.children[layer.protocolId] = n
                    return n
                }()
                child.packets += 1
                child.bytes += pkt.wireLength
                cur = child
            }
        }
        var hierarchy: [ProtocolHierarchyEntry] = []
        func walk(_ node: ProtoNode, depth: Int) {
            let sortedChildren = node.children.values.sorted {
                if $0.packets != $1.packets { return $0.packets > $1.packets }
                return $0.id < $1.id
            }
            for child in sortedChildren {
                hierarchy.append(ProtocolHierarchyEntry(
                    protocolId: child.id,
                    depth: depth,
                    packets: child.packets,
                    packetPercent: Double(child.packets) / Double(totalPackets) * 100.0,
                    bytes: child.bytes,
                    bytePercent: totalBytes > 0 ? (Double(child.bytes) / Double(totalBytes) * 100.0) : 0
                ))
                walk(child, depth: depth + 1)
            }
        }
        walk(root, depth: 0)

        // 2. Conversations & Endpoints
        struct ConvKey: Hashable { let transport: String; let a: String; let b: String }
        struct ConvAccum {
            var pAB = 0; var bAB = 0; var pBA = 0; var bBA = 0
            var first: Double; var last: Double; var proc: String?
        }
        struct EpAccum {
            var txP = 0; var txB = 0; var rxP = 0; var rxB = 0
            var peers: Set<String> = []; var protos: Set<String> = []
        }

        var convMap: [ConvKey: ConvAccum] = [:]
        convMap.reserveCapacity(min(packets.count, 1024))
        var epMap: [String: EpAccum] = [:]
        epMap.reserveCapacity(min(packets.count, 512))

        // 3. L7 Summaries
        var dnsQueries = 0; var dnsResponses = 0
        var dnsRcodes: [String: Int] = [:]; var dnsQtypes: [String: Int] = [:]; var dnsDomains: [String: Int] = [:]
        var dnsPending: [String: Double] = [:]; var dnsRTTs: [Double] = []

        var tlsClient = 0; var tlsServer = 0
        var tlsVersions: [String: Int] = [:]; var tlsSNI: [String: Int] = [:]
        var tlsALPN: [String: Int] = [:]; var tlsCiphers: [String: Int] = [:]

        var httpReqs = 0; var httpResps = 0
        var httpMethods: [String: Int] = [:]; var httpStatuses: [String: Int] = [:]; var httpHosts: [String: Int] = [:]

        for pkt in packets {
            // Endpoints
            if pkt.source != "-" && pkt.destination != "-" {
                var sEp = epMap[pkt.source] ?? EpAccum()
                sEp.txP += 1; sEp.txB += pkt.wireLength
                sEp.peers.insert(pkt.destination); sEp.protos.insert(pkt.topProtocol)
                epMap[pkt.source] = sEp

                var dEp = epMap[pkt.destination] ?? EpAccum()
                dEp.rxP += 1; dEp.rxB += pkt.wireLength
                dEp.peers.insert(pkt.source); dEp.protos.insert(pkt.topProtocol)
                epMap[pkt.destination] = dEp

                let isTCP = pkt.tcpMeta != nil || pkt.layers.contains(where: { $0.protocolId == "tcp" })
                let isUDP = !isTCP && pkt.layers.contains(where: { $0.protocolId == "udp" })
                if isTCP || isUDP, let sp = pkt.sourcePort, let dp = pkt.destinationPort {
                    let transport = isTCP ? "TCP" : "UDP"
                    let epS = "\(pkt.source):\(sp)"
                    let epD = "\(pkt.destination):\(dp)"
                    let ordered = epS <= epD ? (epS, epD) : (epD, epS)
                    let key = ConvKey(transport: transport, a: ordered.0, b: ordered.1)
                    var acc = convMap[key] ?? ConvAccum(first: pkt.relativeSeconds, last: pkt.relativeSeconds, proc: pkt.processName)
                    if epS == ordered.0 {
                        acc.pAB += 1; acc.bAB += pkt.wireLength
                    } else {
                        acc.pBA += 1; acc.bBA += pkt.wireLength
                    }
                    acc.first = min(acc.first, pkt.relativeSeconds)
                    acc.last = max(acc.last, pkt.relativeSeconds)
                    if acc.proc == nil { acc.proc = pkt.processName }
                    convMap[key] = acc
                }
            }

            // DNS
            if let dnsLayer = pkt.layers.first(where: { $0.protocolId == "dns" }) {
                let isResp = dnsLayer.fields.first(where: { $0.key == "dns.flags.response" })?.value == "1"
                let txid = dnsLayer.fields.first(where: { $0.key == "dns.id" })?.value ?? ""
                let pairKey = pkt.source <= pkt.destination
                    ? "\(txid)|\(pkt.source)|\(pkt.destination)"
                    : "\(txid)|\(pkt.destination)|\(pkt.source)"

                if isResp {
                    dnsResponses += 1
                    if let rcode = dnsLayer.fields.first(where: { $0.key == "dns.flags.rcode" })?.value {
                        dnsRcodes[rcode, default: 0] += 1
                    }
                    if let qTime = dnsPending.removeValue(forKey: pairKey) {
                        let deltaMs = max(0, (pkt.relativeSeconds - qTime) * 1000.0)
                        dnsRTTs.append(deltaMs)
                    }
                } else {
                    dnsQueries += 1
                    if !txid.isEmpty { dnsPending[pairKey] = pkt.relativeSeconds }
                    for f in dnsLayer.fields where f.key == "dns.qry.type" {
                        dnsQtypes[f.value, default: 0] += 1
                    }
                }
                for f in dnsLayer.fields where f.key == "dns.qry.name" {
                    dnsDomains[f.value, default: 0] += 1
                }
            }

            // TLS
            if let tlsLayer = pkt.layers.first(where: { $0.protocolId == "tls" }) {
                let hsType = tlsLayer.fields.first(where: { $0.key == "tls.handshake.type" })?.value ?? ""
                if hsType.hasPrefix("ClientHello") { tlsClient += 1 }
                if hsType.hasPrefix("ServerHello") { tlsServer += 1 }
                if let ver = tlsLayer.fields.first(where: { $0.key == "tls.handshake.extensions.supported_version" })?.value {
                    tlsVersions[ver, default: 0] += 1
                } else if let recVer = tlsLayer.fields.first(where: { $0.key == "tls.record.version" })?.value {
                    tlsVersions[recVer, default: 0] += 1
                }
                if let sni = tlsLayer.fields.first(where: { $0.key == "tls.handshake.extensions_server_name" })?.value {
                    tlsSNI[sni, default: 0] += 1
                }
                if let alpn = tlsLayer.fields.first(where: { $0.key == "tls.handshake.extensions_alpn_str" })?.value {
                    for item in alpn.split(separator: ",") {
                        tlsALPN[item.trimmingCharacters(in: .whitespaces), default: 0] += 1
                    }
                }
                if let cs = tlsLayer.fields.first(where: { $0.key == "tls.handshake.ciphersuite" })?.value {
                    tlsCiphers[cs, default: 0] += 1
                }
            }

            // HTTP
            if let httpLayer = pkt.layers.first(where: { $0.protocolId == "http" }) {
                if let method = httpLayer.fields.first(where: { $0.key == "http.request.method" })?.value {
                    httpReqs += 1
                    httpMethods[method, default: 0] += 1
                }
                if let code = httpLayer.fields.first(where: { $0.key == "http.response.code" })?.value {
                    httpResps += 1
                    httpStatuses[code, default: 0] += 1
                }
                if let host = httpLayer.fields.first(where: { $0.key == "http.header.host" })?.value {
                    httpHosts[host, default: 0] += 1
                }
            }
        }

        let conversations = convMap.map { key, acc -> ConversationEntry in
            let totP = acc.pAB + acc.pBA
            let totB = acc.bAB + acc.bBA
            let dur = max(0, acc.last - acc.first)
            let bps = dur > 0 ? (Double(totB) * 8.0 / dur) : 0
            return ConversationEntry(
                transport: key.transport,
                endpointA: key.a,
                endpointB: key.b,
                packetsAtoB: acc.pAB,
                bytesAtoB: acc.bAB,
                packetsBtoA: acc.pBA,
                bytesBtoA: acc.bBA,
                totalPackets: totP,
                totalBytes: totB,
                durationSeconds: dur,
                bitsPerSecond: bps,
                processName: acc.proc
            )
        }.sorted {
            if $0.totalBytes != $1.totalBytes { return $0.totalBytes > $1.totalBytes }
            return $0.totalPackets > $1.totalPackets
        }

        let endpoints = epMap.map { addr, acc in
            EndpointEntry(
                address: addr,
                txPackets: acc.txP, txBytes: acc.txB,
                rxPackets: acc.rxP, rxBytes: acc.rxB,
                totalPackets: acc.txP + acc.rxP,
                totalBytes: acc.txB + acc.rxB,
                peerCount: acc.peers.count,
                protocols: Array(acc.protos).sorted()
            )
        }.sorted {
            if $0.totalBytes != $1.totalBytes { return $0.totalBytes > $1.totalBytes }
            return $0.totalPackets > $1.totalPackets
        }

        // 4. I/O Graph Buckets + Accelerate vDSP avg/peak rates
        let bucketWidth = max(0.05, ioBucketSeconds ?? max(0.25, duration > 0 ? duration / 20.0 : 1.0))
        let bucketCount = max(1, Int(ceil((duration + 0.0001) / bucketWidth)))
        var bPkts = [Int](repeating: 0, count: bucketCount)
        var bBytes = [Int](repeating: 0, count: bucketCount)
        for pkt in packets {
            let idx = min(bucketCount - 1, max(0, Int((pkt.relativeSeconds - minRel) / bucketWidth)))
            bPkts[idx] += 1
            bBytes[idx] += pkt.wireLength
        }
        var ioGraph: [IOGraphBucket] = []
        ioGraph.reserveCapacity(bucketCount)
        var rates = [Double](repeating: 0, count: bucketCount)
        for i in 0..<bucketCount {
            let start = minRel + Double(i) * bucketWidth
            let rate = Double(bBytes[i]) / bucketWidth
            rates[i] = rate
            ioGraph.append(IOGraphBucket(
                bucketIndex: i,
                startSeconds: start,
                endSeconds: start + bucketWidth,
                packets: bPkts[i],
                bytes: bBytes[i],
                bytesPerSecond: rate
            ))
        }

        let (avgRate, peakRate) = computeRateStats(rates)

        let avgDNS: Double?
        let maxDNS: Double?
        if !dnsRTTs.isEmpty {
            avgDNS = dnsRTTs.reduce(0, +) / Double(dnsRTTs.count)
            maxDNS = dnsRTTs.max()
        } else {
            avgDNS = nil
            maxDNS = nil
        }

        return PacketStatisticsReport(
            totalPackets: totalPackets,
            totalBytes: totalBytes,
            durationSeconds: duration,
            avgBytesPerSecond: duration > 0 ? Double(totalBytes) / duration : avgRate,
            peakBytesPerSecond: peakRate,
            protocolHierarchy: hierarchy,
            conversations: Array(conversations.prefix(max(1, topLimit))),
            endpoints: Array(endpoints.prefix(max(1, topLimit))),
            ioGraph: ioGraph,
            dns: DNSStatisticsSummary(
                queries: dnsQueries,
                responses: dnsResponses,
                rcodeCounts: dnsRcodes,
                qtypeCounts: dnsQtypes,
                avgResponseTimeMs: avgDNS,
                maxResponseTimeMs: maxDNS,
                topDomains: topKeys(dnsDomains, limit: 10)
            ),
            tls: TLSStatisticsSummary(
                clientHellos: tlsClient,
                serverHellos: tlsServer,
                versionCounts: tlsVersions,
                topSNI: topKeys(tlsSNI, limit: 10),
                alpnCounts: tlsALPN,
                cipherCounts: tlsCiphers
            ),
            http: HTTPStatisticsSummary(
                requests: httpReqs,
                responses: httpResps,
                methodCounts: httpMethods,
                statusCounts: httpStatuses,
                topHosts: topKeys(httpHosts, limit: 10)
            )
        )
    }

    private static func computeRateStats(_ rates: [Double]) -> (avg: Double, peak: Double) {
        guard !rates.isEmpty else { return (0, 0) }
        #if os(macOS) && canImport(Accelerate)
        if rates.count >= 16 {
            var mean: Double = 0
            var peak: Double = 0
            vDSP_meanvD(rates, 1, &mean, vDSP_Length(rates.count))
            vDSP_maxvD(rates, 1, &peak, vDSP_Length(rates.count))
            return (mean, peak)
        }
        #endif
        let avg = rates.reduce(0, +) / Double(rates.count)
        let peak = rates.max() ?? 0
        return (avg, peak)
    }

    private static func topKeys(_ counts: [String: Int], limit: Int) -> [String] {
        counts.sorted { a, b in
            if a.value != b.value { return a.value > b.value }
            return a.key < b.key
        }.prefix(limit).map { "\($0.key) (\($0.value))" }
    }
}
