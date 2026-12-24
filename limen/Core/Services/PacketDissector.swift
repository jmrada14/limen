//
//  PacketDissector.swift
//  limen
//
//  Zero-copy, bounds-checked L2-L7 protocol dissector (incl. macOS DLT_PKTAP)
//  and Wireshark-style hex/ASCII dump formatter.
//

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum HexDumpFormatter {
    private static let hexLUT: [UInt8] = Array("0123456789abcdef".utf8)

    /// Formats bytes into Wireshark's classic 16-byte-per-line hex + ASCII layout.
    public static func format(_ data: Data, maxBytes: Int? = nil) -> String {
        let total = maxBytes.map { min(data.count, max(0, $0)) } ?? data.count
        guard total > 0 else { return "" }

        let lineCount = (total + 15) / 16
        let trailer = (maxBytes != nil && data.count > maxBytes!)
            ? "\n... (\(data.count - maxBytes!) more bytes truncated)"
            : ""

        let estimatedBytes = lineCount * 78 + trailer.utf8.count
        var out: [UInt8] = []
        out.reserveCapacity(estimatedBytes)
        let lut = hexLUT

        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            var offset = 0
            while offset < total {
                if offset > 0 { out.append(0x0A) } // '\n'
                let lineEnd = min(total, offset + 16)

                // 4+ hex digit offset
                if offset <= 0xFFFF {
                    out.append(lut[(offset >> 12) & 0xF])
                    out.append(lut[(offset >> 8) & 0xF])
                    out.append(lut[(offset >> 4) & 0xF])
                    out.append(lut[offset & 0xF])
                } else {
                    let offHex = String(offset, radix: 16)
                    out.append(contentsOf: offHex.utf8)
                }
                out.append(0x20); out.append(0x20) // "  "

                for i in 0..<16 {
                    if i == 8 { out.append(0x20) }
                    if offset + i < lineEnd {
                        let b = Int(base[offset + i])
                        out.append(lut[b >> 4])
                        out.append(lut[b & 0xF])
                        out.append(0x20)
                    } else {
                        out.append(0x20); out.append(0x20); out.append(0x20)
                    }
                }

                out.append(0x20); out.append(0x20) // "  "

                for i in 0..<16 {
                    if offset + i < lineEnd {
                        let b = base[offset + i]
                        out.append((b >= 0x20 && b <= 0x7E) ? b : 0x2E) // '.'
                    }
                }
                offset += 16
            }
        }

        if !trailer.isEmpty {
            out.append(contentsOf: trailer.utf8)
        }
        return String(decoding: out, as: UTF8.self)
    }
}

public enum PacketDissector {
    private static let hexLUT: [UInt8] = Array("0123456789abcdef".utf8)

    private static let tcpFlagsNameTable: [String] = (0..<256).map { byte in
        var names: [String] = []
        if (byte & 0x01) != 0 { names.append("FIN") }
        if (byte & 0x02) != 0 { names.append("SYN") }
        if (byte & 0x04) != 0 { names.append("RST") }
        if (byte & 0x08) != 0 { names.append("PSH") }
        if (byte & 0x10) != 0 { names.append("ACK") }
        if (byte & 0x20) != 0 { names.append("URG") }
        if (byte & 0x40) != 0 { names.append("ECE") }
        if (byte & 0x80) != 0 { names.append("CWR") }
        return names.isEmpty ? "NONE" : names.joined(separator: ", ")
    }

    private static let tcpFlagsFieldTable: [String] = (0..<256).map { byte in
        "[\(tcpFlagsNameTable[byte])] (\(hexU8(UInt8(byte))))"
    }

    private static let sensitiveHTTPHeaders: Set<String> = [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
    ]

    public static func dissect(_ raw: RawCapturedPacket) -> DissectedPacket {
        raw.bytes.withUnsafeBytes { rawBuf in
            dissectBuffer(raw: raw, bytes: PacketBytes(raw: rawBuf))
        }
    }

    private static func dissectBuffer(raw: RawCapturedPacket, bytes: PacketBytes) -> DissectedPacket {
        var layers: [ProtocolLayer] = []
        layers.reserveCapacity(6)

        var source = "-"
        var destination = "-"
        var srcPort: UInt16?
        var dstPort: UInt16?
        var tcpMeta: TCPPacketMeta?
        var effectivePid = raw.pid
        var effectiveProcName = raw.processName
        var effectiveLinkType = raw.linkType
        var topProtocol = DataLinkType(rawValue: raw.linkType).displayName
        var info = "\(raw.capturedLength) bytes"
        var l2Offset = 0

        var pktapLayer: ProtocolLayer?

        // Optional macOS XNU DLT_PKTAP (149 / 258) encapsulation carrying kernel PID & comm.
        if (raw.linkType == DataLinkType.pktap.rawValue || raw.linkType == DataLinkType.pktapAlt.rawValue),
           bytes.count >= 40 {
            let flags = bytes.readUInt32LE(at: 36) ?? 0
            let isV2 = (flags & 0x0008_0000) != 0
            if !isV2 {
                let pthLen = Int(bytes.readUInt32LE(at: 0) ?? 0)
                if pthLen >= 56 && pthLen <= bytes.count {
                    let innerDLT = Int32(bitPattern: bytes.readUInt32LE(at: 8) ?? 1)
                    let ifname = bytes.asciiString(12..<36, stopAtNull: true)
                    let pidRaw = Int32(bitPattern: bytes.readUInt32LE(at: 52) ?? 0)
                    let commEnd = min(pthLen, 73)
                    let comm = bytes.asciiString(56..<commEnd, stopAtNull: true)
                    let dir = (flags & 0x0000_0001) != 0 ? "IN" : ((flags & 0x0000_0002) != 0 ? "OUT" : "UNKNOWN")
                    let isRexmit = (flags & 0x0000_8000) != 0

                    if pidRaw > 0 { effectivePid = pidRaw }
                    if !comm.isEmpty { effectiveProcName = comm }
                    effectiveLinkType = innerDLT
                    l2Offset = pthLen

                    var pktapFields: [ProtocolField] = [
                        ProtocolField(key: "pktap.ifname", label: "Interface", value: ifname.isEmpty ? "-" : ifname, span: ByteSpan(offset: 12, length: 24)),
                        ProtocolField(key: "pktap.direction", label: "Direction", value: dir, span: ByteSpan(offset: 36, length: 4)),
                        ProtocolField(key: "pktap.dlt", label: "Inner DLT", value: DataLinkType(rawValue: innerDLT).displayName, span: ByteSpan(offset: 8, length: 4)),
                    ]
                    if pidRaw > 0 {
                        pktapFields.append(ProtocolField(key: "pktap.pid", label: "Process PID", value: "\(pidRaw)", span: ByteSpan(offset: 52, length: 4)))
                    }
                    if !comm.isEmpty {
                        pktapFields.append(ProtocolField(key: "pktap.comm", label: "Process Name", value: comm, span: ByteSpan(offset: 56, length: max(0, commEnd - 56))))
                    }
                    if isRexmit {
                        pktapFields.append(ProtocolField(key: "pktap.rexmit", label: "Kernel Retransmission", value: "1", span: ByteSpan(offset: 36, length: 4)))
                    }
                    pktapLayer = ProtocolLayer(
                        protocolId: "pktap",
                        title: "PKTAP (Darwin), If: \(ifname), Dir: \(dir)\(comm.isEmpty ? "" : ", Proc: \(comm)")",
                        span: ByteSpan(offset: 0, length: pthLen),
                        fields: pktapFields
                    )
                    topProtocol = DataLinkType(rawValue: innerDLT).displayName
                }
            }
        }

        // Layer 1: Frame metadata (appended first for canonical Wireshark tree order).
        var frameFields: [ProtocolField] = []
        frameFields.reserveCapacity(7)
        frameFields.append(ProtocolField(key: "frame.number", label: "Frame Number", value: "\(raw.number)"))
        frameFields.append(ProtocolField(key: "frame.time_relative", label: "Time Relative", value: formatRelativeSeconds(raw.relativeSeconds, suffix: " s")))
        frameFields.append(ProtocolField(key: "frame.len", label: "Frame Length", value: "\(raw.wireLength) bytes on wire"))
        frameFields.append(ProtocolField(key: "frame.cap_len", label: "Capture Length", value: "\(raw.capturedLength) bytes captured"))
        frameFields.append(ProtocolField(key: "frame.dlt", label: "Link Type", value: DataLinkType(rawValue: raw.linkType).displayName))
        if let pid = effectivePid {
            frameFields.append(ProtocolField(key: "proc.pid", label: "Process PID", value: "\(pid)"))
        }
        if let procName = effectiveProcName {
            frameFields.append(ProtocolField(key: "proc.name", label: "Process Name", value: procName))
        }
        layers.append(ProtocolLayer(
            protocolId: "frame",
            title: "Frame \(raw.number): \(raw.wireLength) bytes on wire, \(raw.capturedLength) bytes captured",
            span: ByteSpan(offset: 0, length: bytes.count),
            fields: frameFields
        ))
        if let pktapLayer {
            layers.append(pktapLayer)
        }

        // Layer 2: Data Link
        var l3Offset = l2Offset
        var etherType: UInt16?

        switch effectiveLinkType {
        case DataLinkType.ethernet.rawValue:
            if bytes.count - l2Offset >= 14 {
                let dstMAC = bytes.macString(at: l2Offset)
                let srcMAC = bytes.macString(at: l2Offset + 6)
                source = srcMAC
                destination = dstMAC
                let origEthType = bytes.readUInt16BE(at: l2Offset + 12) ?? 0
                etherType = origEthType
                l3Offset = l2Offset + 14

                layers.append(ProtocolLayer(
                    protocolId: "eth",
                    title: "Ethernet II, Src: \(srcMAC), Dst: \(dstMAC)",
                    span: ByteSpan(offset: l2Offset, length: 14),
                    fields: [
                        ProtocolField(key: "eth.dst", label: "Destination", value: dstMAC, span: ByteSpan(offset: l2Offset, length: 6)),
                        ProtocolField(key: "eth.src", label: "Source", value: srcMAC, span: ByteSpan(offset: l2Offset + 6, length: 6)),
                        ProtocolField(key: "eth.type", label: "EtherType", value: "\(hexU16(origEthType)) (\(etherTypeName(origEthType)))", span: ByteSpan(offset: l2Offset + 12, length: 2)),
                    ]
                ))

                var vlanTags = 0
                while (etherType == 0x8100 || etherType == 0x88A8), l3Offset + 4 <= bytes.count, vlanTags < 2 {
                    let tci = bytes.readUInt16BE(at: l3Offset) ?? 0
                    let nextType = bytes.readUInt16BE(at: l3Offset + 2) ?? 0
                    let pcp = (tci >> 13) & 0x7
                    let vid = tci & 0x0FFF
                    layers.append(ProtocolLayer(
                        protocolId: "vlan",
                        title: "802.1Q Virtual LAN, PRI: \(pcp), ID: \(vid)",
                        span: ByteSpan(offset: l3Offset, length: 4),
                        fields: [
                            ProtocolField(key: "vlan.priority", label: "Priority (PCP)", value: "\(pcp)", span: ByteSpan(offset: l3Offset, length: 2)),
                            ProtocolField(key: "vlan.id", label: "VLAN ID", value: "\(vid)", span: ByteSpan(offset: l3Offset, length: 2)),
                            ProtocolField(key: "vlan.etype", label: "Type", value: hexU16(nextType), span: ByteSpan(offset: l3Offset + 2, length: 2)),
                        ]
                    ))
                    etherType = nextType
                    l3Offset += 4
                    vlanTags += 1
                }
            }

        case DataLinkType.null.rawValue, DataLinkType.bsdLoop.rawValue:
            if bytes.count - l2Offset >= 4 {
                let isLoop = effectiveLinkType == DataLinkType.bsdLoop.rawValue
                let fam = isLoop ? (bytes.readUInt32BE(at: l2Offset) ?? 0) : (bytes.readUInt32LE(at: l2Offset) ?? 0)
                if fam == 2 {
                    etherType = 0x0800
                } else if fam == 10 || fam == 24 || fam == 28 || fam == 30 {
                    etherType = 0x86DD
                }
                l3Offset = l2Offset + 4
                layers.append(ProtocolLayer(
                    protocolId: "null",
                    title: "Null/Loopback, Family: \(fam)",
                    span: ByteSpan(offset: l2Offset, length: 4),
                    fields: [ProtocolField(key: "null.family", label: "Address Family", value: "\(fam)", span: ByteSpan(offset: l2Offset, length: 4))]
                ))
            }

        case DataLinkType.rawIP.rawValue, DataLinkType.rawIPAlt.rawValue:
            if l2Offset < bytes.count {
                let ver = bytes[l2Offset] >> 4
                if ver == 4 { etherType = 0x0800 }
                else if ver == 6 { etherType = 0x86DD }
            }
            l3Offset = l2Offset

        case DataLinkType.linuxSLL.rawValue:
            if bytes.count - l2Offset >= 16 {
                etherType = bytes.readUInt16BE(at: l2Offset + 14)
                l3Offset = l2Offset + 16
                layers.append(ProtocolLayer(
                    protocolId: "sll",
                    title: "Linux cooked capture v1",
                    span: ByteSpan(offset: l2Offset, length: 16),
                    fields: [ProtocolField(key: "sll.etype", label: "Protocol", value: hexU16(etherType ?? 0), span: ByteSpan(offset: l2Offset + 14, length: 2))]
                ))
            }

        case DataLinkType.linuxSLL2.rawValue:
            if bytes.count - l2Offset >= 20 {
                etherType = bytes.readUInt16BE(at: l2Offset)
                l3Offset = l2Offset + 20
                layers.append(ProtocolLayer(
                    protocolId: "sll2",
                    title: "Linux cooked capture v2",
                    span: ByteSpan(offset: l2Offset, length: 20),
                    fields: [ProtocolField(key: "sll2.etype", label: "Protocol", value: hexU16(etherType ?? 0), span: ByteSpan(offset: l2Offset, length: 2))]
                ))
            }

        default:
            break
        }

        // Layer 3: Network
        var l4Offset = bytes.count
        var l4End = bytes.count
        var l4Proto: UInt8?
        var isFragmented = false

        if let et = etherType {
            switch et {
            case 0x0806: // ARP
                topProtocol = "ARP"
                if let arp = dissectARP(bytes, offset: l3Offset) {
                    layers.append(arp.layer)
                    source = arp.srcIP
                    destination = arp.dstIP
                    info = arp.summary
                }

            case 0x0800: // IPv4
                topProtocol = "IPv4"
                if bytes.count - l3Offset >= 20 {
                    let verIHL = bytes[l3Offset]
                    let ihl = Int(verIHL & 0x0F) * 4
                    if ihl >= 20 && l3Offset + ihl <= bytes.count {
                        let dscpEcn = bytes[l3Offset + 1]
                        let totalLen = Int(bytes.readUInt16BE(at: l3Offset + 2) ?? 0)
                        let ident = bytes.readUInt16BE(at: l3Offset + 4) ?? 0
                        let flagsFrag = bytes.readUInt16BE(at: l3Offset + 6) ?? 0
                        let df = (flagsFrag & 0x4000) != 0
                        let mf = (flagsFrag & 0x2000) != 0
                        let fragOffset = (flagsFrag & 0x1FFF) * 8
                        let ttl = bytes[l3Offset + 8]
                        let proto = bytes[l3Offset + 9]
                        let checksum = bytes.readUInt16BE(at: l3Offset + 10) ?? 0
                        let srcIP = bytes.ipv4String(at: l3Offset + 12)
                        let dstIP = bytes.ipv4String(at: l3Offset + 16)

                        source = srcIP
                        destination = dstIP
                        l4Proto = proto
                        l4Offset = l3Offset + ihl
                        l4End = totalLen >= ihl ? min(bytes.count, l3Offset + totalLen) : bytes.count
                        isFragmented = mf || fragOffset > 0
                        info = "Proto \(ipProtocolName(proto)), TTL \(ttl), Len \(totalLen)"

                        layers.append(ProtocolLayer(
                            protocolId: "ip",
                            title: "Internet Protocol Version 4, Src: \(srcIP), Dst: \(dstIP)",
                            span: ByteSpan(offset: l3Offset, length: ihl),
                            fields: [
                                ProtocolField(key: "ip.version", label: "Version", value: "4", span: ByteSpan(offset: l3Offset, length: 1)),
                                ProtocolField(key: "ip.hdr_len", label: "Header Length", value: "\(ihl) bytes", span: ByteSpan(offset: l3Offset, length: 1)),
                                ProtocolField(key: "ip.dsfield", label: "DSCP / ECN", value: "DSCP \(dscpEcn >> 2), ECN \(dscpEcn & 0x3)", span: ByteSpan(offset: l3Offset + 1, length: 1)),
                                ProtocolField(key: "ip.len", label: "Total Length", value: "\(totalLen)", span: ByteSpan(offset: l3Offset + 2, length: 2)),
                                ProtocolField(key: "ip.id", label: "Identification", value: hexU16(ident), span: ByteSpan(offset: l3Offset + 4, length: 2)),
                                ProtocolField(key: "ip.flags", label: "Flags", value: "DF=\(df ? 1 : 0) MF=\(mf ? 1 : 0) FragOffset=\(fragOffset)", span: ByteSpan(offset: l3Offset + 6, length: 2)),
                                ProtocolField(key: "ip.ttl", label: "Time to Live", value: "\(ttl)", span: ByteSpan(offset: l3Offset + 8, length: 1)),
                                ProtocolField(key: "ip.proto", label: "Protocol", value: "\(ipProtocolName(proto)) (\(proto))", span: ByteSpan(offset: l3Offset + 9, length: 1)),
                                ProtocolField(key: "ip.checksum", label: "Header Checksum", value: hexU16(checksum), span: ByteSpan(offset: l3Offset + 10, length: 2)),
                                ProtocolField(key: "ip.src", label: "Source Address", value: srcIP, span: ByteSpan(offset: l3Offset + 12, length: 4)),
                                ProtocolField(key: "ip.dst", label: "Destination Address", value: dstIP, span: ByteSpan(offset: l3Offset + 16, length: 4)),
                            ]
                        ))
                    }
                }

            case 0x86DD: // IPv6
                topProtocol = "IPv6"
                if bytes.count - l3Offset >= 40 {
                    let firstWord = bytes.readUInt32BE(at: l3Offset) ?? 0
                    let trafficClass = (firstWord >> 20) & 0xFF
                    let flowLabel = firstWord & 0x000F_FFFF
                    let payloadLen = Int(bytes.readUInt16BE(at: l3Offset + 4) ?? 0)
                    var nextHeader = bytes[l3Offset + 6]
                    let hopLimit = bytes[l3Offset + 7]
                    let srcIP = formatIPv6(bytes, at: l3Offset + 8)
                    let dstIP = formatIPv6(bytes, at: l3Offset + 24)

                    source = srcIP
                    destination = dstIP
                    var cursor = l3Offset + 40
                    let maxEnd = min(bytes.count, l3Offset + 40 + payloadLen)

                    var extHops = 0
                    while extHops < 8 && cursor < maxEnd {
                        if nextHeader == 0 || nextHeader == 43 || nextHeader == 60 {
                            guard cursor + 2 <= maxEnd else { break }
                            let nh = bytes[cursor]
                            let extLen = (Int(bytes[cursor + 1]) + 1) * 8
                            guard extLen >= 8, cursor + extLen <= maxEnd else { break }
                            nextHeader = nh
                            cursor += extLen
                        } else if nextHeader == 44 {
                            guard cursor + 8 <= maxEnd else { break }
                            let nh = bytes[cursor]
                            let fragInfo = bytes.readUInt16BE(at: cursor + 2) ?? 0
                            if (fragInfo & 0xFFF9) != 0 { isFragmented = true }
                            nextHeader = nh
                            cursor += 8
                        } else {
                            break
                        }
                        extHops += 1
                    }

                    l4Proto = nextHeader
                    l4Offset = cursor
                    l4End = maxEnd
                    info = "Next \(ipProtocolName(nextHeader)), HopLimit \(hopLimit), Len \(payloadLen)"

                    layers.append(ProtocolLayer(
                        protocolId: "ipv6",
                        title: "Internet Protocol Version 6, Src: \(srcIP), Dst: \(dstIP)",
                        span: ByteSpan(offset: l3Offset, length: 40),
                        fields: [
                            ProtocolField(key: "ipv6.version", label: "Version", value: "6", span: ByteSpan(offset: l3Offset, length: 1)),
                            ProtocolField(key: "ipv6.tclass", label: "Traffic Class", value: hexU8(UInt8(truncatingIfNeeded: trafficClass)), span: ByteSpan(offset: l3Offset, length: 2)),
                            ProtocolField(key: "ipv6.flow", label: "Flow Label", value: hexU20(flowLabel), span: ByteSpan(offset: l3Offset + 1, length: 3)),
                            ProtocolField(key: "ipv6.plen", label: "Payload Length", value: "\(payloadLen)", span: ByteSpan(offset: l3Offset + 4, length: 2)),
                            ProtocolField(key: "ipv6.nxt", label: "Next Header", value: "\(ipProtocolName(nextHeader)) (\(nextHeader))", span: ByteSpan(offset: l3Offset + 6, length: 1)),
                            ProtocolField(key: "ipv6.hlim", label: "Hop Limit", value: "\(hopLimit)", span: ByteSpan(offset: l3Offset + 7, length: 1)),
                            ProtocolField(key: "ipv6.src", label: "Source Address", value: srcIP, span: ByteSpan(offset: l3Offset + 8, length: 16)),
                            ProtocolField(key: "ipv6.dst", label: "Destination Address", value: dstIP, span: ByteSpan(offset: l3Offset + 24, length: 16)),
                        ]
                    ))
                }

            default:
                info = "EtherType \(hexU16(et))"
            }
        }

        // Layer 4: Transport
        if !isFragmented, let proto = l4Proto, l4Offset < l4End {
            switch proto {
            case 6: // TCP
                if let tcp = dissectTCP(bytes, offset: l4Offset, end: l4End) {
                    layers.append(tcp.layer)
                    srcPort = tcp.srcPort
                    dstPort = tcp.dstPort
                    tcpMeta = tcp.meta
                    topProtocol = "TCP"
                    info = tcp.summary
                    let appOffset = tcp.payloadOffset

                    if appOffset < l4End {
                        if let tls = dissectTLS(bytes, offset: appOffset, end: l4End) {
                            layers.append(tls.layer)
                            topProtocol = "TLS"
                            info = tls.summary
                        } else if let http = dissectHTTP(bytes, offset: appOffset, end: l4End) {
                            layers.append(http.layer)
                            topProtocol = http.isWebSocketUpgrade ? "WebSocket" : "HTTP"
                            info = http.summary
                        } else if let ssh = ExtendedProtocolDissectors.dissectSSH(bytes, offset: appOffset, end: l4End) {
                            layers.append(ssh.layer)
                            topProtocol = ssh.protocolName
                            info = ssh.summary
                        } else if (tcp.srcPort == 53 || tcp.dstPort == 53), l4End - appOffset >= 14 {
                            let dnsLen = Int(bytes.readUInt16BE(at: appOffset) ?? 0)
                            let dnsStart = appOffset + 2
                            let dnsEnd = min(l4End, dnsStart + dnsLen)
                            if dnsLen >= 12, let dns = dissectDNS(bytes, offset: dnsStart, end: dnsEnd, isMDNS: false) {
                                layers.append(dns.layer)
                                topProtocol = "DNS"
                                info = dns.summary
                            }
                        } else if let ws = ExtendedProtocolDissectors.dissectWebSocket(bytes, offset: appOffset, end: l4End, srcPort: tcp.srcPort, dstPort: tcp.dstPort) {
                            layers.append(ws.layer)
                            topProtocol = ws.protocolName
                            info = ws.summary
                        }
                    }
                }

            case 17: // UDP
                if let udp = dissectUDP(bytes, offset: l4Offset, end: l4End) {
                    layers.append(udp.layer)
                    srcPort = udp.srcPort
                    dstPort = udp.dstPort
                    topProtocol = "UDP"
                    info = udp.summary
                    let appOffset = udp.payloadOffset

                    if appOffset < l4End {
                        let isDNS = udp.srcPort == 53 || udp.dstPort == 53
                        let isMDNS = udp.srcPort == 5353 || udp.dstPort == 5353
                        if (isDNS || isMDNS), let dns = dissectDNS(bytes, offset: appOffset, end: l4End, isMDNS: isMDNS) {
                            layers.append(dns.layer)
                            topProtocol = isMDNS ? "mDNS" : "DNS"
                            info = dns.summary
                        } else if let quic = ExtendedProtocolDissectors.dissectQUIC(bytes, offset: appOffset, end: l4End, srcPort: udp.srcPort, dstPort: udp.dstPort) {
                            layers.append(quic.layer)
                            topProtocol = quic.protocolName
                            info = quic.summary
                        } else if let dhcp = ExtendedProtocolDissectors.dissectDHCP(bytes, offset: appOffset, end: l4End, srcPort: udp.srcPort, dstPort: udp.dstPort) {
                            layers.append(dhcp.layer)
                            topProtocol = dhcp.protocolName
                            info = dhcp.summary
                        } else if let ntp = ExtendedProtocolDissectors.dissectNTP(bytes, offset: appOffset, end: l4End, srcPort: udp.srcPort, dstPort: udp.dstPort) {
                            layers.append(ntp.layer)
                            topProtocol = ntp.protocolName
                            info = ntp.summary
                        }
                    }
                }

            case 1: // ICMP
                if let icmp = dissectICMP(bytes, offset: l4Offset, end: l4End, isV6: false) {
                    layers.append(icmp.layer)
                    topProtocol = "ICMP"
                    info = icmp.summary
                }

            case 58: // ICMPv6
                if let icmp = dissectICMP(bytes, offset: l4Offset, end: l4End, isV6: true) {
                    layers.append(icmp.layer)
                    topProtocol = "ICMPv6"
                    info = icmp.summary
                }

            default:
                break
            }
        }

        return DissectedPacket(
            number: raw.number,
            timestamp: raw.timestamp,
            relativeSeconds: raw.relativeSeconds,
            source: source,
            destination: destination,
            sourcePort: srcPort,
            destinationPort: dstPort,
            topProtocol: topProtocol,
            capturedLength: raw.capturedLength,
            wireLength: raw.wireLength,
            info: info,
            pid: effectivePid,
            processName: effectiveProcName,
            layers: layers,
            rawBytes: raw.bytes,
            tcpMeta: tcpMeta
        )
    }

    // MARK: - ARP

    private static func dissectARP(_ bytes: PacketBytes, offset: Int) -> (layer: ProtocolLayer, srcIP: String, dstIP: String, summary: String)? {
        guard offset + 28 <= bytes.count else { return nil }
        let hwType = bytes.readUInt16BE(at: offset) ?? 0
        let protoType = bytes.readUInt16BE(at: offset + 2) ?? 0
        let hwLen = bytes[offset + 4]
        let protoLen = bytes[offset + 5]
        let op = bytes.readUInt16BE(at: offset + 6) ?? 0
        guard hwLen == 6 && protoLen == 4 else { return nil }

        let sha = bytes.macString(at: offset + 8)
        let spa = bytes.ipv4String(at: offset + 14)
        let tha = bytes.macString(at: offset + 18)
        let tpa = bytes.ipv4String(at: offset + 24)

        let summary: String
        let opLabel: String
        if op == 1 {
            opLabel = "Request (1)"
            summary = "Who has \(tpa)? Tell \(spa)"
        } else if op == 2 {
            opLabel = "Reply (2)"
            summary = "\(spa) is at \(sha)"
        } else {
            opLabel = "Op \(op)"
            summary = "ARP opcode \(op)"
        }

        let layer = ProtocolLayer(
            protocolId: "arp",
            title: "Address Resolution Protocol (\(op == 1 ? "request" : (op == 2 ? "reply" : "op \(op)")))",
            span: ByteSpan(offset: offset, length: 28),
            fields: [
                ProtocolField(key: "arp.hw.type", label: "Hardware Type", value: "\(hwType)", span: ByteSpan(offset: offset, length: 2)),
                ProtocolField(key: "arp.proto.type", label: "Protocol Type", value: hexU16(protoType), span: ByteSpan(offset: offset + 2, length: 2)),
                ProtocolField(key: "arp.opcode", label: "Opcode", value: opLabel, span: ByteSpan(offset: offset + 6, length: 2)),
                ProtocolField(key: "arp.src.hw_mac", label: "Sender MAC", value: sha, span: ByteSpan(offset: offset + 8, length: 6)),
                ProtocolField(key: "arp.src.proto_ipv4", label: "Sender IP", value: spa, span: ByteSpan(offset: offset + 14, length: 4)),
                ProtocolField(key: "arp.dst.hw_mac", label: "Target MAC", value: tha, span: ByteSpan(offset: offset + 18, length: 6)),
                ProtocolField(key: "arp.dst.proto_ipv4", label: "Target IP", value: tpa, span: ByteSpan(offset: offset + 24, length: 4)),
            ]
        )
        return (layer, spa, tpa, summary)
    }

    // MARK: - TCP

    private static func dissectTCP(_ bytes: PacketBytes, offset: Int, end: Int) -> (layer: ProtocolLayer, srcPort: UInt16, dstPort: UInt16, payloadOffset: Int, summary: String, meta: TCPPacketMeta)? {
        guard offset + 20 <= end else { return nil }
        let srcPort = bytes.readUInt16BE(at: offset) ?? 0
        let dstPort = bytes.readUInt16BE(at: offset + 2) ?? 0
        let seq = bytes.readUInt32BE(at: offset + 4) ?? 0
        let ack = bytes.readUInt32BE(at: offset + 8) ?? 0
        let hdrLen = Int(bytes[offset + 12] >> 4) * 4
        guard hdrLen >= 20, offset + hdrLen <= end else { return nil }

        let flagsByte = bytes[offset + 13]
        let isFIN = (flagsByte & 0x01) != 0
        let isSYN = (flagsByte & 0x02) != 0
        let isRST = (flagsByte & 0x04) != 0
        let isPSH = (flagsByte & 0x08) != 0
        let isACK = (flagsByte & 0x10) != 0

        let flagsStr = tcpFlagsNameTable[Int(flagsByte)]
        let flagsFieldVal = tcpFlagsFieldTable[Int(flagsByte)]

        let window = bytes.readUInt16BE(at: offset + 14) ?? 0
        let checksum = bytes.readUInt16BE(at: offset + 16) ?? 0
        let payloadOffset = offset + hdrLen
        let payloadLen = max(0, end - payloadOffset)

        var fields: [ProtocolField] = [
            ProtocolField(key: "tcp.srcport", label: "Source Port", value: "\(srcPort)", span: ByteSpan(offset: offset, length: 2)),
            ProtocolField(key: "tcp.dstport", label: "Destination Port", value: "\(dstPort)", span: ByteSpan(offset: offset + 2, length: 2)),
            ProtocolField(key: "tcp.seq", label: "Sequence Number", value: "\(seq)", span: ByteSpan(offset: offset + 4, length: 4)),
            ProtocolField(key: "tcp.ack", label: "Acknowledgment Number", value: "\(ack)", span: ByteSpan(offset: offset + 8, length: 4)),
            ProtocolField(key: "tcp.hdr_len", label: "Header Length", value: "\(hdrLen) bytes", span: ByteSpan(offset: offset + 12, length: 1)),
            ProtocolField(key: "tcp.flags", label: "Flags", value: flagsFieldVal, span: ByteSpan(offset: offset + 13, length: 1)),
            ProtocolField(key: "tcp.flags.syn", label: "Flag SYN", value: isSYN ? "1" : "0", span: ByteSpan(offset: offset + 13, length: 1)),
            ProtocolField(key: "tcp.flags.ack", label: "Flag ACK", value: isACK ? "1" : "0", span: ByteSpan(offset: offset + 13, length: 1)),
            ProtocolField(key: "tcp.flags.fin", label: "Flag FIN", value: isFIN ? "1" : "0", span: ByteSpan(offset: offset + 13, length: 1)),
            ProtocolField(key: "tcp.flags.rst", label: "Flag RST", value: isRST ? "1" : "0", span: ByteSpan(offset: offset + 13, length: 1)),
            ProtocolField(key: "tcp.flags.psh", label: "Flag PSH", value: isPSH ? "1" : "0", span: ByteSpan(offset: offset + 13, length: 1)),
            ProtocolField(key: "tcp.window_size", label: "Window Size", value: "\(window)", span: ByteSpan(offset: offset + 14, length: 2)),
            ProtocolField(key: "tcp.checksum", label: "Checksum", value: hexU16(checksum), span: ByteSpan(offset: offset + 16, length: 2)),
            ProtocolField(key: "tcp.len", label: "TCP Segment Len", value: "\(payloadLen)"),
        ]

        if hdrLen > 20 {
            let optSummary = parseTCPOptions(bytes, start: offset + 20, end: payloadOffset)
            if !optSummary.isEmpty {
                fields.append(ProtocolField(
                    key: "tcp.options",
                    label: "Options",
                    value: optSummary.joined(separator: ", "),
                    span: ByteSpan(offset: offset + 20, length: hdrLen - 20)
                ))
            }
        }

        let summary = "\(srcPort) → \(dstPort) [\(flagsStr)] Seq=\(seq) Ack=\(ack) Win=\(window) Len=\(payloadLen)"
        let layer = ProtocolLayer(
            protocolId: "tcp",
            title: "Transmission Control Protocol, Src Port: \(srcPort), Dst Port: \(dstPort), Len: \(payloadLen)",
            span: ByteSpan(offset: offset, length: hdrLen),
            fields: fields
        )
        let meta = TCPPacketMeta(
            seq: seq,
            ack: ack,
            flags: flagsByte,
            window: window,
            payloadLength: UInt32(payloadLen)
        )
        return (layer, srcPort, dstPort, payloadOffset, summary, meta)
    }

    private static func parseTCPOptions(_ bytes: PacketBytes, start: Int, end: Int) -> [String] {
        var out: [String] = []
        var cursor = start
        while cursor < end {
            let kind = bytes[cursor]
            if kind == 0 { break }
            if kind == 1 { cursor += 1; continue }
            guard cursor + 1 < end else { break }
            let optLen = Int(bytes[cursor + 1])
            guard optLen >= 2, cursor + optLen <= end else { break }

            switch kind {
            case 2 where optLen == 4:
                if let mss = bytes.readUInt16BE(at: cursor + 2) { out.append("MSS=\(mss)") }
            case 3 where optLen == 3:
                out.append("WS=\(1 << Int(bytes[cursor + 2]))")
            case 4 where optLen == 2:
                out.append("SACK_PERM")
            case 8 where optLen == 10:
                if let tsVal = bytes.readUInt32BE(at: cursor + 2),
                   let tsEcr = bytes.readUInt32BE(at: cursor + 6) {
                    out.append("TSval=\(tsVal) TSecr=\(tsEcr)")
                }
            default:
                break
            }
            cursor += optLen
        }
        return out
    }

    // MARK: - UDP

    private static func dissectUDP(_ bytes: PacketBytes, offset: Int, end: Int) -> (layer: ProtocolLayer, srcPort: UInt16, dstPort: UInt16, payloadOffset: Int, summary: String)? {
        guard offset + 8 <= end else { return nil }
        let srcPort = bytes.readUInt16BE(at: offset) ?? 0
        let dstPort = bytes.readUInt16BE(at: offset + 2) ?? 0
        let len = bytes.readUInt16BE(at: offset + 4) ?? 0
        let checksum = bytes.readUInt16BE(at: offset + 6) ?? 0
        let payloadOffset = offset + 8
        let payloadLen = max(0, min(end, offset + Int(len)) - payloadOffset)

        let layer = ProtocolLayer(
            protocolId: "udp",
            title: "User Datagram Protocol, Src Port: \(srcPort), Dst Port: \(dstPort)",
            span: ByteSpan(offset: offset, length: 8),
            fields: [
                ProtocolField(key: "udp.srcport", label: "Source Port", value: "\(srcPort)", span: ByteSpan(offset: offset, length: 2)),
                ProtocolField(key: "udp.dstport", label: "Destination Port", value: "\(dstPort)", span: ByteSpan(offset: offset + 2, length: 2)),
                ProtocolField(key: "udp.length", label: "Length", value: "\(len)", span: ByteSpan(offset: offset + 4, length: 2)),
                ProtocolField(key: "udp.checksum", label: "Checksum", value: hexU16(checksum), span: ByteSpan(offset: offset + 6, length: 2)),
                ProtocolField(key: "udp.payload_len", label: "Payload Length", value: "\(payloadLen)"),
            ]
        )
        return (layer, srcPort, dstPort, payloadOffset, "\(srcPort) → \(dstPort) Len=\(payloadLen)")
    }

    // MARK: - ICMP / ICMPv6

    private static func dissectICMP(_ bytes: PacketBytes, offset: Int, end: Int, isV6: Bool) -> (layer: ProtocolLayer, summary: String)? {
        guard offset + 4 <= end else { return nil }
        let type = bytes[offset]
        let code = bytes[offset + 1]
        let checksum = bytes.readUInt16BE(at: offset + 2) ?? 0
        let label = icmpTypeLabel(type: type, code: code, isV6: isV6)

        var fields: [ProtocolField] = [
            ProtocolField(key: isV6 ? "icmpv6.type" : "icmp.type", label: "Type", value: "\(type) (\(label))", span: ByteSpan(offset: offset, length: 1)),
            ProtocolField(key: isV6 ? "icmpv6.code" : "icmp.code", label: "Code", value: "\(code)", span: ByteSpan(offset: offset + 1, length: 1)),
            ProtocolField(key: isV6 ? "icmpv6.checksum" : "icmp.checksum", label: "Checksum", value: hexU16(checksum), span: ByteSpan(offset: offset + 2, length: 2)),
        ]

        var summary = label
        let isEcho = (!isV6 && (type == 0 || type == 8)) || (isV6 && (type == 128 || type == 129))
        if isEcho, offset + 8 <= end,
           let id = bytes.readUInt16BE(at: offset + 4),
           let seq = bytes.readUInt16BE(at: offset + 6) {
            fields.append(ProtocolField(key: "icmp.ident", label: "Identifier", value: hexU16(id), span: ByteSpan(offset: offset + 4, length: 2)))
            fields.append(ProtocolField(key: "icmp.seq", label: "Sequence Number", value: "\(seq)", span: ByteSpan(offset: offset + 6, length: 2)))
            summary = "\(label) id=\(hexU16(id)), seq=\(seq)"
        }

        let layer = ProtocolLayer(
            protocolId: isV6 ? "icmpv6" : "icmp",
            title: isV6 ? "Internet Control Message Protocol v6" : "Internet Control Message Protocol",
            span: ByteSpan(offset: offset, length: min(8, end - offset)),
            fields: fields
        )
        return (layer, summary)
    }

    // MARK: - DNS / mDNS

    private static func dissectDNS(_ bytes: PacketBytes, offset: Int, end: Int, isMDNS: Bool) -> (layer: ProtocolLayer, summary: String)? {
        guard offset + 12 <= end else { return nil }
        let txid = bytes.readUInt16BE(at: offset) ?? 0
        let flags = bytes.readUInt16BE(at: offset + 2) ?? 0
        let qr = (flags & 0x8000) != 0
        let opcode = (flags >> 11) & 0xF
        let aa = (flags & 0x0400) != 0
        let tc = (flags & 0x0200) != 0
        let rd = (flags & 0x0100) != 0
        let ra = (flags & 0x0080) != 0
        let rcode = flags & 0x000F
        let rcodeStr = dnsRcodeName(rcode)

        let qdCount = Int(bytes.readUInt16BE(at: offset + 4) ?? 0)
        let anCount = Int(bytes.readUInt16BE(at: offset + 6) ?? 0)
        guard qdCount <= 64 && anCount <= 128 else { return nil }

        var fields: [ProtocolField] = [
            ProtocolField(key: "dns.id", label: "Transaction ID", value: hexU16(txid), span: ByteSpan(offset: offset, length: 2)),
            ProtocolField(key: "dns.flags", label: "Flags", value: "QR=\(qr ? 1 : 0) Opcode=\(opcode) AA=\(aa ? 1 : 0) TC=\(tc ? 1 : 0) RD=\(rd ? 1 : 0) RA=\(ra ? 1 : 0) RCODE=\(rcodeStr)", span: ByteSpan(offset: offset + 2, length: 2)),
            ProtocolField(key: "dns.flags.response", label: "Is Response", value: qr ? "1" : "0", span: ByteSpan(offset: offset + 2, length: 2)),
            ProtocolField(key: "dns.flags.rcode", label: "Response Code", value: rcodeStr, span: ByteSpan(offset: offset + 2, length: 2)),
            ProtocolField(key: "dns.count.queries", label: "Questions", value: "\(qdCount)", span: ByteSpan(offset: offset + 4, length: 2)),
            ProtocolField(key: "dns.count.answers", label: "Answer RRs", value: "\(anCount)", span: ByteSpan(offset: offset + 6, length: 2)),
        ]

        var cursor = offset + 12
        var querySummaries: [String] = []
        for _ in 0..<qdCount {
            guard let (name, nextOffset) = readDNSName(bytes, base: offset, start: cursor, end: end) else { break }
            guard nextOffset + 4 <= end else { break }
            let qtype = bytes.readUInt16BE(at: nextOffset) ?? 0
            let qtypeStr = dnsTypeName(qtype)
            querySummaries.append("\(qtypeStr) \(name)")
            fields.append(ProtocolField(
                key: "dns.qry.name",
                label: "Query Name",
                value: name,
                span: ByteSpan(offset: cursor, length: max(0, nextOffset - cursor))
            ))
            fields.append(ProtocolField(
                key: "dns.qry.type",
                label: "Query Type",
                value: qtypeStr,
                span: ByteSpan(offset: nextOffset, length: 2)
            ))
            cursor = nextOffset + 4
        }

        var answerSummaries: [String] = []
        if qr {
            for _ in 0..<anCount {
                guard let (name, afterName) = readDNSName(bytes, base: offset, start: cursor, end: end) else { break }
                guard afterName + 10 <= end else { break }
                let rtype = bytes.readUInt16BE(at: afterName) ?? 0
                let ttl = bytes.readUInt32BE(at: afterName + 4) ?? 0
                let rdLen = Int(bytes.readUInt16BE(at: afterName + 8) ?? 0)
                let rdataStart = afterName + 10
                guard rdataStart + rdLen <= end else { break }

                let rdataText: String
                switch rtype {
                case 1 where rdLen == 4:
                    rdataText = bytes.ipv4String(at: rdataStart)
                case 28 where rdLen == 16:
                    rdataText = formatIPv6(bytes, at: rdataStart)
                case 2, 5, 12:
                    rdataText = readDNSName(bytes, base: offset, start: rdataStart, end: rdataStart + rdLen)?.name ?? "<name>"
                case 15 where rdLen >= 3:
                    let pref = bytes.readUInt16BE(at: rdataStart) ?? 0
                    let exch = readDNSName(bytes, base: offset, start: rdataStart + 2, end: rdataStart + rdLen)?.name ?? "<mx>"
                    rdataText = "\(pref) \(exch)"
                case 16 where rdLen >= 1:
                    let txtLen = Int(bytes[rdataStart])
                    let tEnd = min(rdataStart + rdLen, rdataStart + 1 + txtLen)
                    rdataText = bytes.asciiString((rdataStart + 1)..<tEnd)
                default:
                    rdataText = "\(rdLen) bytes"
                }

                let typeStr = dnsTypeName(rtype)
                answerSummaries.append("\(typeStr) \(rdataText)")
                fields.append(ProtocolField(
                    key: "dns.resp.value",
                    label: "Answer (\(name))",
                    value: "\(typeStr) \(rdataText) (TTL \(ttl))",
                    span: ByteSpan(offset: cursor, length: (rdataStart + rdLen) - cursor)
                ))
                cursor = rdataStart + rdLen
            }
        }

        let prefix = isMDNS ? "mDNS" : "DNS"
        let summary: String
        if qr {
            let ans = answerSummaries.isEmpty ? rcodeStr : answerSummaries.prefix(2).joined(separator: ", ")
            let q = querySummaries.first.map { "\($0) → " } ?? ""
            summary = "Response \(hexU16(txid)) \(q)\(ans)"
        } else {
            summary = "Query \(hexU16(txid)) " + querySummaries.prefix(2).joined(separator: ", ")
        }

        let layer = ProtocolLayer(
            protocolId: "dns",
            title: "\(prefix) (\(qr ? "response" : "query")), ID: \(hexU16(txid))",
            span: ByteSpan(offset: offset, length: end - offset),
            fields: fields
        )
        return (layer, summary)
    }

    private static func readDNSName(_ bytes: PacketBytes, base: Int, start: Int, end: Int) -> (name: String, nextOffset: Int)? {
        guard start >= base && start < end else { return nil }
        var labels: [String] = []
        var cursor = start
        var jumped = false
        var savedNext = start
        var jumps = 0

        while cursor < end && jumps < 16 {
            let lenByte = bytes[cursor]
            if lenByte == 0 {
                if !jumped { savedNext = cursor + 1 }
                break
            }
            if (lenByte & 0xC0) == 0xC0 {
                guard cursor + 1 < end else { return nil }
                let ptr = (Int(lenByte & 0x3F) << 8) | Int(bytes[cursor + 1])
                let target = base + ptr
                guard target >= base && target < end else { return nil }
                if !jumped {
                    savedNext = cursor + 2
                    jumped = true
                }
                cursor = target
                jumps += 1
                continue
            }
            let labelLen = Int(lenByte)
            guard labelLen <= 63, cursor + 1 + labelLen <= end else { return nil }
            labels.append(bytes.asciiString((cursor + 1)..<(cursor + 1 + labelLen)))
            cursor += 1 + labelLen
            if !jumped { savedNext = cursor }
        }

        if jumps >= 16 { return nil }
        return (labels.isEmpty ? "." : labels.joined(separator: "."), savedNext)
    }

    // MARK: - TLS ClientHello / ServerHello

    private static func dissectTLS(_ bytes: PacketBytes, offset: Int, end: Int) -> (layer: ProtocolLayer, summary: String)? {
        guard end - offset >= 9 else { return nil }
        guard bytes[offset] == 0x16, bytes[offset + 1] == 0x03, bytes[offset + 2] <= 0x04 else { return nil }

        let recMajor = bytes[offset + 1]
        let recMinor = bytes[offset + 2]
        let recLen = Int(bytes.readUInt16BE(at: offset + 3) ?? 0)
        guard recLen >= 4 else { return nil }
        let hsOffset = offset + 5
        let hsType = bytes[hsOffset]
        let hsEnd = min(end, hsOffset + recLen)
        guard hsEnd - hsOffset >= 4 else { return nil }

        let hsName: String
        if hsType == 1 { hsName = "ClientHello" }
        else if hsType == 2 { hsName = "ServerHello" }
        else { return nil }

        let recVersionStr = tlsVersionName(major: recMajor, minor: recMinor)
        var fields: [ProtocolField] = [
            ProtocolField(key: "tls.record.version", label: "Record Version", value: recVersionStr, span: ByteSpan(offset: offset + 1, length: 2)),
            ProtocolField(key: "tls.handshake.type", label: "Handshake Type", value: "\(hsName) (\(hsType))", span: ByteSpan(offset: hsOffset, length: 1)),
        ]

        var cursor = hsOffset + 4
        guard cursor + 34 <= hsEnd else {
            let layer = ProtocolLayer(protocolId: "tls", title: "Transport Layer Security (\(hsName))", span: ByteSpan(offset: offset, length: hsEnd - offset), fields: fields)
            return (layer, hsName)
        }
        cursor += 34

        guard cursor < hsEnd else { return nil }
        let sessionIDLen = Int(bytes[cursor])
        cursor += 1 + sessionIDLen
        guard cursor <= hsEnd else { return nil }

        var chosenCipher: String?
        var ja3ClientVer: UInt16 = 0
        var ja3Ciphers: [UInt16] = []
        var ja3Extensions: [UInt16] = []
        var ja3Curves: [UInt16] = []
        var ja3PointFormats: [UInt8] = []

        @inline(__always)
        func isGREASE(_ v: UInt16) -> Bool {
            (v & 0x0F0F) == 0x0A0A
        }

        if hsType == 1 {
            ja3ClientVer = bytes.readUInt16BE(at: hsOffset + 4) ?? 0
            guard cursor + 2 <= hsEnd else { return nil }
            let csLen = Int(bytes.readUInt16BE(at: cursor) ?? 0)
            let csStart = cursor + 2
            let csEnd = min(hsEnd, csStart + csLen)
            var p = csStart
            while p + 1 < csEnd {
                if let suite = bytes.readUInt16BE(at: p), !isGREASE(suite) {
                    ja3Ciphers.append(suite)
                }
                p += 2
            }
            cursor += 2 + csLen
            guard cursor + 1 <= hsEnd else { return nil }
            let compLen = Int(bytes[cursor])
            cursor += 1 + compLen
        } else {
            guard cursor + 3 <= hsEnd else { return nil }
            if let suite = bytes.readUInt16BE(at: cursor) {
                let name = tlsCipherSuiteName(suite)
                chosenCipher = name
                fields.append(ProtocolField(key: "tls.handshake.ciphersuite", label: "Cipher Suite", value: name, span: ByteSpan(offset: cursor, length: 2)))
            }
            cursor += 3
        }

        var sni: String?
        var alpn: [String] = []
        var negotiatedVersion: String?

        if cursor + 2 <= hsEnd {
            let extTotalLen = Int(bytes.readUInt16BE(at: cursor) ?? 0)
            cursor += 2
            let extEnd = min(hsEnd, cursor + extTotalLen)
            while cursor + 4 <= extEnd {
                guard let extType = bytes.readUInt16BE(at: cursor),
                      let extLen = bytes.readUInt16BE(at: cursor + 2).map(Int.init) else { break }
                let dataStart = cursor + 4
                let dataEnd = min(extEnd, dataStart + extLen)
                if dataEnd - dataStart < extLen { break }

                if hsType == 1 && !isGREASE(extType) {
                    ja3Extensions.append(extType)
                }

                switch extType {
                case 0x0000:
                    if extLen >= 5,
                       let listLen = bytes.readUInt16BE(at: dataStart).map(Int.init),
                       dataStart + 2 + listLen <= dataEnd,
                       bytes[dataStart + 2] == 0x00,
                       let nameLen = bytes.readUInt16BE(at: dataStart + 3).map(Int.init),
                       dataStart + 5 + nameLen <= dataEnd {
                        let name = bytes.asciiString((dataStart + 5)..<(dataStart + 5 + nameLen))
                        sni = name
                        fields.append(ProtocolField(key: "tls.handshake.extensions_server_name", label: "Server Name (SNI)", value: name, span: ByteSpan(offset: dataStart + 5, length: nameLen)))
                    }
                case 0x000A: // supported_groups (elliptic curves)
                    if hsType == 1, extLen >= 2,
                       let listLen = bytes.readUInt16BE(at: dataStart).map(Int.init),
                       dataStart + 2 + listLen <= dataEnd {
                        var p = dataStart + 2
                        let pEnd = dataStart + 2 + listLen
                        while p + 1 < pEnd {
                            if let group = bytes.readUInt16BE(at: p), !isGREASE(group) {
                                ja3Curves.append(group)
                            }
                            p += 2
                        }
                    }
                case 0x000B: // ec_point_formats
                    if hsType == 1, extLen >= 1 {
                        let listLen = Int(bytes[dataStart])
                        let pStart = dataStart + 1
                        let pEnd = min(dataEnd, pStart + listLen)
                        for p in pStart..<pEnd {
                            ja3PointFormats.append(bytes[p])
                        }
                    }
                case 0x0010:
                    if extLen >= 2,
                       let listLen = bytes.readUInt16BE(at: dataStart).map(Int.init),
                       dataStart + 2 + listLen <= dataEnd {
                        var p = dataStart + 2
                        let pEnd = dataStart + 2 + listLen
                        while p < pEnd {
                            let protoLen = Int(bytes[p])
                            p += 1
                            guard p + protoLen <= pEnd else { break }
                            alpn.append(bytes.asciiString(p..<(p + protoLen)))
                            p += protoLen
                        }
                        if !alpn.isEmpty {
                            fields.append(ProtocolField(key: "tls.handshake.extensions_alpn_str", label: "ALPN", value: alpn.joined(separator: ", "), span: ByteSpan(offset: dataStart, length: extLen)))
                        }
                    }
                case 0x002B:
                    if hsType == 2, extLen == 2, let ver = bytes.readUInt16BE(at: dataStart) {
                        let label = tlsVersionName(major: UInt8(ver >> 8), minor: UInt8(ver & 0xFF))
                        negotiatedVersion = label
                        fields.append(ProtocolField(key: "tls.handshake.extensions.supported_version", label: "Negotiated Version", value: label, span: ByteSpan(offset: dataStart, length: 2)))
                    } else if hsType == 1, extLen >= 3 {
                        let listLen = Int(bytes[dataStart])
                        var p = dataStart + 1
                        let pEnd = min(dataEnd, p + listLen)
                        var vers: [String] = []
                        while p + 1 < pEnd {
                            if let ver = bytes.readUInt16BE(at: p) {
                                vers.append(tlsVersionName(major: UInt8(ver >> 8), minor: UInt8(ver & 0xFF)))
                            }
                            p += 2
                        }
                        if !vers.isEmpty {
                            negotiatedVersion = vers.first
                            fields.append(ProtocolField(key: "tls.handshake.extensions.supported_version", label: "Supported Versions", value: vers.joined(separator: ", "), span: ByteSpan(offset: dataStart, length: extLen)))
                        }
                    }
                default:
                    break
                }
                cursor = dataEnd
            }
        }

        if hsType == 1 {
            let ja3Full = [
                String(ja3ClientVer),
                ja3Ciphers.map(String.init).joined(separator: "-"),
                ja3Extensions.map(String.init).joined(separator: "-"),
                ja3Curves.map(String.init).joined(separator: "-"),
                ja3PointFormats.map(String.init).joined(separator: "-"),
            ].joined(separator: ",")
            let ja3Hash = md5Hex(Data(ja3Full.utf8))
            fields.append(ProtocolField(key: "tls.handshake.ja3", label: "JA3 Fingerprint", value: ja3Hash))
            fields.append(ProtocolField(key: "tls.handshake.ja3_full", label: "JA3 Full String", value: ja3Full))
        }

        let verLabel = negotiatedVersion ?? recVersionStr
        var summaryParts = ["\(verLabel) \(hsName)"]
        if let sni { summaryParts.append("SNI=\(sni)") }
        if !alpn.isEmpty { summaryParts.append("ALPN=\(alpn.joined(separator: ","))") }
        if let chosenCipher { summaryParts.append(chosenCipher) }

        let layer = ProtocolLayer(
            protocolId: "tls",
            title: "Transport Layer Security (\(summaryParts[0]))",
            span: ByteSpan(offset: offset, length: hsEnd - offset),
            fields: fields
        )
        return (layer, summaryParts.joined(separator: ", "))
    }

    // MARK: - HTTP/1.x (with sensitive header redaction)

    private static func md5Hex(_ data: Data) -> String {
        #if canImport(CryptoKit)
        let digest = Insecure.MD5.hash(data: data)
        let lut: [UInt8] = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(32)
        for byte in digest {
            out.append(lut[Int(byte >> 4)])
            out.append(lut[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
        #else
        // RFC 1321 MD5 pure-Swift fallback for Linux compatibility
        let s: [UInt32] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
            5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ]
        let k: [UInt32] = (0..<64).map { i in
            UInt32(floor(abs(sin(Double(i + 1))) * 4294967296.0))
        }
        var msg = [UInt8](data)
        let origBitLen = UInt64(msg.count) &* 8
        msg.append(0x80)
        while (msg.count % 64) != 56 { msg.append(0) }
        for shift in stride(from: 0, through: 56, by: 8) {
            msg.append(UInt8((origBitLen >> UInt64(shift)) & 0xFF))
        }
        var a0: UInt32 = 0x67452301
        var b0: UInt32 = 0xefcdab89
        var c0: UInt32 = 0x98badcfe
        var d0: UInt32 = 0x10325476
        var offset = 0
        while offset < msg.count {
            var m = [UInt32](repeating: 0, count: 16)
            for j in 0..<16 {
                let idx = offset + j * 4
                m[j] = UInt32(msg[idx])
                    | (UInt32(msg[idx + 1]) << 8)
                    | (UInt32(msg[idx + 2]) << 16)
                    | (UInt32(msg[idx + 3]) << 24)
            }
            var a = a0, b = b0, c = c0, d = d0
            for i in 0..<64 {
                let f: UInt32
                let g: Int
                if i < 16 { f = (b & c) | ((~b) & d); g = i }
                else if i < 32 { f = (d & b) | ((~d) & c); g = (5 * i + 1) % 16 }
                else if i < 48 { f = b ^ c ^ d; g = (3 * i + 5) % 16 }
                else { f = c ^ (b | (~d)); g = (7 * i) % 16 }
                let sum = f &+ a &+ k[i] &+ m[g]
                let rot = (sum << s[i]) | (sum >> (32 - s[i]))
                a = d; d = c; c = b; b = b &+ rot
            }
            a0 &+= a; b0 &+= b; c0 &+= c; d0 &+= d
            offset += 64
        }
        let lut: [UInt8] = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(32)
        for word in [a0, b0, c0, d0] {
            for shift in [0, 8, 16, 24] {
                let byte = Int((word >> shift) & 0xFF)
                out.append(lut[byte >> 4])
                out.append(lut[byte & 0x0F])
            }
        }
        return String(decoding: out, as: UTF8.self)
        #endif
    }

    private static func dissectHTTP(_ bytes: PacketBytes, offset: Int, end: Int) -> (layer: ProtocolLayer, summary: String, isWebSocketUpgrade: Bool)? {
        let len = end - offset
        guard len >= 4, let base = bytes.raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }

        // Fast first-byte pre-check to reject non-HTTP payloads without allocating any String.
        let b0 = base[offset]
        let isCandidate: Bool
        switch b0 {
        case 0x47: // 'G' -> "GET "
            isCandidate = base[offset + 1] == 0x45 && base[offset + 2] == 0x54 && base[offset + 3] == 0x20
        case 0x50: // 'P' -> "POST ", "PUT ", "PATCH "
            isCandidate = (base[offset + 1] == 0x55 && base[offset + 2] == 0x54 && base[offset + 3] == 0x20)
                || (len >= 5 && base[offset + 1] == 0x4F && base[offset + 2] == 0x53 && base[offset + 3] == 0x54 && base[offset + 4] == 0x20)
                || (len >= 6 && base[offset + 1] == 0x41 && base[offset + 2] == 0x54 && base[offset + 3] == 0x43 && base[offset + 4] == 0x48 && base[offset + 5] == 0x20)
        case 0x48: // 'H' -> "HTTP/1.", "HEAD "
            isCandidate = (len >= 5 && base[offset + 1] == 0x45 && base[offset + 2] == 0x41 && base[offset + 3] == 0x44 && base[offset + 4] == 0x20)
                || (len >= 7 && base[offset + 1] == 0x54 && base[offset + 2] == 0x54 && base[offset + 3] == 0x50 && base[offset + 4] == 0x2F && base[offset + 5] == 0x31 && base[offset + 6] == 0x2E)
        case 0x44: // 'D' -> "DELETE "
            isCandidate = len >= 7 && base[offset + 1] == 0x45 && base[offset + 2] == 0x4C && base[offset + 3] == 0x45 && base[offset + 4] == 0x54 && base[offset + 5] == 0x45 && base[offset + 6] == 0x20
        case 0x4F: // 'O' -> "OPTIONS "
            isCandidate = len >= 8 && base[offset + 1] == 0x50 && base[offset + 2] == 0x54 && base[offset + 3] == 0x49 && base[offset + 4] == 0x4F && base[offset + 5] == 0x4E && base[offset + 6] == 0x53 && base[offset + 7] == 0x20
        case 0x43: // 'C' -> "CONNECT "
            isCandidate = len >= 8 && base[offset + 1] == 0x4F && base[offset + 2] == 0x4E && base[offset + 3] == 0x4E && base[offset + 4] == 0x45 && base[offset + 5] == 0x43 && base[offset + 6] == 0x54 && base[offset + 7] == 0x20
        default:
            isCandidate = false
        }
        guard isCandidate else { return nil }

        // Scan raw UTF-8 bytes directly for \r\n lines (zero NSString/Foundation overhead).
        var headerEnd = end
        var i = offset
        while i + 3 < end {
            if base[i] == 0x0D && base[i + 1] == 0x0A && base[i + 2] == 0x0D && base[i + 3] == 0x0A {
                headerEnd = i
                break
            }
            i += 1
        }

        var lineEnd = offset
        while lineEnd < headerEnd {
            if base[lineEnd] == 0x0D && lineEnd + 1 < headerEnd && base[lineEnd + 1] == 0x0A {
                break
            }
            lineEnd += 1
        }
        guard lineEnd > offset else { return nil }

        let firstLine = String(decoding: UnsafeBufferPointer(start: base.advanced(by: offset), count: lineEnd - offset), as: UTF8.self)
        let isResponse = b0 == 0x48 && len >= 7 && base[offset + 1] == 0x54 // "HTTP/1."

        var fields: [ProtocolField] = []
        fields.reserveCapacity(12)
        fields.append(ProtocolField(
            key: isResponse ? "http.response.line" : "http.request.line",
            label: isResponse ? "Status Line" : "Request Line",
            value: firstLine
        ))

        var isWSUpgrade = false
        let lineParts = firstLine.split(separator: " ", maxSplits: 2)
        if isResponse {
            if lineParts.count >= 2 {
                let code = String(lineParts[1])
                fields.append(ProtocolField(key: "http.response.code", label: "Status Code", value: code))
                if code == "101" { isWSUpgrade = true }
            }
        } else {
            if lineParts.count >= 1 {
                fields.append(ProtocolField(key: "http.request.method", label: "Request Method", value: String(lineParts[0])))
            }
            if lineParts.count >= 2 {
                fields.append(ProtocolField(key: "http.request.uri", label: "Request URI", value: String(lineParts[1])))
            }
        }

        var host: String?
        var sawUpgradeWS = false
        var cursor = (lineEnd + 2 <= headerEnd) ? (lineEnd + 2) : headerEnd
        var headerCount = 0

        while cursor < headerEnd && headerCount < 30 {
            var nextEnd = cursor
            while nextEnd < headerEnd {
                if base[nextEnd] == 0x0D && nextEnd + 1 < headerEnd && base[nextEnd + 1] == 0x0A {
                    break
                }
                nextEnd += 1
            }

            // Find ':' in [cursor..<nextEnd]
            var colonIdx = cursor
            while colonIdx < nextEnd && base[colonIdx] != 0x3A {
                colonIdx += 1
            }

            if colonIdx < nextEnd {
                var nStart = cursor
                var nEnd = colonIdx
                while nStart < nEnd && (base[nStart] == 0x20 || base[nStart] == 0x09) { nStart += 1 }
                while nEnd > nStart && (base[nEnd - 1] == 0x20 || base[nEnd - 1] == 0x09) { nEnd -= 1 }

                var vStart = colonIdx + 1
                var vEnd = nextEnd
                while vStart < vEnd && (base[vStart] == 0x20 || base[vStart] == 0x09) { vStart += 1 }
                while vEnd > vStart && (base[vEnd - 1] == 0x20 || base[vEnd - 1] == 0x09) { vEnd -= 1 }

                let name = String(decoding: UnsafeBufferPointer(start: base.advanced(by: nStart), count: nEnd - nStart), as: UTF8.self)
                let lowerName = asciiLowercased(base: base, start: nStart, count: nEnd - nStart)
                let rawVal = String(decoding: UnsafeBufferPointer(start: base.advanced(by: vStart), count: vEnd - vStart), as: UTF8.self)
                let safeVal = sensitiveHTTPHeaders.contains(lowerName) ? "<redacted>" : rawVal
                if lowerName == "host" { host = rawVal }
                if lowerName == "upgrade" && rawVal.lowercased().contains("websocket") { sawUpgradeWS = true }
                fields.append(ProtocolField(
                    key: "http.header.\(lowerName)",
                    label: name,
                    value: safeVal
                ))
                headerCount += 1
            }

            cursor = (nextEnd + 2 <= headerEnd) ? (nextEnd + 2) : headerEnd
        }

        let summary = host.map { "\(firstLine) (Host: \($0))" } ?? firstLine
        let layer = ProtocolLayer(
            protocolId: "http",
            title: "Hypertext Transfer Protocol (\(isResponse ? "Response" : "Request"))",
            span: ByteSpan(offset: offset, length: min(end - offset, headerEnd - offset)),
            fields: fields
        )
        return (layer, summary, isWSUpgrade && sawUpgradeWS)
    }

    // MARK: - Formatting & Lookup Tables

    @inline(__always)
    private static func asciiLowercased(base: UnsafePointer<UInt8>, start: Int, count: Int) -> String {
        guard count > 0 else { return "" }
        return String(unsafeUninitializedCapacity: count) { dst in
            for i in 0..<count {
                let b = base[start + i]
                dst[i] = (b >= 0x41 && b <= 0x5A) ? (b | 0x20) : b
            }
            return count
        }
    }

    @inline(__always)
    private static func formatRelativeSeconds(_ seconds: Double, suffix: String) -> String {
        let clamped = max(0, seconds)
        let micros = UInt64((clamped * 1_000_000.0) + 0.5)
        let whole = micros / 1_000_000
        let frac = micros % 1_000_000
        let fracStr = String(unsafeUninitializedCapacity: 6) { dst in
            var f = frac
            for idx in stride(from: 5, through: 0, by: -1) {
                dst[idx] = 0x30 &+ UInt8(f % 10)
                f /= 10
            }
            return 6
        }
        return "\(whole).\(fracStr)\(suffix)"
    }

    @inline(__always)
    private static func hexU8(_ value: UInt8) -> String {
        let v = Int(value)
        let lut = hexLUT
        return String(unsafeUninitializedCapacity: 4) { dst in
            dst[0] = 0x30; dst[1] = 0x78 // "0x"
            dst[2] = lut[(v >> 4) & 0xF]
            dst[3] = lut[v & 0xF]
            return 4
        }
    }

    @inline(__always)
    private static func hexU16(_ value: UInt16) -> String {
        let v = Int(value)
        let lut = hexLUT
        return String(unsafeUninitializedCapacity: 6) { dst in
            dst[0] = 0x30; dst[1] = 0x78 // "0x"
            dst[2] = lut[(v >> 12) & 0xF]
            dst[3] = lut[(v >> 8) & 0xF]
            dst[4] = lut[(v >> 4) & 0xF]
            dst[5] = lut[v & 0xF]
            return 6
        }
    }

    @inline(__always)
    private static func hexU20(_ value: UInt32) -> String {
        let v = Int(value & 0x000F_FFFF)
        let lut = hexLUT
        return String(unsafeUninitializedCapacity: 7) { dst in
            dst[0] = 0x30; dst[1] = 0x78 // "0x"
            dst[2] = lut[(v >> 16) & 0xF]
            dst[3] = lut[(v >> 12) & 0xF]
            dst[4] = lut[(v >> 8) & 0xF]
            dst[5] = lut[(v >> 4) & 0xF]
            dst[6] = lut[v & 0xF]
            return 7
        }
    }

    private static func formatIPv6(_ bytes: PacketBytes, at offset: Int) -> String {
        guard offset >= 0, offset + 16 <= bytes.count, let base = bytes.raw.baseAddress else { return "::" }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_ntop(AF_INET6, base.advanced(by: offset), &buf, socklen_t(buf.count)) != nil {
            return String(cString: buf)
        }
        return "::"
    }

    private static func etherTypeName(_ value: UInt16) -> String {
        switch value {
        case 0x0800: return "IPv4"
        case 0x0806: return "ARP"
        case 0x8100: return "802.1Q VLAN"
        case 0x86DD: return "IPv6"
        case 0x88A8: return "802.1ad QinQ"
        default: return "Unknown"
        }
    }

    private static func ipProtocolName(_ proto: UInt8) -> String {
        switch proto {
        case 1: return "ICMP"
        case 6: return "TCP"
        case 17: return "UDP"
        case 58: return "ICMPv6"
        default: return "Proto-\(proto)"
        }
    }

    private static func icmpTypeLabel(type: UInt8, code: UInt8, isV6: Bool) -> String {
        if !isV6 {
            switch type {
            case 0: return "Echo Reply"
            case 3: return "Destination Unreachable (code \(code))"
            case 5: return "Redirect"
            case 8: return "Echo Request"
            case 11: return "Time Exceeded"
            default: return "Type \(type)"
            }
        }
        switch type {
        case 1: return "Destination Unreachable"
        case 3: return "Time Exceeded"
        case 128: return "Echo Request"
        case 129: return "Echo Reply"
        case 133: return "Router Solicitation"
        case 134: return "Router Advertisement"
        case 135: return "Neighbor Solicitation"
        case 136: return "Neighbor Advertisement"
        default: return "Type \(type)"
        }
    }

    private static func dnsTypeName(_ type: UInt16) -> String {
        switch type {
        case 1: return "A"
        case 2: return "NS"
        case 5: return "CNAME"
        case 12: return "PTR"
        case 15: return "MX"
        case 16: return "TXT"
        case 28: return "AAAA"
        case 33: return "SRV"
        case 64: return "SVCB"
        case 65: return "HTTPS"
        default: return "TYPE\(type)"
        }
    }

    private static func dnsRcodeName(_ rcode: UInt16) -> String {
        switch rcode {
        case 0: return "NOERROR"
        case 1: return "FORMERR"
        case 2: return "SERVFAIL"
        case 3: return "NXDOMAIN"
        case 4: return "NOTIMP"
        case 5: return "REFUSED"
        default: return "RCODE(\(rcode))"
        }
    }

    private static func tlsVersionName(major: UInt8, minor: UInt8) -> String {
        switch (major, minor) {
        case (0x03, 0x00): return "SSL 3.0"
        case (0x03, 0x01): return "TLS 1.0"
        case (0x03, 0x02): return "TLS 1.1"
        case (0x03, 0x03): return "TLS 1.2"
        case (0x03, 0x04): return "TLS 1.3"
        default: return "TLS(\(major).\(minor))"
        }
    }

    private static func tlsCipherSuiteName(_ suite: UInt16) -> String {
        switch suite {
        case 0x1301: return "TLS_AES_128_GCM_SHA256"
        case 0x1302: return "TLS_AES_256_GCM_SHA384"
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256"
        case 0xC02F: return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        case 0xC030: return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        case 0xC02B: return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        case 0xC02C: return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        case 0xCCA8: return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        case 0xCCA9: return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        default: return hexU16(suite)
        }
    }
}
