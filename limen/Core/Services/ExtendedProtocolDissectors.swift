//
//  ExtendedProtocolDissectors.swift
//  limen
//
//  Bounds-checked extended L7 dissectors: QUIC (v1/v2 long headers), DHCP, NTP,
//  SSH banners, and strict RFC 6455 WebSocket frames.
//

import Foundation

public struct ExtendedDissectionResult {
    public let protocolName: String
    public let layer: ProtocolLayer
    public let summary: String
}

/// Lightweight zero-copy byte view over an `UnsafeRawBufferPointer`.
public struct PacketBytes {
    private static let hexASCII: [UInt8] = Array("0123456789abcdef".utf8)

    public let raw: UnsafeRawBufferPointer
    public var count: Int { raw.count }

    @inline(__always)
    public subscript(index: Int) -> UInt8 {
        raw[index]
    }

    @inline(__always)
    public func readUInt16BE(at offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= raw.count, let base = raw.baseAddress else { return nil }
        return UInt16(bigEndian: base.loadUnaligned(fromByteOffset: offset, as: UInt16.self))
    }

    @inline(__always)
    public func readUInt32BE(at offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= raw.count, let base = raw.baseAddress else { return nil }
        return UInt32(bigEndian: base.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
    }

    @inline(__always)
    public func readUInt32LE(at offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= raw.count, let base = raw.baseAddress else { return nil }
        return UInt32(littleEndian: base.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
    }

    public func sliceBytes(_ range: Range<Int>) -> [UInt8] {
        guard range.lowerBound >= 0, range.upperBound <= raw.count, range.lowerBound <= range.upperBound else {
            return []
        }
        return Array(UnsafeRawBufferPointer(rebasing: raw[range]))
    }

    public func asciiString(_ range: Range<Int>, stopAtNull: Bool = false) -> String {
        guard range.lowerBound >= 0, range.upperBound <= raw.count, range.lowerBound < range.upperBound,
              let base = raw.baseAddress else {
            return ""
        }
        let ptr = base.assumingMemoryBound(to: UInt8.self).advanced(by: range.lowerBound)
        var length = range.count
        if stopAtNull {
            var n = 0
            while n < length && ptr[n] != 0 {
                n += 1
            }
            length = n
        }
        guard length > 0 else { return "" }
        return String(decoding: UnsafeBufferPointer(start: ptr, count: length), as: UTF8.self)
    }

    public func hexString(_ range: Range<Int>) -> String {
        guard range.lowerBound >= 0, range.upperBound <= raw.count, range.lowerBound < range.upperBound,
              let base = raw.baseAddress else {
            return ""
        }
        let ptr = base.assumingMemoryBound(to: UInt8.self)
        let len = range.count
        return String(unsafeUninitializedCapacity: len * 2) { dst in
            let lut = Self.hexASCII
            var out = 0
            for i in range {
                let b = Int(ptr[i])
                dst[out] = lut[b >> 4]
                dst[out + 1] = lut[b & 0x0F]
                out += 2
            }
            return out
        }
    }

    public func ipv4String(at offset: Int) -> String {
        guard offset >= 0, offset + 4 <= raw.count, let base = raw.baseAddress else { return "0.0.0.0" }
        let ptr = base.assumingMemoryBound(to: UInt8.self)
        return String(unsafeUninitializedCapacity: 15) { dst in
            var pos = 0
            for octetIdx in 0..<4 {
                if octetIdx > 0 {
                    dst[pos] = 0x2E // '.'
                    pos += 1
                }
                let v = ptr[offset + octetIdx]
                if v >= 100 {
                    dst[pos] = 0x30 &+ (v / 100)
                    dst[pos + 1] = 0x30 &+ ((v / 10) % 10)
                    dst[pos + 2] = 0x30 &+ (v % 10)
                    pos += 3
                } else if v >= 10 {
                    dst[pos] = 0x30 &+ (v / 10)
                    dst[pos + 1] = 0x30 &+ (v % 10)
                    pos += 2
                } else {
                    dst[pos] = 0x30 &+ v
                    pos += 1
                }
            }
            return pos
        }
    }

    public func macString(at offset: Int) -> String {
        guard offset >= 0, offset + 6 <= raw.count, let base = raw.baseAddress else { return "00:00:00:00:00:00" }
        let ptr = base.assumingMemoryBound(to: UInt8.self)
        return String(unsafeUninitializedCapacity: 17) { dst in
            let lut = Self.hexASCII
            var pos = 0
            for i in 0..<6 {
                if i > 0 {
                    dst[pos] = 0x3A // ':'
                    pos += 1
                }
                let b = Int(ptr[offset + i])
                dst[pos] = lut[b >> 4]
                dst[pos + 1] = lut[b & 0x0F]
                pos += 2
            }
            return pos
        }
    }
}

public enum ExtendedProtocolDissectors {
    // MARK: - QUIC (RFC 9000 Long Headers)

    public static func dissectQUIC(
        _ bytes: PacketBytes,
        offset: Int,
        end: Int,
        srcPort: UInt16,
        dstPort: UInt16
    ) -> ExtendedDissectionResult? {
        let isQUICPort = srcPort == 443 || dstPort == 443 || srcPort == 8443 || dstPort == 8443 || srcPort == 4433 || dstPort == 4433
        guard isQUICPort, end - offset >= 7 else { return nil }

        let b0 = bytes[offset]
        // Long header form bit (0x80) and fixed bit (0x40)
        guard (b0 & 0x80) != 0 && (b0 & 0x40) != 0 else { return nil }
        guard let version = bytes.readUInt32BE(at: offset + 1) else { return nil }

        let versionLabel: String
        switch version {
        case 0x0000_0001: versionLabel = "QUIC v1"
        case 0x6b33_43cf: versionLabel = "QUIC v2"
        case 0x0000_0000: versionLabel = "Version Negotiation"
        default:
            if (version & 0xFF00_0000) == 0xFF00_0000 {
                versionLabel = "QUIC Draft-\(version & 0xFF)"
            } else {
                return nil
            }
        }

        let pktTypeVal = (b0 >> 4) & 0x03
        let pktType: String
        switch pktTypeVal {
        case 0: pktType = "Initial"
        case 1: pktType = "0-RTT"
        case 2: pktType = "Handshake"
        case 3: pktType = "Retry"
        default: pktType = "Long"
        }

        let dcidLen = Int(bytes[offset + 5])
        let dcidStart = offset + 6
        guard dcidStart + dcidLen < end else { return nil }
        let dcidHex = dcidLen > 0 ? bytes.hexString(dcidStart..<(dcidStart + dcidLen)) : "(empty)"

        let scidLenPos = dcidStart + dcidLen
        let scidLen = Int(bytes[scidLenPos])
        let scidStart = scidLenPos + 1
        guard scidStart + scidLen <= end else { return nil }
        let scidHex = scidLen > 0 ? bytes.hexString(scidStart..<(scidStart + scidLen)) : "(empty)"

        let summary = "\(versionLabel) \(pktType), DCID=\(dcidHex)"
        let layer = ProtocolLayer(
            protocolId: "quic",
            title: "QUIC IETF (\(versionLabel) \(pktType))",
            span: ByteSpan(offset: offset, length: end - offset),
            fields: [
                ProtocolField(key: "quic.version", label: "Version", value: "\(versionLabel) (0x\(String(format: "%08x", version)))", span: ByteSpan(offset: offset + 1, length: 4)),
                ProtocolField(key: "quic.packet_type", label: "Packet Type", value: pktType, span: ByteSpan(offset: offset, length: 1)),
                ProtocolField(key: "quic.dcid", label: "Destination CID", value: dcidHex, span: dcidLen > 0 ? ByteSpan(offset: dcidStart, length: dcidLen) : nil),
                ProtocolField(key: "quic.scid", label: "Source CID", value: scidHex, span: scidLen > 0 ? ByteSpan(offset: scidStart, length: scidLen) : nil),
            ]
        )
        return ExtendedDissectionResult(protocolName: "QUIC", layer: layer, summary: summary)
    }

    // MARK: - DHCP (BOOTP/DHCPv4)

    public static func dissectDHCP(
        _ bytes: PacketBytes,
        offset: Int,
        end: Int,
        srcPort: UInt16,
        dstPort: UInt16
    ) -> ExtendedDissectionResult? {
        let isDHCPPort = srcPort == 67 || dstPort == 67 || srcPort == 68 || dstPort == 68
        guard isDHCPPort, end - offset >= 240 else { return nil }
        guard bytes.readUInt32BE(at: offset + 236) == 0x6382_5363 else { return nil }

        let op = bytes[offset]
        let xid = bytes.readUInt32BE(at: offset + 4) ?? 0
        let yiaddr = bytes.ipv4String(at: offset + 16)
        let clientMAC = bytes.macString(at: offset + 28)

        var msgType = op == 1 ? "Request" : "Reply"
        var hostname: String?
        var requestedIP: String?
        var serverIP: String?

        var cursor = offset + 240
        while cursor < end {
            let code = bytes[cursor]
            if code == 255 { break } // End
            if code == 0 { cursor += 1; continue } // Pad
            guard cursor + 1 < end else { break }
            let optLen = Int(bytes[cursor + 1])
            let valStart = cursor + 2
            guard valStart + optLen <= end else { break }

            switch code {
            case 53 where optLen == 1:
                switch bytes[valStart] {
                case 1: msgType = "Discover"
                case 2: msgType = "Offer"
                case 3: msgType = "Request"
                case 4: msgType = "Decline"
                case 5: msgType = "ACK"
                case 6: msgType = "NAK"
                case 7: msgType = "Release"
                case 8: msgType = "Inform"
                default: break
                }
            case 12 where optLen > 0:
                hostname = bytes.asciiString(valStart..<(valStart + optLen))
            case 50 where optLen == 4:
                requestedIP = bytes.ipv4String(at: valStart)
            case 54 where optLen == 4:
                serverIP = bytes.ipv4String(at: valStart)
            default:
                break
            }
            cursor = valStart + optLen
        }

        var fields: [ProtocolField] = [
            ProtocolField(key: "dhcp.type", label: "Message Type", value: msgType),
            ProtocolField(key: "dhcp.id", label: "Transaction ID", value: String(format: "0x%08x", xid), span: ByteSpan(offset: offset + 4, length: 4)),
            ProtocolField(key: "dhcp.client_mac", label: "Client MAC", value: clientMAC, span: ByteSpan(offset: offset + 28, length: 6)),
            ProtocolField(key: "dhcp.your_ip", label: "Your (client) IP", value: yiaddr, span: ByteSpan(offset: offset + 16, length: 4)),
        ]
        if let hostname {
            fields.append(ProtocolField(key: "dhcp.hostname", label: "Hostname", value: hostname))
        }
        if let requestedIP {
            fields.append(ProtocolField(key: "dhcp.requested_ip", label: "Requested IP", value: requestedIP))
        }
        if let serverIP {
            fields.append(ProtocolField(key: "dhcp.server_ip", label: "Server IP", value: serverIP))
        }

        var summary = "DHCP \(msgType) - Transaction ID \(String(format: "0x%08x", xid))"
        if let hostname { summary += " (\(hostname))" }
        else if yiaddr != "0.0.0.0" { summary += " (\(yiaddr))" }

        let layer = ProtocolLayer(
            protocolId: "dhcp",
            title: "Dynamic Host Configuration Protocol (\(msgType))",
            span: ByteSpan(offset: offset, length: end - offset),
            fields: fields
        )
        return ExtendedDissectionResult(protocolName: "DHCP", layer: layer, summary: summary)
    }

    // MARK: - NTP

    public static func dissectNTP(
        _ bytes: PacketBytes,
        offset: Int,
        end: Int,
        srcPort: UInt16,
        dstPort: UInt16
    ) -> ExtendedDissectionResult? {
        guard (srcPort == 123 || dstPort == 123), end - offset >= 48 else { return nil }
        let b0 = bytes[offset]
        let li = (b0 >> 6) & 0x03
        let version = (b0 >> 3) & 0x07
        let mode = b0 & 0x07
        guard (1...4).contains(version) else { return nil }

        let modeName: String
        switch mode {
        case 1: modeName = "Symmetric Active"
        case 2: modeName = "Symmetric Passive"
        case 3: modeName = "Client"
        case 4: modeName = "Server"
        case 5: modeName = "Broadcast"
        default: modeName = "Mode \(mode)"
        }

        let stratum = bytes[offset + 1]
        let stratumLabel: String
        if stratum == 0 { stratumLabel = "0 (Kiss-o'-Death)" }
        else if stratum == 1 { stratumLabel = "1 (Primary)" }
        else if stratum <= 15 { stratumLabel = "\(stratum) (Secondary)" }
        else { stratumLabel = "\(stratum) (Unsynchronized)" }

        let refID: String
        if stratum <= 1 {
            refID = bytes.asciiString((offset + 12)..<(offset + 16), stopAtNull: true)
        } else {
            refID = bytes.ipv4String(at: offset + 12)
        }
        let txSeconds = bytes.readUInt32BE(at: offset + 40) ?? 0

        let layer = ProtocolLayer(
            protocolId: "ntp",
            title: "Network Time Protocol (NTPv\(version), \(modeName))",
            span: ByteSpan(offset: offset, length: 48),
            fields: [
                ProtocolField(key: "ntp.version", label: "Version", value: "\(version)", span: ByteSpan(offset: offset, length: 1)),
                ProtocolField(key: "ntp.mode", label: "Mode", value: modeName, span: ByteSpan(offset: offset, length: 1)),
                ProtocolField(key: "ntp.li", label: "Leap Indicator", value: "\(li)", span: ByteSpan(offset: offset, length: 1)),
                ProtocolField(key: "ntp.stratum", label: "Stratum", value: stratumLabel, span: ByteSpan(offset: offset + 1, length: 1)),
                ProtocolField(key: "ntp.refid", label: "Reference ID", value: refID, span: ByteSpan(offset: offset + 12, length: 4)),
                ProtocolField(key: "ntp.tx_sec", label: "Transmit Timestamp (sec)", value: "\(txSeconds)", span: ByteSpan(offset: offset + 40, length: 4)),
            ]
        )
        return ExtendedDissectionResult(
            protocolName: "NTP",
            layer: layer,
            summary: "NTPv\(version) \(modeName), stratum \(stratum)" + (refID.isEmpty ? "" : ", ref=\(refID)")
        )
    }

    // MARK: - SSH Banner

    public static func dissectSSH(_ bytes: PacketBytes, offset: Int, end: Int) -> ExtendedDissectionResult? {
        let len = end - offset
        guard len >= 8 else { return nil }
        let sampleLen = min(len, 128)
        let text = bytes.asciiString(offset..<(offset + sampleLen))
        guard text.hasPrefix("SSH-2.0-") || text.hasPrefix("SSH-1.99-") else { return nil }

        let banner = text.split(whereSeparator: { $0 == "\r" || $0 == "\n" }).first.map(String.init) ?? text
        let parts = banner.split(separator: "-", maxSplits: 2).map(String.init)
        let protoVer = parts.count >= 2 ? parts[1] : "2.0"
        let software = parts.count >= 3 ? parts[2] : ""

        let layer = ProtocolLayer(
            protocolId: "ssh",
            title: "SSH Protocol (\(banner))",
            span: ByteSpan(offset: offset, length: min(len, banner.utf8.count)),
            fields: [
                ProtocolField(key: "ssh.protocol", label: "Protocol", value: banner, span: ByteSpan(offset: offset, length: min(len, banner.utf8.count))),
                ProtocolField(key: "ssh.version", label: "SSH Version", value: protoVer),
                ProtocolField(key: "ssh.software", label: "Software", value: software),
            ]
        )
        return ExtendedDissectionResult(protocolName: "SSH", layer: layer, summary: "Protocol: \(banner)")
    }

    // MARK: - Strict RFC 6455 WebSocket Frame

    public static func dissectWebSocket(
        _ bytes: PacketBytes,
        offset: Int,
        end: Int,
        srcPort: UInt16,
        dstPort: UInt16
    ) -> ExtendedDissectionResult? {
        let wsPorts: Set<UInt16> = [80, 8080, 3000, 8000, 8008, 9001]
        guard wsPorts.contains(srcPort) || wsPorts.contains(dstPort) else { return nil }

        let segLen = end - offset
        guard segLen >= 2 else { return nil }
        let b0 = bytes[offset]
        let b1 = bytes[offset + 1]

        // Require RSV1/2/3 == 0 and valid RFC 6455 opcode.
        guard (b0 & 0x70) == 0 else { return nil }
        let fin = (b0 & 0x80) != 0
        let opcode = b0 & 0x0F
        let opcodeName: String
        switch opcode {
        case 1: opcodeName = "Text"
        case 2: opcodeName = "Binary"
        case 8: opcodeName = "Close"
        case 9: opcodeName = "Ping"
        case 10: opcodeName = "Pong"
        default: return nil
        }

        let masked = (b1 & 0x80) != 0
        var payloadLen = Int(b1 & 0x7F)
        var cursor = offset + 2
        if payloadLen == 126 {
            guard let ext = bytes.readUInt16BE(at: cursor) else { return nil }
            payloadLen = Int(ext)
            cursor += 2
        } else if payloadLen == 127 {
            return nil // Reject huge frames for single-segment heuristic.
        }

        let maskOffset = cursor
        if masked {
            guard cursor + 4 <= end else { return nil }
            cursor += 4
        }

        // Strict invariant: header + payload must match exact TCP segment length.
        guard cursor + payloadLen == end, payloadLen > 0 else { return nil }

        var preview: String?
        if opcode == 1 {
            var decoded = bytes.sliceBytes(cursor..<(cursor + payloadLen))
            if masked {
                let m0 = bytes[maskOffset]
                let m1 = bytes[maskOffset + 1]
                let m2 = bytes[maskOffset + 2]
                let m3 = bytes[maskOffset + 3]
                let maskArr = [m0, m1, m2, m3]
                for i in 0..<decoded.count {
                    decoded[i] ^= maskArr[i & 3]
                }
            }
            guard let str = String(bytes: decoded, encoding: .utf8) else {
                return nil // Not valid UTF-8 text -> reject heuristic match.
            }
            preview = str.count > 80 ? String(str.prefix(80)) + "…" : str
        }

        var fields: [ProtocolField] = [
            ProtocolField(key: "websocket.fin", label: "FIN", value: fin ? "1" : "0", span: ByteSpan(offset: offset, length: 1)),
            ProtocolField(key: "websocket.opcode", label: "Opcode", value: "\(opcodeName) (\(opcode))", span: ByteSpan(offset: offset, length: 1)),
            ProtocolField(key: "websocket.masked", label: "Masked", value: masked ? "1" : "0", span: ByteSpan(offset: offset + 1, length: 1)),
            ProtocolField(key: "websocket.payload_len", label: "Payload Length", value: "\(payloadLen)"),
        ]
        if let preview {
            fields.append(ProtocolField(key: "websocket.payload_text", label: "Payload Text", value: preview, span: ByteSpan(offset: cursor, length: payloadLen)))
        }

        let summary = preview.map { "WebSocket \(opcodeName) (\(payloadLen)B): \($0)" } ?? "WebSocket \(opcodeName) (\(payloadLen)B)"
        let layer = ProtocolLayer(
            protocolId: "websocket",
            title: "WebSocket (\(opcodeName), Len: \(payloadLen))",
            span: ByteSpan(offset: offset, length: segLen),
            fields: fields
        )
        return ExtendedDissectionResult(protocolName: "WebSocket", layer: layer, summary: summary)
    }
}
