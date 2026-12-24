//
//  PacketModels.swift
//  limen
//
//  Data models for packet capture, PCAP/PCAPNG I/O, L2-L7 protocol dissection,
//  and live process/PID attribution.
//

import Foundation

/// Standard libpcap / PCAP link-layer header types (DLT_*).
public struct DataLinkType: RawRepresentable, Hashable, Sendable, Codable {
    public let rawValue: Int32

    public init(rawValue: Int32) {
        self.rawValue = rawValue
    }

    public static let null = DataLinkType(rawValue: 0)          // DLT_NULL (BSD loopback)
    public static let ethernet = DataLinkType(rawValue: 1)      // DLT_EN10MB
    public static let rawIP = DataLinkType(rawValue: 12)        // DLT_RAW (OpenBSD/Linux)
    public static let rawIPAlt = DataLinkType(rawValue: 101)    // LINKTYPE_RAW (standard)
    public static let bsdLoop = DataLinkType(rawValue: 108)     // DLT_LOOP
    public static let linuxSLL = DataLinkType(rawValue: 113)    // DLT_LINUX_SLL
    public static let pktap = DataLinkType(rawValue: 149)       // DLT_PKTAP (macOS XNU)
    public static let pktapAlt = DataLinkType(rawValue: 258)    // LINKTYPE_PKTAP
    public static let linuxSLL2 = DataLinkType(rawValue: 276)   // DLT_LINUX_SLL2

    public var displayName: String {
        switch rawValue {
        case 0: return "NULL"
        case 1: return "EN10MB"
        case 12, 101: return "RAW"
        case 108: return "LOOP"
        case 113: return "LINUX_SLL"
        case 149, 258: return "PKTAP"
        case 276: return "LINUX_SLL2"
        default: return "DLT_\(rawValue)"
        }
    }
}

/// Capture-capable network interface metadata returned by `libpcap`.
public struct CaptureDeviceInfo: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let name: String
    public let description: String?
    public let isUp: Bool
    public let isRunning: Bool
    public let isLoopback: Bool
    public let isWireless: Bool
    public let ipv4Addresses: [String]
    public let ipv6Addresses: [String]
    public let canCaptureLive: Bool

    public init(
        name: String,
        description: String? = nil,
        isUp: Bool = false,
        isRunning: Bool = false,
        isLoopback: Bool = false,
        isWireless: Bool = false,
        ipv4Addresses: [String] = [],
        ipv6Addresses: [String] = [],
        canCaptureLive: Bool = false
    ) {
        self.id = name
        self.name = name
        self.description = description
        self.isUp = isUp
        self.isRunning = isRunning
        self.isLoopback = isLoopback
        self.isWireless = isWireless
        self.ipv4Addresses = ipv4Addresses
        self.ipv6Addresses = ipv6Addresses
        self.canCaptureLive = canCaptureLive
    }
}

/// Raw frame captured from `libpcap` or loaded from a PCAP/PCAPNG file.
public struct RawCapturedPacket: Sendable, Codable, Equatable {
    public let number: Int
    public let timestamp: Date
    public let relativeSeconds: Double
    public let linkType: Int32
    public let capturedLength: Int
    public let wireLength: Int
    public let bytes: Data
    public let pid: Int32?
    public let processName: String?

    public init(
        number: Int,
        timestamp: Date,
        relativeSeconds: Double = 0,
        linkType: Int32,
        capturedLength: Int? = nil,
        wireLength: Int? = nil,
        bytes: Data,
        pid: Int32? = nil,
        processName: String? = nil
    ) {
        self.number = number
        self.timestamp = timestamp
        self.relativeSeconds = relativeSeconds
        self.linkType = linkType
        self.capturedLength = capturedLength ?? bytes.count
        self.wireLength = wireLength ?? bytes.count
        self.bytes = bytes
        self.pid = pid
        self.processName = processName
    }
}

/// Byte slice within `RawCapturedPacket.bytes` for synchronized protocol-tree/hex highlighting.
public struct ByteSpan: Hashable, Sendable, Codable {
    public let offset: Int
    public let length: Int

    public init(offset: Int, length: Int) {
        self.offset = max(0, offset)
        self.length = max(0, length)
    }

    public var endOffset: Int { offset + length }
}

/// Single key/value field inside a dissected protocol layer.
public struct ProtocolField: Hashable, Sendable, Codable {
    public let key: String
    public let label: String
    public let value: String
    public let span: ByteSpan?

    public init(key: String, label: String, value: String, span: ByteSpan? = nil) {
        self.key = key
        self.label = label
        self.value = value
        self.span = span
    }
}

/// Dissected protocol layer (frame, eth, vlan, arp, ip, ipv6, tcp, udp, icmp, icmpv6, dns, tls, http).
public struct ProtocolLayer: Hashable, Sendable, Codable {
    public let protocolId: String
    public let title: String
    public let span: ByteSpan
    public let fields: [ProtocolField]

    public init(protocolId: String, title: String, span: ByteSpan, fields: [ProtocolField]) {
        self.protocolId = protocolId
        self.title = title
        self.span = span
        self.fields = fields
    }
}

/// Compact typed TCP header metadata for zero-allocation analysis hot paths.
public struct TCPPacketMeta: Hashable, Sendable, Codable {
    public let seq: UInt32
    public let ack: UInt32
    public let flags: UInt8
    public let window: UInt16
    public let payloadLength: UInt32

    nonisolated public init(
        seq: UInt32,
        ack: UInt32,
        flags: UInt8,
        window: UInt16,
        payloadLength: UInt32
    ) {
        self.seq = seq
        self.ack = ack
        self.flags = flags
        self.window = window
        self.payloadLength = payloadLength
    }

    public var isFIN: Bool { (flags & 0x01) != 0 }
    public var isSYN: Bool { (flags & 0x02) != 0 }
    public var isRST: Bool { (flags & 0x04) != 0 }
    public var isPSH: Bool { (flags & 0x08) != 0 }
    public var isACK: Bool { (flags & 0x10) != 0 }
}

/// Fully dissected packet with L2-L7 layers, summary metadata, and optional PID attribution.
public struct DissectedPacket: Identifiable, Sendable, Codable {
    public let id: Int
    public let number: Int
    public let timestamp: Date
    public let relativeSeconds: Double
    public let source: String
    public let destination: String
    public let sourcePort: UInt16?
    public let destinationPort: UInt16?
    public let topProtocol: String
    public let capturedLength: Int
    public let wireLength: Int
    public let info: String
    public let pid: Int32?
    public let processName: String?
    public let layers: [ProtocolLayer]
    public let rawBytes: Data
    public let tcpMeta: TCPPacketMeta?

    public init(
        number: Int,
        timestamp: Date,
        relativeSeconds: Double,
        source: String,
        destination: String,
        sourcePort: UInt16? = nil,
        destinationPort: UInt16? = nil,
        topProtocol: String,
        capturedLength: Int,
        wireLength: Int,
        info: String,
        pid: Int32? = nil,
        processName: String? = nil,
        layers: [ProtocolLayer],
        rawBytes: Data,
        tcpMeta: TCPPacketMeta? = nil
    ) {
        self.id = number
        self.number = number
        self.timestamp = timestamp
        self.relativeSeconds = relativeSeconds
        self.source = source
        self.destination = destination
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.topProtocol = topProtocol
        self.capturedLength = capturedLength
        self.wireLength = wireLength
        self.info = info
        self.pid = pid
        self.processName = processName
        self.layers = layers
        self.rawBytes = rawBytes
        self.tcpMeta = tcpMeta
    }
}

/// Statistics summary returned when a live capture session finishes.
public struct LiveCaptureSummary: Sendable, Codable {
    public let interface: String
    public let linkTypeName: String
    public let filter: String?
    public let packetsCaptured: Int
    public let packetsReceivedByFilter: UInt32
    public let packetsDroppedByKernel: UInt32
    public let packetsDroppedByInterface: UInt32
    public let durationSeconds: Double
    public let outputFile: String?

    public init(
        interface: String,
        linkTypeName: String,
        filter: String? = nil,
        packetsCaptured: Int,
        packetsReceivedByFilter: UInt32 = 0,
        packetsDroppedByKernel: UInt32 = 0,
        packetsDroppedByInterface: UInt32 = 0,
        durationSeconds: Double,
        outputFile: String? = nil
    ) {
        self.interface = interface
        self.linkTypeName = linkTypeName
        self.filter = filter
        self.packetsCaptured = packetsCaptured
        self.packetsReceivedByFilter = packetsReceivedByFilter
        self.packetsDroppedByKernel = packetsDroppedByKernel
        self.packetsDroppedByInterface = packetsDroppedByInterface
        self.durationSeconds = durationSeconds
        self.outputFile = outputFile
    }
}

/// Errors emitted by live capture, BPF compilation, or PCAP/PCAPNG file I/O.
public enum PacketCaptureError: Error, LocalizedError, Sendable {
    case libpcapUnavailable
    case permissionDenied(interface: String, detail: String)
    case interfaceNotFound(String)
    case invalidBPFFilter(expression: String, detail: String)
    case invalidCaptureFile(String)
    case captureFailed(String)

    public var errorDescription: String? {
        switch self {
        case .libpcapUnavailable:
            return "libpcap could not be loaded on this system. Install libpcap (e.g. libpcap0.8 on Debian/Ubuntu)."
        case .permissionDenied(let iface, let detail):
            #if os(macOS)
            return "Permission denied capturing on '\(iface)' (\(detail)). Run with `sudo limen pkt capture -i \(iface)` or install Wireshark's ChmodBPF helper for /dev/bpf* access."
            #else
            return "Permission denied capturing on '\(iface)' (\(detail)). Run with `sudo limen pkt capture -i \(iface)` or grant CAP_NET_RAW/CAP_NET_ADMIN capabilities to the binary (`sudo setcap cap_net_raw,cap_net_admin=eip $(which limen)`)."
            #endif
        case .interfaceNotFound(let iface):
            return "Capture interface '\(iface)' not found. Run `limen pkt interfaces` to list available devices."
        case .invalidBPFFilter(let expr, let detail):
            return "Invalid BPF filter '\(expr)': \(detail)"
        case .invalidCaptureFile(let message):
            return "Invalid capture file: \(message)"
        case .captureFailed(let message):
            return "Packet capture failed: \(message)"
        }
    }
}
