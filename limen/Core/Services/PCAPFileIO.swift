//
//  PCAPFileIO.swift
//  limen
//
//  Pure-Swift classic PCAP writer and auto-detecting PCAP / PCAPNG reader
//  supporting little/big-endian microsecond/nanosecond PCAP and PCAPNG SHB/IDB/EPB/SPB.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public final class PCAPWriter: @unchecked Sendable {
    private static let writeBufferThreshold = 65_536

    private let handle: FileHandle
    private let lock = NSLock()
    private var buffer: Data
    private var closed = false
    public let linkType: Int32
    public let snaplen: Int32

    public init(url: URL, linkType: Int32, snaplen: Int32 = 65535) throws {
        self.linkType = linkType
        self.snaplen = max(64, snaplen)

        let fm = FileManager.default
        if !fm.createFile(atPath: url.path, contents: nil, attributes: nil) {
            throw PacketCaptureError.captureFailed("Could not create PCAP file at '\(url.path)'.")
        }
        self.handle = try FileHandle(forWritingTo: url)
        self.buffer = Data()
        self.buffer.reserveCapacity(Self.writeBufferThreshold + 2048)

        self.buffer.appendLE(UInt32(0xa1b2_c3d4))
        self.buffer.appendLE(UInt16(2))
        self.buffer.appendLE(UInt16(4))
        self.buffer.appendLE(UInt32(0))
        self.buffer.appendLE(UInt32(0))
        self.buffer.appendLE(UInt32(self.snaplen))
        self.buffer.appendLE(UInt32(bitPattern: linkType))
        try flushBufferLocked()
    }

    public func writePacket(_ packet: RawCapturedPacket) throws {
        try writePacket(timestamp: packet.timestamp, bytes: packet.bytes, wireLength: packet.wireLength)
    }

    public func writePacket(timestamp: Date, bytes: Data, wireLength: Int) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }

        let interval = max(0, timestamp.timeIntervalSince1970)
        let sec = UInt32(min(UInt64(UInt32.max), UInt64(interval)))
        let usec = UInt32(max(0, min(999_999, Int((interval - Double(sec)) * 1_000_000.0))))

        let recordSize = 16 + bytes.count
        if !buffer.isEmpty && buffer.count + recordSize > Self.writeBufferThreshold {
            try flushBufferLocked()
        }

        buffer.appendLE(sec)
        buffer.appendLE(usec)
        buffer.appendLE(UInt32(bytes.count))
        buffer.appendLE(UInt32(max(bytes.count, wireLength)))
        buffer.append(bytes)

        if buffer.count >= Self.writeBufferThreshold {
            try flushBufferLocked()
        }
    }

    private func flushBufferLocked() throws {
        guard !buffer.isEmpty else { return }
        try handle.write(contentsOf: buffer)
        buffer.removeAll(keepingCapacity: true)
    }

    public func flush() {
        lock.lock()
        defer { lock.unlock() }
        if !closed {
            try? flushBufferLocked()
            try? handle.synchronize()
        }
    }

    public func close() {
        lock.lock()
        defer { lock.unlock() }
        if !closed {
            try? flushBufferLocked()
            try? handle.synchronize()
            try? handle.close()
            closed = true
        }
    }

    deinit {
        close()
    }
}

/// Ring-buffer rotating PCAP writer (`<stem>_00001.<ext>`, `<stem>_00002.<ext>`, ...).
public final class PCAPRingWriter: @unchecked Sendable {
    private let baseURL: URL
    private let linkType: Int32
    private let snaplen: Int32
    private let maxFileSizeBytes: UInt64
    private let maxFiles: Int
    private let lock = NSLock()

    private var writer: PCAPWriter?
    private var fileIndex = 0
    private var currentBytesWritten: UInt64 = 0
    private var currentPacketsInFile = 0
    private var trackedFiles: [URL] = []
    private var closed = false

    public var createdFiles: [URL] {
        lock.lock()
        defer { lock.unlock() }
        return trackedFiles
    }

    public init(
        baseURL: URL,
        linkType: Int32,
        snaplen: Int32 = 65535,
        maxFileSizeBytes: UInt64,
        maxFiles: Int = 0
    ) throws {
        self.baseURL = baseURL
        self.linkType = linkType
        self.snaplen = max(64, snaplen)
        self.maxFileSizeBytes = max(1024, maxFileSizeBytes)
        self.maxFiles = max(0, maxFiles)
        try rotateLocked()
    }

    public func writePacket(_ packet: RawCapturedPacket) throws {
        try writePacket(timestamp: packet.timestamp, bytes: packet.bytes, wireLength: packet.wireLength)
    }

    public func writePacket(timestamp: Date, bytes: Data, wireLength: Int) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }

        let recordBytes = UInt64(16 + bytes.count)
        if currentPacketsInFile > 0 && currentBytesWritten + recordBytes > maxFileSizeBytes {
            try rotateLocked()
        }
        try writer?.writePacket(timestamp: timestamp, bytes: bytes, wireLength: wireLength)
        currentBytesWritten += recordBytes
        currentPacketsInFile += 1
    }

    private func rotateLocked() throws {
        writer?.close()
        fileIndex += 1

        let dir = baseURL.deletingLastPathComponent()
        let ext = baseURL.pathExtension
        let stem = baseURL.deletingPathExtension().lastPathComponent
        let suffix = String(format: "%05d", fileIndex)
        let fileName = ext.isEmpty ? "\(stem)_\(suffix)" : "\(stem)_\(suffix).\(ext)"
        let nextURL = dir.appendingPathComponent(fileName)

        let nextWriter = try PCAPWriter(url: nextURL, linkType: linkType, snaplen: snaplen)
        writer = nextWriter
        currentBytesWritten = 24
        currentPacketsInFile = 0
        trackedFiles.append(nextURL)

        if maxFiles > 0 {
            while trackedFiles.count > maxFiles {
                let oldest = trackedFiles.removeFirst()
                try? FileManager.default.removeItem(at: oldest)
            }
        }
    }

    public func flush() {
        lock.lock()
        defer { lock.unlock() }
        writer?.flush()
    }

    public func close() {
        lock.lock()
        defer { lock.unlock() }
        if !closed {
            writer?.close()
            writer = nil
            closed = true
        }
    }

    deinit {
        close()
    }
}

public enum PCAPFileReader {
    public static func read(url: URL) throws -> (linkType: Int32, packets: [RawCapturedPacket]) {
        let data: Data
        do {
            if let mapped = try? Data(contentsOf: url, options: .alwaysMapped) {
                data = mapped
            } else {
                data = try Data(contentsOf: url, options: .mappedIfSafe)
            }
        } catch {
            throw PacketCaptureError.invalidCaptureFile("Could not read '\(url.path)': \(error.localizedDescription)")
        }

        if data.count >= 65_536 {
            data.withUnsafeBytes { rawBuf in
                if let base = rawBuf.baseAddress {
                    _ = posix_madvise(UnsafeMutableRawPointer(mutating: base), data.count, POSIX_MADV_SEQUENTIAL)
                }
            }
        }

        guard data.count >= 4 else {
            throw PacketCaptureError.invalidCaptureFile("File is too small to be a valid PCAP or PCAPNG capture.")
        }

        let magicLE = data.readUInt32(at: 0, littleEndian: true) ?? 0
        if magicLE == 0x0a0d_0d0a {
            return try readPCAPNG(data: data)
        }
        return try readClassicPCAP(data: data)
    }

    // MARK: - Classic PCAP

    /// Parses a 24-byte classic PCAP global header (supporting LE/BE microsecond/nanosecond magics).
    public static func parseClassicPCAPGlobalHeader(_ header: Data) -> (littleEndian: Bool, isNanosecond: Bool, linkType: Int32)? {
        guard header.count >= 24 else { return nil }
        let b0 = header[header.startIndex]
        let b1 = header[header.startIndex + 1]
        let b2 = header[header.startIndex + 2]
        let b3 = header[header.startIndex + 3]

        let littleEndian: Bool
        let isNanosecond: Bool
        if b0 == 0xd4 && b1 == 0xc3 && b2 == 0xb2 && b3 == 0xa1 {
            littleEndian = true; isNanosecond = false
        } else if b0 == 0xa1 && b1 == 0xb2 && b2 == 0xc3 && b3 == 0xd4 {
            littleEndian = false; isNanosecond = false
        } else if b0 == 0x4d && b1 == 0x3c && b2 == 0xb2 && b3 == 0xa1 {
            littleEndian = true; isNanosecond = true
        } else if b0 == 0xa1 && b1 == 0xb2 && b2 == 0x3c && b3 == 0x4d {
            littleEndian = false; isNanosecond = true
        } else {
            return nil
        }

        guard let networkRaw = header.readUInt32(at: 20, littleEndian: littleEndian) else {
            return nil
        }
        return (littleEndian: littleEndian, isNanosecond: isNanosecond, linkType: Int32(bitPattern: networkRaw))
    }

    private static func readClassicPCAP(data: Data) throws -> (linkType: Int32, packets: [RawCapturedPacket]) {
        guard data.count >= 24, let rawMagic = data.readUInt32(at: 0, littleEndian: false) else {
            throw PacketCaptureError.invalidCaptureFile("Truncated PCAP global header.")
        }

        guard let header = parseClassicPCAPGlobalHeader(data) else {
            throw PacketCaptureError.invalidCaptureFile("Unrecognized magic number 0x\(String(rawMagic, radix: 16)).")
        }
        let littleEndian = header.littleEndian
        let isNanosecond = header.isNanosecond
        let linkType = header.linkType

        var packets: [RawCapturedPacket] = []
        packets.reserveCapacity(max(64, (data.count - 24) / 128))
        var offset = 24
        var firstTimestamp: Date?
        var number = 1

        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            let total = rawBuf.count
            while offset + 16 <= total {
                let rawSec = base.loadUnaligned(fromByteOffset: offset, as: UInt32.self)
                let rawSub = base.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self)
                let rawIncl = base.loadUnaligned(fromByteOffset: offset + 8, as: UInt32.self)
                let rawOrig = base.loadUnaligned(fromByteOffset: offset + 12, as: UInt32.self)

                let tsSec = littleEndian ? UInt32(littleEndian: rawSec) : UInt32(bigEndian: rawSec)
                let tsSub = littleEndian ? UInt32(littleEndian: rawSub) : UInt32(bigEndian: rawSub)
                let capLen = Int(littleEndian ? UInt32(littleEndian: rawIncl) : UInt32(bigEndian: rawIncl))
                let origLen = Int(littleEndian ? UInt32(littleEndian: rawOrig) : UInt32(bigEndian: rawOrig))

                offset += 16
                guard capLen >= 0, offset + capLen <= total else {
                    break
                }
                let payload = Data(bytes: base.advanced(by: offset), count: capLen)
                offset += capLen

                let frac = isNanosecond ? Double(tsSub) / 1_000_000_000.0 : Double(tsSub) / 1_000_000.0
                let ts = Date(timeIntervalSince1970: Double(tsSec) + frac)
                if firstTimestamp == nil { firstTimestamp = ts }
                let rel = ts.timeIntervalSince(firstTimestamp ?? ts)

                packets.append(RawCapturedPacket(
                    number: number,
                    timestamp: ts,
                    relativeSeconds: max(0, rel),
                    linkType: linkType,
                    capturedLength: capLen,
                    wireLength: origLen,
                    bytes: payload
                ))
                number += 1
            }
        }

        return (linkType, packets)
    }

    // MARK: - PCAPNG

    private struct NGInterface {
        let linkType: Int32
        let timestampResolution: Double // seconds per tick
    }

    private static func readPCAPNG(data: Data) throws -> (linkType: Int32, packets: [RawCapturedPacket]) {
        var offset = 0
        var littleEndian = true
        var interfaces: [NGInterface] = []
        var packets: [RawCapturedPacket] = []
        var firstTimestamp: Date?
        var number = 1

        while offset + 12 <= data.count {
            let blockType: UInt32
            let blockLen: UInt32

            if offset + 12 <= data.count, data.readUInt32(at: offset, littleEndian: true) == 0x0a0d_0d0a {
                guard let bom = data.readUInt32(at: offset + 8, littleEndian: false) else {
                    throw PacketCaptureError.invalidCaptureFile("Truncated PCAPNG Section Header Block.")
                }
                if bom == 0x4d3c_2b1a {
                    littleEndian = true
                } else if bom == 0x1a2b_3c4d {
                    littleEndian = false
                } else {
                    throw PacketCaptureError.invalidCaptureFile("Invalid PCAPNG byte-order magic.")
                }
                blockType = 0x0a0d_0d0a
                blockLen = data.readUInt32(at: offset + 4, littleEndian: littleEndian) ?? 0
                interfaces.removeAll()
            } else {
                blockType = data.readUInt32(at: offset, littleEndian: littleEndian) ?? 0
                blockLen = data.readUInt32(at: offset + 4, littleEndian: littleEndian) ?? 0
            }

            let totalLen = Int(blockLen)
            guard totalLen >= 12, offset + totalLen <= data.count else {
                throw PacketCaptureError.invalidCaptureFile("Corrupt PCAPNG block length \(totalLen) at offset \(offset).")
            }

            let bodyStart = offset + 8
            let bodyEnd = offset + totalLen - 4

            switch blockType {
            case 0x0000_0001: // Interface Description Block (IDB)
                guard bodyEnd - bodyStart >= 8,
                      let ltRaw = data.readUInt16(at: bodyStart, littleEndian: littleEndian) else {
                    break
                }
                var tsRes = 1e-6 // default microseconds (10^-6)
                let optStart = bodyStart + 8
                var optOff = optStart
                while optOff + 4 <= bodyEnd {
                    guard let optCode = data.readUInt16(at: optOff, littleEndian: littleEndian),
                          let optLenU16 = data.readUInt16(at: optOff + 2, littleEndian: littleEndian) else {
                        break
                    }
                    optOff += 4
                    if optCode == 0 { break } // opt_endofopt
                    let optLen = Int(optLenU16)
                    guard optOff + optLen <= bodyEnd else { break }
                    if optCode == 9 && optLen >= 1 { // if_tsresol
                        let byte = data[data.startIndex + optOff]
                        if (byte & 0x80) != 0 {
                            let exp = Int(byte & 0x7F)
                            tsRes = pow(2.0, Double(-exp))
                        } else {
                            tsRes = pow(10.0, Double(-Int(byte)))
                        }
                    }
                    let padded = (optLen + 3) & ~3
                    optOff += padded
                }
                interfaces.append(NGInterface(linkType: Int32(ltRaw), timestampResolution: tsRes))

            case 0x0000_0006: // Enhanced Packet Block (EPB)
                guard bodyEnd - bodyStart >= 20,
                      let ifaceID = data.readUInt32(at: bodyStart, littleEndian: littleEndian),
                      let tsHigh = data.readUInt32(at: bodyStart + 4, littleEndian: littleEndian),
                      let tsLow = data.readUInt32(at: bodyStart + 8, littleEndian: littleEndian),
                      let capLenRaw = data.readUInt32(at: bodyStart + 12, littleEndian: littleEndian),
                      let origLenRaw = data.readUInt32(at: bodyStart + 16, littleEndian: littleEndian) else {
                    break
                }
                let capLen = Int(capLenRaw)
                let pktStart = bodyStart + 20
                guard capLen >= 0, pktStart + capLen <= bodyEnd else { break }
                let payload = data.subdata(in: pktStart..<(pktStart + capLen))
                let iface = Int(ifaceID) < interfaces.count ? interfaces[Int(ifaceID)] : NGInterface(linkType: 1, timestampResolution: 1e-6)
                let ticks = (UInt64(tsHigh) << 32) | UInt64(tsLow)
                let ts = Date(timeIntervalSince1970: Double(ticks) * iface.timestampResolution)
                if firstTimestamp == nil { firstTimestamp = ts }
                let rel = ts.timeIntervalSince(firstTimestamp ?? ts)

                packets.append(RawCapturedPacket(
                    number: number,
                    timestamp: ts,
                    relativeSeconds: max(0, rel),
                    linkType: iface.linkType,
                    capturedLength: capLen,
                    wireLength: Int(origLenRaw),
                    bytes: payload
                ))
                number += 1

            case 0x0000_0003: // Simple Packet Block (SPB)
                guard bodyEnd - bodyStart >= 4,
                      let origLenRaw = data.readUInt32(at: bodyStart, littleEndian: littleEndian) else {
                    break
                }
                let pktStart = bodyStart + 4
                let avail = bodyEnd - pktStart
                let capLen = min(avail, Int(origLenRaw))
                guard capLen >= 0, pktStart + capLen <= bodyEnd else { break }
                let payload = data.subdata(in: pktStart..<(pktStart + capLen))
                let lt = interfaces.first?.linkType ?? 1
                let ts = firstTimestamp ?? Date(timeIntervalSince1970: 0)
                packets.append(RawCapturedPacket(
                    number: number,
                    timestamp: ts,
                    relativeSeconds: 0,
                    linkType: lt,
                    capturedLength: capLen,
                    wireLength: Int(origLenRaw),
                    bytes: payload
                ))
                number += 1

            default:
                break
            }

            offset += totalLen
        }

        let primaryLinkType = interfaces.first?.linkType ?? packets.first?.linkType ?? DataLinkType.ethernet.rawValue
        return (primaryLinkType, packets)
    }
}

// MARK: - Data Endianness Helpers

private extension Data {
    mutating func appendLE(_ value: UInt16) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    mutating func appendLE(_ value: UInt32) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }

    func readUInt16(at offset: Int, littleEndian: Bool) -> UInt16? {
        guard offset >= 0, offset + 2 <= count else { return nil }
        let b0 = UInt16(self[startIndex + offset])
        let b1 = UInt16(self[startIndex + offset + 1])
        return littleEndian ? (b0 | (b1 << 8)) : ((b0 << 8) | b1)
    }

    func readUInt32(at offset: Int, littleEndian: Bool) -> UInt32? {
        guard offset >= 0, offset + 4 <= count else { return nil }
        let b0 = UInt32(self[startIndex + offset])
        let b1 = UInt32(self[startIndex + offset + 1])
        let b2 = UInt32(self[startIndex + offset + 2])
        let b3 = UInt32(self[startIndex + offset + 3])
        return littleEndian
            ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
            : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
    }
}
