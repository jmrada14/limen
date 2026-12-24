//
//  PacketParallelEngine.swift
//  limen
//
//  Hardware-aware Apple Silicon (M-series) & multi-core acceleration for packet
//  dissection (P-core chunked concurrentPerform) and SIMD16 vectorized payload search.
//

import Foundation
import Dispatch
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct HardwareAccelerationProfile: Sendable, Codable, Equatable {
    public let architecture: String
    public let cpuBrand: String
    public let isAppleSilicon: Bool
    public let performanceCores: Int
    public let efficiencyCores: Int
    public let cacheLineBytes: Int
    public let recommendedPcapBufferBytes: Int

    public init(
        architecture: String,
        cpuBrand: String,
        isAppleSilicon: Bool,
        performanceCores: Int,
        efficiencyCores: Int,
        cacheLineBytes: Int,
        recommendedPcapBufferBytes: Int
    ) {
        self.architecture = architecture
        self.cpuBrand = cpuBrand
        self.isAppleSilicon = isAppleSilicon
        self.performanceCores = performanceCores
        self.efficiencyCores = efficiencyCores
        self.cacheLineBytes = cacheLineBytes
        self.recommendedPcapBufferBytes = recommendedPcapBufferBytes
    }
}

public enum PacketParallelEngine {
    public static let hardwareProfile: HardwareAccelerationProfile = detectHardware()

    private static func detectHardware() -> HardwareAccelerationProfile {
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "unknown"
        #endif

        #if os(macOS) && arch(arm64)
        let isAppleSilicon = true
        #else
        let isAppleSilicon = false
        #endif

        let fallbackCores = max(1, ProcessInfo.processInfo.activeProcessorCount)
        var brand = arch
        var perfCores = fallbackCores
        var effCores = 0
        var cacheLine = isAppleSilicon ? 128 : 64

        #if os(macOS)
        if let sysBrand = sysctlString("machdep.cpu.brand_string"), !sysBrand.isEmpty {
            brand = sysBrand
        }
        if let p = sysctlInt("hw.perflevel0.logicalcpu"), p > 0 {
            perfCores = p
        }
        if let e = sysctlInt("hw.perflevel1.logicalcpu"), e >= 0 {
            effCores = e
        }
        if let cl = sysctlInt("hw.cachelinesize"), cl > 0 {
            cacheLine = cl
        }
        #elseif os(Linux)
        if let cpuinfo = try? String(contentsOfFile: "/proc/cpuinfo", encoding: .utf8) {
            for line in cpuinfo.split(separator: "\n") {
                if line.lowercased().hasPrefix("model name") {
                    if let colon = line.firstIndex(of: ":") {
                        let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        if !value.isEmpty {
                            brand = value
                            break
                        }
                    }
                }
            }
        }
        #endif

        let recBuf = (isAppleSilicon || perfCores >= 8) ? (16 * 1024 * 1024) : (4 * 1024 * 1024)
        return HardwareAccelerationProfile(
            architecture: arch,
            cpuBrand: brand,
            isAppleSilicon: isAppleSilicon,
            performanceCores: max(1, perfCores),
            efficiencyCores: max(0, effCores),
            cacheLineBytes: max(32, cacheLine),
            recommendedPcapBufferBytes: recBuf
        )
    }

    #if os(macOS)
    private static func sysctlString(_ name: String) -> String? {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return nil }
        return String(cString: buf)
    }

    private static func sysctlInt(_ name: String) -> Int? {
        var value: Int64 = 0
        var size = MemoryLayout<Int64>.size
        guard sysctlbyname(name, &value, &size, nil, 0) == 0 else { return nil }
        return Int(value)
    }
    #endif

    // MARK: - Parallel Batch Dissection (P-Core Coarse Chunking)

    public static func dissectBatch(_ rawPackets: [RawCapturedPacket]) -> [DissectedPacket] {
        let count = rawPackets.count
        guard count > 0 else { return [] }

        let cores = hardwareProfile.performanceCores
        if count < 256 || cores <= 1 {
            var out: [DissectedPacket] = []
            out.reserveCapacity(count)
            for raw in rawPackets {
                out.append(PacketDissector.dissect(raw))
            }
            return out
        }

        let chunkCount = min(cores, max(1, count / 128))
        let chunkSize = (count + chunkCount - 1) / chunkCount
        let queue = DispatchQueue.global(qos: .userInitiated)

        return Array<DissectedPacket>(unsafeUninitializedCapacity: count) { outBuf, initializedCount in
            let dstBase = outBuf.baseAddress!
            rawPackets.withUnsafeBufferPointer { srcPtr in
                let srcBase = srcPtr.baseAddress!
                queue.sync {
                    DispatchQueue.concurrentPerform(iterations: chunkCount) { chunkIndex in
                        let start = chunkIndex * chunkSize
                        let end = min(count, start + chunkSize)
                        guard start < end else { return }
                        for i in start..<end {
                            dstBase.advanced(by: i).initialize(to: PacketDissector.dissect(srcBase[i]))
                        }
                    }
                }
            }
            initializedCount = count
        }
    }

    // MARK: - SIMD16 Vectorized Byte Search (ARM NEON / x86 SSE)

    public static func simdContains(
        haystack: Data,
        needle: [UInt8],
        caseInsensitiveASCII: Bool = false
    ) -> Bool {
        let nLen = needle.count
        guard nLen > 0 else { return true }
        let hLen = haystack.count
        guard hLen >= nLen else { return false }

        let firstByte = needle[0]
        let lowerFirst: UInt8
        let upperFirst: UInt8
        let hasCasePair: Bool
        if caseInsensitiveASCII && ((firstByte >= 0x41 && firstByte <= 0x5A) || (firstByte >= 0x61 && firstByte <= 0x7A)) {
            lowerFirst = firstByte | 0x20
            upperFirst = firstByte & 0xDF
            hasCasePair = true
        } else {
            lowerFirst = firstByte
            upperFirst = firstByte
            hasCasePair = false
        }

        let normalizedNeedle: [UInt8] = caseInsensitiveASCII
            ? needle.map { ($0 >= 0x41 && $0 <= 0x5A) ? ($0 | 0x20) : $0 }
            : needle

        return haystack.withUnsafeBytes { rawBuf -> Bool in
            guard let rawBase = rawBuf.baseAddress else { return false }
            let base = rawBase.assumingMemoryBound(to: UInt8.self)
            let lastStart = hLen - nLen
            var i = 0

            let vecLow = SIMD16<UInt8>(repeating: lowerFirst)
            let vecHigh = SIMD16<UInt8>(repeating: upperFirst)

            // 4x unrolled 16-byte NEON/SSE loop (64 bytes per iteration) using unaligned vector loads.
            let unrolledLimit = lastStart - 63
            while i <= unrolledLimit {
                let c0 = rawBase.loadUnaligned(fromByteOffset: i, as: SIMD16<UInt8>.self)
                let c1 = rawBase.loadUnaligned(fromByteOffset: i + 16, as: SIMD16<UInt8>.self)
                let c2 = rawBase.loadUnaligned(fromByteOffset: i + 32, as: SIMD16<UInt8>.self)
                let c3 = rawBase.loadUnaligned(fromByteOffset: i + 48, as: SIMD16<UInt8>.self)

                let m0 = hasCasePair ? ((c0 .== vecLow) .| (c0 .== vecHigh)) : (c0 .== vecLow)
                let m1 = hasCasePair ? ((c1 .== vecLow) .| (c1 .== vecHigh)) : (c1 .== vecLow)
                let m2 = hasCasePair ? ((c2 .== vecLow) .| (c2 .== vecHigh)) : (c2 .== vecLow)
                let m3 = hasCasePair ? ((c3 .== vecLow) .| (c3 .== vecHigh)) : (c3 .== vecLow)

                if any((m0 .| m1) .| (m2 .| m3)) {
                    if any(m0) {
                        for lane in 0..<16 where m0[lane] {
                            let pos = i + lane
                            if matchesAt(base: base, pos: pos, needle: normalizedNeedle, caseInsensitiveASCII: caseInsensitiveASCII) {
                                return true
                            }
                        }
                    }
                    if any(m1) {
                        for lane in 0..<16 where m1[lane] {
                            let pos = i + 16 + lane
                            if matchesAt(base: base, pos: pos, needle: normalizedNeedle, caseInsensitiveASCII: caseInsensitiveASCII) {
                                return true
                            }
                        }
                    }
                    if any(m2) {
                        for lane in 0..<16 where m2[lane] {
                            let pos = i + 32 + lane
                            if matchesAt(base: base, pos: pos, needle: normalizedNeedle, caseInsensitiveASCII: caseInsensitiveASCII) {
                                return true
                            }
                        }
                    }
                    if any(m3) {
                        for lane in 0..<16 where m3[lane] {
                            let pos = i + 48 + lane
                            if matchesAt(base: base, pos: pos, needle: normalizedNeedle, caseInsensitiveASCII: caseInsensitiveASCII) {
                                return true
                            }
                        }
                    }
                }
                i += 64
            }

            let vecLimit = lastStart - 15
            while i <= vecLimit {
                let chunk = rawBase.loadUnaligned(fromByteOffset: i, as: SIMD16<UInt8>.self)
                let mask = hasCasePair ? ((chunk .== vecLow) .| (chunk .== vecHigh)) : (chunk .== vecLow)
                if any(mask) {
                    for lane in 0..<16 where mask[lane] {
                        let pos = i + lane
                        if pos <= lastStart && matchesAt(base: base, pos: pos, needle: normalizedNeedle, caseInsensitiveASCII: caseInsensitiveASCII) {
                            return true
                        }
                    }
                }
                i += 16
            }

            while i <= lastStart {
                let b = base[i]
                let firstMatches = hasCasePair ? (b == lowerFirst || b == upperFirst) : (b == lowerFirst)
                if firstMatches && matchesAt(base: base, pos: i, needle: normalizedNeedle, caseInsensitiveASCII: caseInsensitiveASCII) {
                    return true
                }
                i += 1
            }
            return false
        }
    }

    @inline(__always)
    private static func matchesAt(
        base: UnsafePointer<UInt8>,
        pos: Int,
        needle: [UInt8],
        caseInsensitiveASCII: Bool
    ) -> Bool {
        if caseInsensitiveASCII {
            for j in 1..<needle.count {
                let b = base[pos + j]
                let norm = (b >= 0x41 && b <= 0x5A) ? (b | 0x20) : b
                if norm != needle[j] { return false }
            }
            return true
        }
        for j in 1..<needle.count {
            if base[pos + j] != needle[j] { return false }
        }
        return true
    }
}
