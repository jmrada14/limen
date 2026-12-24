//
//  PacketAnalyzerStore+Capture.swift
//  limen
//
//  Live libpcap capture controller, synchronized ByteSpan hex/ASCII AttributedString
//  builder, and filtered PCAP / JSON export helpers for PacketAnalyzerView.
//

import Combine
import Foundation
import SwiftUI

// MARK: - Thread-Safe Live Session Holder

private final class LiveSessionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var session: LivePcapSession?
    private var task: Task<Void, Never>?

    func setSession(_ session: LivePcapSession?) {
        lock.lock()
        self.session = session
        lock.unlock()
    }

    func setTask(_ task: Task<Void, Never>?) {
        lock.lock()
        let previous = self.task
        self.task = task
        lock.unlock()
        previous?.cancel()
    }

    func stopAll() {
        lock.lock()
        let currentSession = session
        let currentTask = task
        task = nil
        lock.unlock()
        currentSession?.breakLoop()
        currentTask?.cancel()
    }

    func clearSession() {
        lock.lock()
        session = nil
        lock.unlock()
    }
}

// MARK: - Live Packet Capture Controller

@MainActor
final class LiveCaptureController: ObservableObject {
    @Published var availableDevices: [CaptureDeviceInfo] = []
    @Published var selectedInterface: String = "en0"
    @Published var bpfFilter: String = ""
    @Published var maxPackets: Int = 200
    @Published var isCapturing: Bool = false
    @Published var capturedCount: Int = 0
    @Published var errorMessage: String?
    @Published var isPermissionError: Bool = false
    @Published var statusSummary: String?

    private let sessionBox = LiveSessionBox()

    deinit {
        sessionBox.stopAll()
    }

    func refreshDevices() {
        Task.detached(priority: .userInitiated) { [weak self] in
            let devices = (try? LibpcapBridge.listDevices()) ?? []
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.availableDevices = devices
                guard !devices.isEmpty else { return }

                if !devices.contains(where: { $0.name == self.selectedInterface }) {
                    if let en0 = devices.first(where: { $0.name == "en0" }) {
                        self.selectedInterface = en0.name
                    } else if let active = devices.first(where: { !$0.isLoopback && $0.isUp && $0.isRunning }) {
                        self.selectedInterface = active.name
                    } else if let lo0 = devices.first(where: { $0.name == "lo0" }) {
                        self.selectedInterface = lo0.name
                    } else if let first = devices.first {
                        self.selectedInterface = first.name
                    }
                }
            }
        }
    }

    func startCapture(
        interface: String,
        bpfFilter: String,
        maxPackets: Int,
        into store: PacketAnalyzerStore
    ) {
        guard !isCapturing else { return }

        let targetInterface = interface.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !targetInterface.isEmpty else {
            errorMessage = "Please select a capture interface."
            isPermissionError = false
            return
        }

        let trimmedFilter = bpfFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        let packetLimit = max(1, maxPackets)
        let bufferSize = Int32(PacketParallelEngine.hardwareProfile.recommendedPcapBufferBytes)
        let sessionBox = self.sessionBox

        errorMessage = nil
        isPermissionError = false
        statusSummary = nil
        capturedCount = 0
        isCapturing = true

        store.packetFileName = "Live: \(targetInterface)"
        store.allPackets = []
        store.filteredPackets = []
        store.packetStats = nil
        store.expertReport = nil
        store.streams = []
        store.displayFilterError = nil
        store.packetLoadSummary = "Capturing on \(targetInterface)…"

        let task = Task.detached(priority: .userInitiated) { [weak self, weak store] in
            do {
                let session = try LibpcapBridge.openLive(
                    interface: targetInterface,
                    snaplen: 65535,
                    promiscuous: true,
                    timeoutMs: 100,
                    bpfFilter: trimmedFilter.isEmpty ? nil : trimmedFilter,
                    bufferSizeBytes: bufferSize
                )
                sessionBox.setSession(session)
                defer {
                    session.close()
                    sessionBox.clearSession()
                }

                var firstTimestamp: Date?
                var nextNumber = 1
                var pendingRaw: [RawCapturedPacket] = []
                pendingRaw.reserveCapacity(32)
                var allDissected: [DissectedPacket] = []
                allDissected.reserveCapacity(min(packetLimit, 1024))
                var lastFlushNs = DispatchTime.now().uptimeNanoseconds

                while !Task.isCancelled && (allDissected.count + pendingRaw.count) < packetLimit {
                    let result = try session.nextPacket()
                    var forceFlush = false
                    var reachedEOF = false

                    switch result {
                    case .packet(let timestamp, let bytes, let wireLength):
                        if firstTimestamp == nil {
                            firstTimestamp = timestamp
                        }
                        let relative = max(0, timestamp.timeIntervalSince(firstTimestamp ?? timestamp))
                        pendingRaw.append(RawCapturedPacket(
                            number: nextNumber,
                            timestamp: timestamp,
                            relativeSeconds: relative,
                            linkType: session.linkType,
                            capturedLength: bytes.count,
                            wireLength: wireLength,
                            bytes: bytes
                        ))
                        nextNumber += 1
                        forceFlush = (allDissected.count + pendingRaw.count) >= packetLimit

                    case .timeout:
                        break

                    case .eof:
                        forceFlush = true
                        reachedEOF = true
                    }

                    if !pendingRaw.isEmpty {
                        let nowNs = DispatchTime.now().uptimeNanoseconds
                        if forceFlush || pendingRaw.count >= 16 || (nowNs &- lastFlushNs) >= 180_000_000 {
                            let newlyDissected = PacketParallelEngine.dissectBatch(pendingRaw)
                            pendingRaw.removeAll(keepingCapacity: true)
                            allDissected.append(contentsOf: newlyDissected)
                            lastFlushNs = nowNs

                            await Self.publishLiveBatch(
                                allDissected,
                                interface: targetInterface,
                                controller: self,
                                store: store
                            )
                        }
                    }

                    if reachedEOF {
                        break
                    }
                }

                if !pendingRaw.isEmpty {
                    let newlyDissected = PacketParallelEngine.dissectBatch(pendingRaw)
                    pendingRaw.removeAll(keepingCapacity: true)
                    allDissected.append(contentsOf: newlyDissected)
                    await Self.publishLiveBatch(
                        allDissected,
                        interface: targetInterface,
                        controller: self,
                        store: store
                    )
                }

                let stats = session.stats()
                let finalCount = allDissected.count
                let dropSuffix = stats.droppedByKernel > 0 ? " (\(stats.droppedByKernel) kernel drops)" : ""
                let summary = "Captured \(finalCount) packet\(finalCount == 1 ? "" : "s") on \(targetInterface)\(dropSuffix)"

                await MainActor.run { [weak self, weak store] in
                    self?.capturedCount = finalCount
                    self?.isCapturing = false
                    self?.statusSummary = summary
                    store?.packetLoadSummary = summary
                }
            } catch {
                await MainActor.run { [weak self, weak store] in
                    guard let self else { return }
                    self.isCapturing = false
                    if case PacketCaptureError.permissionDenied(let iface, _) = error {
                        self.isPermissionError = true
                        self.errorMessage = "Live capture on \(iface) requires macOS /dev/bpf* read access. Install Wireshark's ChmodBPF package, or capture via Terminal (`sudo limen pkt capture -i \(iface) -w out.pcap`) and open the .pcap file here."
                    } else {
                        self.isPermissionError = false
                        self.errorMessage = error.localizedDescription
                    }
                    store?.packetLoadSummary = nil
                }
            }
        }
        sessionBox.setTask(task)
    }

    func stopCapture() {
        sessionBox.stopAll()
        isCapturing = false
    }

    private nonisolated static func publishLiveBatch(
        _ snapshot: [DissectedPacket],
        interface: String,
        controller: LiveCaptureController?,
        store: PacketAnalyzerStore?
    ) async {
        let stats = PacketStatisticsEngine.analyze(packets: snapshot)
        let expert = PacketExpertAnalyzer.analyze(packets: snapshot)
        let streams = StreamReassembler.listStreams(packets: snapshot)
        let count = snapshot.count

        await MainActor.run {
            controller?.capturedCount = count
            guard let store else { return }
            store.allPackets = snapshot
            store.packetStats = stats
            store.expertReport = expert
            store.streams = streams
            store.packetLoadSummary = "Live (\(interface)) • \(count) packets"
            store.applyDisplayFilter()
        }
    }
}

// MARK: - Synchronized ByteSpan Highlighted Hex/ASCII Builder

enum HighlightedHexDumpBuilder {
    private static let hexLUT: [UInt8] = Array("0123456789abcdef".utf8)

    /// Builds a 16-byte-per-line Wireshark-style hex + ASCII `AttributedString` (up to `maxBytes`),
    /// highlighting both the 2-char hex pair and ASCII character for every byte within `highlightedSpan`.
    nonisolated static func build(
        _ data: Data,
        highlightedSpan: ByteSpan?,
        maxBytes: Int = 4096
    ) -> AttributedString {
        let total = min(data.count, max(0, maxBytes))
        guard total > 0 else { return AttributedString() }

        let lineCount = (total + 15) / 16
        let trailer = data.count > maxBytes
            ? "\n... (\(data.count - maxBytes) more bytes truncated)"
            : ""

        var out: [UInt8] = []
        out.reserveCapacity(lineCount * 78 + trailer.utf8.count)

        var lineMeta: [(lineStartChar: Int, prefixLen: Int, byteStart: Int, byteEnd: Int)] = []
        lineMeta.reserveCapacity(lineCount)

        let lut = hexLUT

        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            var offset = 0
            while offset < total {
                if offset > 0 { out.append(0x0A) } // '\n'
                let lineStartChar = out.count
                let lineEnd = min(total, offset + 16)

                if offset <= 0xFFFF {
                    out.append(lut[(offset >> 12) & 0xF])
                    out.append(lut[(offset >> 8) & 0xF])
                    out.append(lut[(offset >> 4) & 0xF])
                    out.append(lut[offset & 0xF])
                } else {
                    out.append(contentsOf: String(offset, radix: 16).utf8)
                }
                out.append(0x20); out.append(0x20) // "  "
                let prefixLen = out.count - lineStartChar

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

                lineMeta.append((lineStartChar, prefixLen, offset, lineEnd))
                offset += 16
            }
        }

        if !trailer.isEmpty {
            out.append(contentsOf: trailer.utf8)
        }

        let plain = String(decoding: out, as: UTF8.self)
        var attributed = AttributedString(plain)

        guard let span = highlightedSpan, span.length > 0 else {
            return attributed
        }

        let spanStart = max(0, span.offset)
        let spanEnd = min(total, span.endOffset)
        guard spanStart < spanEnd else {
            return attributed
        }

        // Collect all strictly non-overlapping, sorted ASCII character ranges to highlight in O(N).
        var ranges: [(Int, Int)] = []
        ranges.reserveCapacity(lineCount * 2)

        for meta in lineMeta {
            if meta.byteEnd <= spanStart { continue }
            if meta.byteStart >= spanEnd { break }

            let localStart = max(0, spanStart - meta.byteStart)
            let localEnd = min(meta.byteEnd - meta.byteStart, spanEnd - meta.byteStart)
            guard localStart < localEnd else { continue }

            // Hex region: byte i starts at prefixLen + i * 3 + (i >= 8 ? 1 : 0)
            let hexFirst = meta.lineStartChar + meta.prefixLen + localStart * 3 + (localStart >= 8 ? 1 : 0)
            let lastByte = localEnd - 1
            let hexLastEnd = meta.lineStartChar + meta.prefixLen + lastByte * 3 + (lastByte >= 8 ? 1 : 0) + 2
            ranges.append((hexFirst, hexLastEnd))

            // ASCII region: starts after 16*3 + 1 (mid space) + 2 (separator) = 51 chars from prefix
            let asciiBase = meta.lineStartChar + meta.prefixLen + 51
            ranges.append((asciiBase + localStart, asciiBase + localEnd))
        }

        var highlightContainer = AttributeContainer()
        highlightContainer.backgroundColor = Color.accentColor.opacity(0.28)
        highlightContainer.foregroundColor = .primary
        highlightContainer.font = .system(size: 11, weight: .bold, design: .monospaced)

        var cursorIdx = attributed.startIndex
        var cursorOffset = 0

        for (start, end) in ranges where start < end && start >= cursorOffset {
            let startIdx = attributed.characters.index(cursorIdx, offsetBy: start - cursorOffset)
            let endIdx = attributed.characters.index(startIdx, offsetBy: end - start)
            attributed[startIdx..<endIdx].mergeAttributes(highlightContainer)
            cursorIdx = endIdx
            cursorOffset = end
        }

        return attributed
    }
}

// MARK: - Filtered Capture Export Helpers

extension PacketAnalyzerStore {
    /// Exports `filteredPackets` to a standard `.pcap` file using `PCAPWriter`.
    func exportFilteredPCAP(to url: URL) throws -> Int {
        let packets = filteredPackets
        guard !packets.isEmpty else {
            throw PacketCaptureError.captureFailed("No packets to export.")
        }

        let linkType = Self.inferLinkType(from: packets.first)
        let writer = try PCAPWriter(url: url, linkType: linkType)
        defer { writer.close() }

        for pkt in packets {
            try writer.writePacket(
                timestamp: pkt.timestamp,
                bytes: pkt.rawBytes,
                wireLength: pkt.wireLength
            )
        }
        return packets.count
    }

    /// Exports `filteredPackets` to a pretty-printed ISO-8601 `.json` file.
    func exportFilteredJSON(to url: URL) throws -> Int {
        let packets = filteredPackets
        guard !packets.isEmpty else {
            throw PacketCaptureError.captureFailed("No packets to export.")
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(packets)
        try data.write(to: url, options: .atomic)
        return packets.count
    }

    private static func inferLinkType(from packet: DissectedPacket?) -> Int32 {
        guard let dltName = packet?.layers
            .first(where: { $0.protocolId == "frame" })?
            .fields
            .first(where: { $0.key == "frame.dlt" })?
            .value
        else {
            return DataLinkType.ethernet.rawValue
        }

        switch dltName.uppercased() {
        case "NULL": return DataLinkType.null.rawValue
        case "EN10MB": return DataLinkType.ethernet.rawValue
        case "RAW": return DataLinkType.rawIPAlt.rawValue
        case "LOOP": return DataLinkType.bsdLoop.rawValue
        case "LINUX_SLL": return DataLinkType.linuxSLL.rawValue
        case "PKTAP": return DataLinkType.pktap.rawValue
        case "LINUX_SLL2": return DataLinkType.linuxSLL2.rawValue
        default:
            if dltName.uppercased().hasPrefix("DLT_"),
               let raw = Int32(dltName.dropFirst(4)) {
                return raw
            }
            return DataLinkType.ethernet.rawValue
        }
    }
}
