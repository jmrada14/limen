//
//  PacketCaptureService.swift
//  limen
//
//  Coordinates live libpcap capture, offline PCAP/PCAPNG reading & BPF filtering,
//  L2-L7 dissection, and O(1) live PID/process attribution from SocketSnapshotService.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// Async-signal-safe stop flag used only while live capture is active.
private var gCaptureStopFlag: sig_atomic_t = 0

private func handleCaptureSigInt(_ sig: Int32) {
    gCaptureStopFlag = 1
}

/// Maps dissected packet endpoints to owning `(pid, processName)` using cached socket snapshots.
public final class PacketProcessAttributor: @unchecked Sendable {
    private struct TupleKey: Hashable {
        let isTCP: Bool
        let localIP: String
        let localPort: UInt16
        let remoteIP: String
        let remotePort: UInt16
    }

    private struct PortKey: Hashable {
        let isTCP: Bool
        let port: UInt16
    }

    private struct Owner {
        let pid: Int32
        let processName: String
    }

    private let lock = NSLock()
    private let socketService: SocketSnapshotService
    private let refreshTTL: TimeInterval

    private var lastRefresh: Date = .distantPast
    private var exactTable: [TupleKey: Owner] = [:]
    private var listenTable: [PortKey: Owner] = [:]
    private var portFallbackTable: [PortKey: Owner] = [:]

    public init(socketService: SocketSnapshotService = .shared, refreshTTL: TimeInterval = 0.30) {
        self.socketService = socketService
        self.refreshTTL = refreshTTL
    }

    public func refreshIfNeeded() async {
        guard needsRefresh() else { return }
        guard let snapshot = try? await socketService.snapshotAsync() else { return }
        rebuild(from: snapshot)
    }

    public func lookup(for packet: DissectedPacket) -> (pid: Int32, processName: String)? {
        guard let srcPort = packet.sourcePort, let dstPort = packet.destinationPort else {
            return nil
        }
        let isTCP = packet.layers.contains(where: { $0.protocolId == "tcp" })
        let isUDP = packet.layers.contains(where: { $0.protocolId == "udp" })
        guard isTCP || isUDP else { return nil }

        lock.lock()
        defer { lock.unlock() }

        let forward = TupleKey(isTCP: isTCP, localIP: packet.source, localPort: srcPort, remoteIP: packet.destination, remotePort: dstPort)
        if let owner = exactTable[forward] { return (owner.pid, owner.processName) }

        let reverse = TupleKey(isTCP: isTCP, localIP: packet.destination, localPort: dstPort, remoteIP: packet.source, remotePort: srcPort)
        if let owner = exactTable[reverse] { return (owner.pid, owner.processName) }

        if let owner = listenTable[PortKey(isTCP: isTCP, port: dstPort)] { return (owner.pid, owner.processName) }
        if let owner = listenTable[PortKey(isTCP: isTCP, port: srcPort)] { return (owner.pid, owner.processName) }

        if let owner = portFallbackTable[PortKey(isTCP: isTCP, port: srcPort)] { return (owner.pid, owner.processName) }
        if let owner = portFallbackTable[PortKey(isTCP: isTCP, port: dstPort)] { return (owner.pid, owner.processName) }

        return nil
    }

    private func needsRefresh() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return Date().timeIntervalSince(lastRefresh) >= refreshTTL
    }

    private func rebuild(from snapshot: SocketSnapshot) {
        var newExact: [TupleKey: Owner] = [:]
        var newListen: [PortKey: Owner] = [:]
        var newPortFallback: [PortKey: Owner] = [:]

        for conn in snapshot.connections {
            guard let pid = conn.pid else { continue }
            let owner = Owner(pid: pid, processName: conn.processName ?? "pid:\(pid)")
            let isTCP = (conn.protocol == .tcp || conn.protocol == .tcp6)

            if conn.state == .listen {
                newListen[PortKey(isTCP: isTCP, port: conn.localPort)] = owner
            } else {
                let key = TupleKey(
                    isTCP: isTCP,
                    localIP: conn.localAddress,
                    localPort: conn.localPort,
                    remoteIP: conn.remoteAddress,
                    remotePort: conn.remotePort
                )
                newExact[key] = owner
            }
            if conn.localPort > 0 {
                newPortFallback[PortKey(isTCP: isTCP, port: conn.localPort)] = owner
            }
        }

        lock.lock()
        exactTable = newExact
        listenTable = newListen
        portFallbackTable = newPortFallback
        lastRefresh = Date()
        lock.unlock()
    }
}

public final class PacketCaptureService: @unchecked Sendable {
    private let networkProvider: NetworkProviding
    private let attributor: PacketProcessAttributor

    public init(
        networkProvider: NetworkProviding = NetworkProvider(),
        socketService: SocketSnapshotService = .shared
    ) {
        self.networkProvider = networkProvider
        self.attributor = PacketProcessAttributor(socketService: socketService)
    }

    public func listCaptureDevices() async throws -> [CaptureDeviceInfo] {
        let interfaces = (try? await networkProvider.listInterfaces()) ?? []
        return try LibpcapBridge.listDevices(enrichInterfaces: interfaces)
    }

    public func readCaptureFile(
        url: URL,
        bpfFilter: String? = nil,
        displayFilter: String? = nil,
        protocolFilter: String? = nil,
        offset: Int = 0,
        limit: Int = 0,
        writeFilteredTo: URL? = nil
    ) throws -> [DissectedPacket] {
        let (linkType, rawPackets) = try PCAPFileReader.read(url: url)

        let compiledBPF: CompiledBPFFilter?
        if let bpfFilter, !bpfFilter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            compiledBPF = try LibpcapBridge.compileOfflineFilter(expression: bpfFilter, linkType: linkType)
        } else {
            compiledBPF = nil
        }

        let compiledDisplay: DisplayFilter?
        if let displayFilter, !displayFilter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            compiledDisplay = try DisplayFilter.compile(displayFilter)
        } else {
            compiledDisplay = nil
        }

        let bpfFiltered: [RawCapturedPacket]
        if let compiledBPF {
            bpfFiltered = rawPackets.filter { compiledBPF.matches(bytes: $0.bytes, timestamp: $0.timestamp, wireLength: $0.wireLength) }
        } else {
            bpfFiltered = rawPackets
        }

        // Apple Silicon P-core / multi-core parallel batch dissection.
        let dissectedAll = PacketParallelEngine.dissectBatch(bpfFiltered)
        let protoNeedle = protocolFilter?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        let writer: PCAPWriter?
        if let writeFilteredTo {
            writer = try PCAPWriter(url: writeFilteredTo, linkType: linkType)
        } else {
            writer = nil
        }
        defer { writer?.close() }

        var matched: [DissectedPacket] = []
        var skipped = 0

        for idx in 0..<dissectedAll.count {
            let dissected = dissectedAll[idx]
            if let compiledDisplay, !compiledDisplay.matches(dissected) {
                continue
            }
            if let protoNeedle, !protoNeedle.isEmpty {
                let matchesTop = dissected.topProtocol.lowercased() == protoNeedle
                let matchesLayer = dissected.layers.contains(where: { $0.protocolId.lowercased() == protoNeedle })
                if !matchesTop && !matchesLayer {
                    continue
                }
            }
            if skipped < max(0, offset) {
                skipped += 1
                continue
            }
            try writer?.writePacket(bpfFiltered[idx])
            matched.append(dissected)
            if limit > 0 && matched.count >= limit {
                break
            }
        }
        writer?.flush()
        return matched
    }

    public func captureLive(
        interface: String?,
        bpfFilter: String? = nil,
        displayFilter: String? = nil,
        count: Int = 0,
        durationSeconds: Double? = nil,
        snaplen: Int32 = 65535,
        promiscuous: Bool = true,
        bufferSizeMB: Int? = nil,
        pidFilter: Int32? = nil,
        processFilter: String? = nil,
        writeTo: URL? = nil,
        ringFileSizeMB: Double? = nil,
        ringMaxFiles: Int = 0,
        onPacket: @Sendable (DissectedPacket) -> Void
    ) async throws -> LiveCaptureSummary {
        let compiledDisplay: DisplayFilter?
        if let displayFilter, !displayFilter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            compiledDisplay = try DisplayFilter.compile(displayFilter)
        } else {
            compiledDisplay = nil
        }

        let resolvedInterface: String
        if let interface, !interface.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            resolvedInterface = interface.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            let devs = try await listCaptureDevices()
            guard let picked = devs.first(where: { $0.isUp && !$0.isLoopback && $0.name != "any" }) ?? devs.first else {
                throw PacketCaptureError.captureFailed("No capture interfaces found.")
            }
            resolvedInterface = picked.name
        }

        let bufBytes = bufferSizeMB.map { Int32(max(1, $0) * 1024 * 1024) }
        let session = try LibpcapBridge.openLive(
            interface: resolvedInterface,
            snaplen: snaplen,
            promiscuous: promiscuous,
            timeoutMs: 100,
            bpfFilter: bpfFilter,
            bufferSizeBytes: bufBytes
        )
        defer { session.close() }

        let singleWriter: PCAPWriter?
        let ringWriter: PCAPRingWriter?
        if let writeTo {
            if let ringFileSizeMB, ringFileSizeMB > 0 {
                let maxBytes = UInt64(max(1024, ringFileSizeMB * 1024.0 * 1024.0))
                ringWriter = try PCAPRingWriter(
                    baseURL: writeTo,
                    linkType: session.linkType,
                    snaplen: snaplen,
                    maxFileSizeBytes: maxBytes,
                    maxFiles: ringMaxFiles
                )
                singleWriter = nil
            } else {
                singleWriter = try PCAPWriter(url: writeTo, linkType: session.linkType, snaplen: snaplen)
                ringWriter = nil
            }
        } else {
            singleWriter = nil
            ringWriter = nil
        }
        defer {
            singleWriter?.close()
            ringWriter?.close()
        }

        let startTime = Date()
        var firstPacketTime: Date?
        var capturedCount = 0
        let procNeedle = processFilter?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        await attributor.refreshIfNeeded()

        gCaptureStopFlag = 0
        let prevSigInt = signal(SIGINT, handleCaptureSigInt)
        defer { signal(SIGINT, prevSigInt) }

        while gCaptureStopFlag == 0 && !Task.isCancelled {
            if let durationSeconds, Date().timeIntervalSince(startTime) >= durationSeconds {
                break
            }

            let readResult = try session.nextPacket()
            switch readResult {
            case .timeout:
                await attributor.refreshIfNeeded()
                continue
            case .eof:
                gCaptureStopFlag = 1
                continue
            case .packet(let ts, let bytes, let wireLen):
                if firstPacketTime == nil { firstPacketTime = ts }
                let rel = ts.timeIntervalSince(firstPacketTime ?? ts)

                let prelim = RawCapturedPacket(
                    number: capturedCount + 1,
                    timestamp: ts,
                    relativeSeconds: max(0, rel),
                    linkType: session.linkType,
                    capturedLength: bytes.count,
                    wireLength: wireLen,
                    bytes: bytes
                )
                await attributor.refreshIfNeeded()
                var dissected = PacketDissector.dissect(prelim)
                let owner = attributor.lookup(for: dissected)

                let effPid = dissected.pid ?? owner?.pid
                let effName = dissected.processName ?? owner?.processName

                if let pidFilter, effPid != pidFilter {
                    continue
                }
                if let procNeedle, !procNeedle.isEmpty {
                    guard let name = effName?.lowercased(), name.contains(procNeedle) else {
                        continue
                    }
                }

                let finalRaw = RawCapturedPacket(
                    number: capturedCount + 1,
                    timestamp: ts,
                    relativeSeconds: max(0, rel),
                    linkType: session.linkType,
                    capturedLength: bytes.count,
                    wireLength: wireLen,
                    bytes: bytes,
                    pid: effPid,
                    processName: effName
                )
                if effPid != prelim.pid || effName != prelim.processName {
                    dissected = PacketDissector.dissect(finalRaw)
                }

                if let compiledDisplay, !compiledDisplay.matches(dissected) {
                    continue
                }

                capturedCount += 1
                try singleWriter?.writePacket(finalRaw)
                try ringWriter?.writePacket(finalRaw)
                onPacket(dissected)

                if count > 0 && capturedCount >= count {
                    gCaptureStopFlag = 1
                    break
                }
            }
        }

        singleWriter?.flush()
        ringWriter?.flush()
        let stats = session.stats()
        let outDescription: String?
        if let ringWriter {
            outDescription = ringWriter.createdFiles.map(\.path).joined(separator: ", ")
        } else {
            outDescription = writeTo?.path
        }
        return LiveCaptureSummary(
            interface: resolvedInterface,
            linkTypeName: session.linkTypeName,
            filter: bpfFilter,
            packetsCaptured: capturedCount,
            packetsReceivedByFilter: stats.receivedByFilter,
            packetsDroppedByKernel: stats.droppedByKernel,
            packetsDroppedByInterface: stats.droppedByInterface,
            durationSeconds: max(0, Date().timeIntervalSince(startTime)),
            outputFile: outDescription
        )
    }
}
