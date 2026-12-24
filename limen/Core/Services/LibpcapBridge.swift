//
//  LibpcapBridge.swift
//  limen
//
//  Zero-header dynamic loader for libpcap using dlopen/dlsym so LimenCore compiles
//  cleanly on both macOS and Linux without libpcap-dev C headers.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - C ABI Struct Mirrors

private struct CPcapIf {
    var next: UnsafeMutablePointer<CPcapIf>?
    var name: UnsafePointer<CChar>?
    var description: UnsafePointer<CChar>?
    var addresses: UnsafeMutableRawPointer?
    var flags: UInt32
}

private struct CPcapBPFProgram {
    var bf_len: UInt32 = 0
    var bf_insns: UnsafeMutableRawPointer? = nil
}

private struct CPcapPktHdr {
    var ts: timeval
    var caplen: UInt32
    var len: UInt32
}

private struct CPcapStat {
    var ps_recv: UInt32 = 0
    var ps_drop: UInt32 = 0
    var ps_ifdrop: UInt32 = 0
    var _pad: UInt32 = 0
}

private enum PcapConstants {
    static let ifLoopback: UInt32 = 0x1
    static let ifUp: UInt32 = 0x2
    static let ifRunning: UInt32 = 0x4
    static let ifWireless: UInt32 = 0x8
    static let errBufSize = 256
    static let netmaskUnknown: UInt32 = 0xFFFF_FFFF
    static let errorNoSuchDevice: Int32 = -5
    static let errorPermDenied: Int32 = -8
    static let errorPromiscPermDenied: Int32 = -11
}

// MARK: - Function Pointer Table

private final class LibpcapSymbols: @unchecked Sendable {
    typealias FnLibVersion = @convention(c) () -> UnsafePointer<CChar>?
    typealias FnFindAllDevs = @convention(c) (UnsafeMutablePointer<UnsafeMutableRawPointer?>, UnsafeMutablePointer<CChar>) -> Int32
    typealias FnFreeAllDevs = @convention(c) (UnsafeMutableRawPointer?) -> Void
    typealias FnCreate = @convention(c) (UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>) -> OpaquePointer?
    typealias FnSetSnaplen = @convention(c) (OpaquePointer, Int32) -> Int32
    typealias FnSetPromisc = @convention(c) (OpaquePointer, Int32) -> Int32
    typealias FnSetTimeout = @convention(c) (OpaquePointer, Int32) -> Int32
    typealias FnSetImmediateMode = @convention(c) (OpaquePointer, Int32) -> Int32
    typealias FnSetBufferSize = @convention(c) (OpaquePointer, Int32) -> Int32
    typealias FnActivate = @convention(c) (OpaquePointer) -> Int32
    typealias FnClose = @convention(c) (OpaquePointer) -> Void
    typealias FnBreakLoop = @convention(c) (OpaquePointer) -> Void
    typealias FnDatalink = @convention(c) (OpaquePointer) -> Int32
    typealias FnDatalinkName = @convention(c) (Int32) -> UnsafePointer<CChar>?
    typealias FnCompile = @convention(c) (OpaquePointer, UnsafeMutableRawPointer, UnsafePointer<CChar>, Int32, UInt32) -> Int32
    typealias FnSetFilter = @convention(c) (OpaquePointer, UnsafeMutableRawPointer) -> Int32
    typealias FnFreeCode = @convention(c) (UnsafeMutableRawPointer) -> Void
    typealias FnOpenDead = @convention(c) (Int32, Int32) -> OpaquePointer?
    typealias FnOfflineFilter = @convention(c) (UnsafeRawPointer, UnsafeRawPointer, UnsafePointer<UInt8>) -> Int32
    typealias FnNextEx = @convention(c) (OpaquePointer, UnsafeMutablePointer<UnsafeMutableRawPointer?>, UnsafeMutablePointer<UnsafePointer<UInt8>?>) -> Int32
    typealias FnStats = @convention(c) (OpaquePointer, UnsafeMutableRawPointer) -> Int32
    typealias FnGetErr = @convention(c) (OpaquePointer) -> UnsafePointer<CChar>?
    typealias FnStatusToStr = @convention(c) (Int32) -> UnsafePointer<CChar>?

    let handle: UnsafeMutableRawPointer
    let libVersion: FnLibVersion?
    let findAllDevs: FnFindAllDevs
    let freeAllDevs: FnFreeAllDevs
    let create: FnCreate
    let setSnaplen: FnSetSnaplen
    let setPromisc: FnSetPromisc
    let setTimeout: FnSetTimeout
    let setImmediateMode: FnSetImmediateMode?
    let setBufferSize: FnSetBufferSize?
    let activate: FnActivate
    let close: FnClose
    let breakLoop: FnBreakLoop?
    let datalink: FnDatalink
    let datalinkValToName: FnDatalinkName?
    let compile: FnCompile
    let setFilter: FnSetFilter
    let freeCode: FnFreeCode
    let openDead: FnOpenDead
    let offlineFilter: FnOfflineFilter
    let nextEx: FnNextEx
    let stats: FnStats
    let getErr: FnGetErr
    let statusToStr: FnStatusToStr?

    // libpcap's BPF grammar compiler is not thread-reentrant.
    let compileLock = NSLock()

    private init?(handle: UnsafeMutableRawPointer) {
        func load<T>(_ symbol: String, as type: T.Type) -> T? {
            guard let ptr = dlsym(handle, symbol) else { return nil }
            return unsafeBitCast(ptr, to: type)
        }

        guard let findAllDevs = load("pcap_findalldevs", as: FnFindAllDevs.self),
              let freeAllDevs = load("pcap_freealldevs", as: FnFreeAllDevs.self),
              let create = load("pcap_create", as: FnCreate.self),
              let setSnaplen = load("pcap_set_snaplen", as: FnSetSnaplen.self),
              let setPromisc = load("pcap_set_promisc", as: FnSetPromisc.self),
              let setTimeout = load("pcap_set_timeout", as: FnSetTimeout.self),
              let activate = load("pcap_activate", as: FnActivate.self),
              let close = load("pcap_close", as: FnClose.self),
              let datalink = load("pcap_datalink", as: FnDatalink.self),
              let compile = load("pcap_compile", as: FnCompile.self),
              let setFilter = load("pcap_setfilter", as: FnSetFilter.self),
              let freeCode = load("pcap_freecode", as: FnFreeCode.self),
              let openDead = load("pcap_open_dead", as: FnOpenDead.self),
              let offlineFilter = load("pcap_offline_filter", as: FnOfflineFilter.self),
              let nextEx = load("pcap_next_ex", as: FnNextEx.self),
              let stats = load("pcap_stats", as: FnStats.self),
              let getErr = load("pcap_geterr", as: FnGetErr.self) else {
            dlclose(handle)
            return nil
        }

        self.handle = handle
        self.libVersion = load("pcap_lib_version", as: FnLibVersion.self)
        self.findAllDevs = findAllDevs
        self.freeAllDevs = freeAllDevs
        self.create = create
        self.setSnaplen = setSnaplen
        self.setPromisc = setPromisc
        self.setTimeout = setTimeout
        self.setImmediateMode = load("pcap_set_immediate_mode", as: FnSetImmediateMode.self)
        self.setBufferSize = load("pcap_set_buffer_size", as: FnSetBufferSize.self)
        self.activate = activate
        self.close = close
        self.breakLoop = load("pcap_breakloop", as: FnBreakLoop.self)
        self.datalink = datalink
        self.datalinkValToName = load("pcap_datalink_val_to_name", as: FnDatalinkName.self)
        self.compile = compile
        self.setFilter = setFilter
        self.freeCode = freeCode
        self.openDead = openDead
        self.offlineFilter = offlineFilter
        self.nextEx = nextEx
        self.stats = stats
        self.getErr = getErr
        self.statusToStr = load("pcap_statustostr", as: FnStatusToStr.self)
    }

    static let shared: LibpcapSymbols? = {
        #if os(macOS)
        let candidates = [
            "/usr/lib/libpcap.dylib",
            "/usr/lib/libpcap.A.dylib",
            "libpcap.dylib",
        ]
        #else
        let candidates = [
            "libpcap.so.0.8",
            "libpcap.so.1",
            "libpcap.so",
            "/usr/lib/x86_64-linux-gnu/libpcap.so.0.8",
            "/usr/lib/aarch64-linux-gnu/libpcap.so.0.8",
        ]
        #endif

        for path in candidates {
            if let handle = dlopen(path, RTLD_LAZY | RTLD_LOCAL),
               let symbols = LibpcapSymbols(handle: handle) {
                return symbols
            }
        }
        return nil
    }()

    func compileProgram(handle: OpaquePointer, expression: String) throws -> CPcapBPFProgram {
        compileLock.lock()
        defer { compileLock.unlock() }

        var program = CPcapBPFProgram()
        let rc = withUnsafeMutablePointer(to: &program) { progPtr in
            expression.withCString { cExpr in
                compile(handle, UnsafeMutableRawPointer(progPtr), cExpr, 1, PcapConstants.netmaskUnknown)
            }
        }
        guard rc == 0 else {
            let detail = getErr(handle).map { String(cString: $0) } ?? "syntax error"
            throw PacketCaptureError.invalidBPFFilter(expression: expression, detail: detail)
        }
        return program
    }

    func errorString(status: Int32, handle: OpaquePointer) -> String {
        if let errPtr = getErr(handle) {
            let msg = String(cString: errPtr)
            if !msg.isEmpty { return msg }
        }
        if let statusToStr, let ptr = statusToStr(status) {
            return String(cString: ptr)
        }
        return "libpcap error \(status)"
    }
}

// MARK: - Compiled Offline BPF Filter

public final class CompiledBPFFilter: @unchecked Sendable {
    private let symbols: LibpcapSymbols
    private var program: CPcapBPFProgram
    private let lock = NSLock()
    private var freed = false

    fileprivate init(symbols: LibpcapSymbols, program: CPcapBPFProgram) {
        self.symbols = symbols
        self.program = program
    }

    public func matches(bytes: Data, timestamp: Date, wireLength: Int) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !freed else { return false }

        let interval = timestamp.timeIntervalSince1970
        let sec = Int(interval)
        let usecVal = max(0, min(999_999, Int((interval - Double(sec)) * 1_000_000.0)))
        #if os(macOS)
        let tvUsec = Int32(usecVal)
        #else
        let tvUsec = usecVal
        #endif
        var hdr = CPcapPktHdr(
            ts: timeval(tv_sec: sec, tv_usec: tvUsec),
            caplen: UInt32(bytes.count),
            len: UInt32(max(bytes.count, wireLength))
        )
        return bytes.withUnsafeBytes { rawBuf in
            guard let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return false }
            return withUnsafePointer(to: &program) { progPtr in
                withUnsafePointer(to: &hdr) { hdrPtr in
                    symbols.offlineFilter(UnsafeRawPointer(progPtr), UnsafeRawPointer(hdrPtr), ptr) != 0
                }
            }
        }
    }

    deinit {
        lock.lock()
        if !freed {
            withUnsafeMutablePointer(to: &program) { progPtr in
                symbols.freeCode(UnsafeMutableRawPointer(progPtr))
            }
            freed = true
        }
        lock.unlock()
    }
}

// MARK: - Live Capture Session

public struct LivePacketStats: Sendable {
    public let receivedByFilter: UInt32
    public let droppedByKernel: UInt32
    public let droppedByInterface: UInt32
}

public enum LivePacketReadResult: Sendable {
    case packet(timestamp: Date, bytes: Data, wireLength: Int)
    case timeout
    case eof
}

public final class LivePcapSession: @unchecked Sendable {
    private let symbols: LibpcapSymbols
    private var handle: OpaquePointer?
    private let lock = NSLock()

    public let interfaceName: String
    public let linkType: Int32
    public let linkTypeName: String

    fileprivate init(symbols: LibpcapSymbols, handle: OpaquePointer, interfaceName: String) {
        self.symbols = symbols
        self.handle = handle
        self.interfaceName = interfaceName
        self.linkType = symbols.datalink(handle)
        if let namePtr = symbols.datalinkValToName?(self.linkType) {
            self.linkTypeName = String(cString: namePtr)
        } else {
            self.linkTypeName = DataLinkType(rawValue: self.linkType).displayName
        }
    }

    public func nextPacket() throws -> LivePacketReadResult {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return .eof
        }
        lock.unlock()

        var hdrRawPtr: UnsafeMutableRawPointer?
        var dataPtr: UnsafePointer<UInt8>?
        let rc = symbols.nextEx(h, &hdrRawPtr, &dataPtr)

        switch rc {
        case 1:
            guard let hdrRawPtr, let data = dataPtr else {
                return .timeout
            }
            let hdr = hdrRawPtr.assumingMemoryBound(to: CPcapPktHdr.self).pointee
            let capLen = Int(hdr.caplen)
            let wireLen = Int(hdr.len)
            let ts = Date(timeIntervalSince1970: Double(hdr.ts.tv_sec) + Double(hdr.ts.tv_usec) / 1_000_000.0)
            let copied = capLen > 0 ? Data(bytes: data, count: capLen) : Data()
            return .packet(timestamp: ts, bytes: copied, wireLength: wireLen)
        case 0:
            return .timeout
        case -2:
            return .eof
        default:
            let err = symbols.errorString(status: rc, handle: h)
            throw PacketCaptureError.captureFailed(err)
        }
    }

    public func stats() -> LivePacketStats {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else {
            return LivePacketStats(receivedByFilter: 0, droppedByKernel: 0, droppedByInterface: 0)
        }
        var stat = CPcapStat()
        let rc = withUnsafeMutablePointer(to: &stat) { statPtr in
            symbols.stats(h, UnsafeMutableRawPointer(statPtr))
        }
        guard rc == 0 else {
            return LivePacketStats(receivedByFilter: 0, droppedByKernel: 0, droppedByInterface: 0)
        }
        return LivePacketStats(
            receivedByFilter: stat.ps_recv,
            droppedByKernel: stat.ps_drop,
            droppedByInterface: stat.ps_ifdrop
        )
    }

    public func breakLoop() {
        lock.lock()
        let h = handle
        lock.unlock()
        if let h {
            symbols.breakLoop?(h)
        }
    }

    public func close() {
        lock.lock()
        if let h = handle {
            symbols.close(h)
            handle = nil
        }
        lock.unlock()
    }

    deinit {
        close()
    }
}

// MARK: - Public Bridge Facade

public enum LibpcapBridge {
    public static var isAvailable: Bool {
        LibpcapSymbols.shared != nil
    }

    public static var versionString: String? {
        guard let symbols = LibpcapSymbols.shared,
              let ptr = symbols.libVersion?() else {
            return nil
        }
        return String(cString: ptr)
    }

    public static func datalinkName(for linkType: Int32) -> String {
        if let symbols = LibpcapSymbols.shared,
           let ptr = symbols.datalinkValToName?(linkType) {
            return String(cString: ptr)
        }
        return DataLinkType(rawValue: linkType).displayName
    }

    public static func hasLikelyCapturePermission() -> Bool {
        if geteuid() == 0 { return true }
        #if os(macOS)
        return access("/dev/bpf0", R_OK) == 0
        #else
        return false
        #endif
    }

    public static func listDevices(enrichInterfaces: [NetworkInterface] = []) throws -> [CaptureDeviceInfo] {
        guard let symbols = LibpcapSymbols.shared else {
            throw PacketCaptureError.libpcapUnavailable
        }

        let ifaceByName = Dictionary(uniqueKeysWithValues: enrichInterfaces.map { ($0.name, $0) })
        let canCapture = hasLikelyCapturePermission()

        var alldevsRaw: UnsafeMutableRawPointer?
        var errbuf = [CChar](repeating: 0, count: PcapConstants.errBufSize)
        let rc = symbols.findAllDevs(&alldevsRaw, &errbuf)
        guard rc == 0 else {
            let err = String(cString: errbuf)
            throw PacketCaptureError.captureFailed(err.isEmpty ? "pcap_findalldevs failed" : err)
        }
        defer { symbols.freeAllDevs(alldevsRaw) }

        var devices: [CaptureDeviceInfo] = []
        var cursor = alldevsRaw?.assumingMemoryBound(to: CPcapIf.self)
        while let devPtr = cursor {
            let dev = devPtr.pointee
            let name = dev.name.map { String(cString: $0) } ?? ""
            if !name.isEmpty {
                let rawDesc = dev.description.map { String(cString: $0) }
                let desc = (rawDesc?.isEmpty == false) ? rawDesc : nil
                let enriched = ifaceByName[name]
                let isLoopback = (dev.flags & PcapConstants.ifLoopback) != 0 || (enriched?.isLoopback ?? false)
                let isUp = (dev.flags & PcapConstants.ifUp) != 0 || (enriched?.isUp ?? false)
                let isRunning = (dev.flags & PcapConstants.ifRunning) != 0 || isUp
                let isWireless = (dev.flags & PcapConstants.ifWireless) != 0 || (enriched?.isWireless ?? false)

                devices.append(CaptureDeviceInfo(
                    name: name,
                    description: desc ?? enriched?.displayName,
                    isUp: isUp,
                    isRunning: isRunning,
                    isLoopback: isLoopback,
                    isWireless: isWireless,
                    ipv4Addresses: enriched?.ipv4Addresses ?? [],
                    ipv6Addresses: enriched?.ipv6Addresses ?? [],
                    canCaptureLive: canCapture
                ))
            }
            cursor = dev.next
        }
        return devices
    }

    public static func compileOfflineFilter(
        expression: String,
        linkType: Int32,
        snaplen: Int32 = 65535
    ) throws -> CompiledBPFFilter {
        guard let symbols = LibpcapSymbols.shared else {
            throw PacketCaptureError.libpcapUnavailable
        }
        guard let dead = symbols.openDead(linkType, max(64, snaplen)) else {
            throw PacketCaptureError.captureFailed("pcap_open_dead failed for linkType \(linkType)")
        }
        defer { symbols.close(dead) }

        let program = try symbols.compileProgram(handle: dead, expression: expression)
        return CompiledBPFFilter(symbols: symbols, program: program)
    }

    public static func openLive(
        interface: String,
        snaplen: Int32 = 65535,
        promiscuous: Bool = true,
        timeoutMs: Int32 = 100,
        bpfFilter: String? = nil,
        bufferSizeBytes: Int32? = nil
    ) throws -> LivePcapSession {
        guard let symbols = LibpcapSymbols.shared else {
            throw PacketCaptureError.libpcapUnavailable
        }

        var errbuf = [CChar](repeating: 0, count: PcapConstants.errBufSize)
        guard let handle = interface.withCString({ symbols.create($0, &errbuf) }) else {
            let err = String(cString: errbuf)
            throw PacketCaptureError.captureFailed(err.isEmpty ? "pcap_create failed" : err)
        }

        _ = symbols.setSnaplen(handle, max(64, snaplen))
        _ = symbols.setPromisc(handle, promiscuous ? 1 : 0)
        _ = symbols.setTimeout(handle, max(10, timeoutMs))
        _ = symbols.setImmediateMode?(handle, 1)
        let targetBuf = bufferSizeBytes ?? Int32(PacketParallelEngine.hardwareProfile.recommendedPcapBufferBytes)
        if targetBuf > 0 {
            _ = symbols.setBufferSize?(handle, targetBuf)
        }

        let actRc = symbols.activate(handle)
        if actRc < 0 {
            let detail = symbols.errorString(status: actRc, handle: handle)
            symbols.close(handle)

            let low = detail.lowercased()
            if actRc == PcapConstants.errorPermDenied
                || actRc == PcapConstants.errorPromiscPermDenied
                || low.contains("permission")
                || low.contains("operation not permitted") {
                throw PacketCaptureError.permissionDenied(interface: interface, detail: detail)
            }
            if actRc == PcapConstants.errorNoSuchDevice || low.contains("no such device") {
                throw PacketCaptureError.interfaceNotFound(interface)
            }
            throw PacketCaptureError.captureFailed(detail)
        }

        if let bpfFilter, !bpfFilter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            do {
                var program = try symbols.compileProgram(handle: handle, expression: bpfFilter)
                defer {
                    withUnsafeMutablePointer(to: &program) { progPtr in
                        symbols.freeCode(UnsafeMutableRawPointer(progPtr))
                    }
                }
                let setRc = withUnsafeMutablePointer(to: &program) { progPtr in
                    symbols.setFilter(handle, UnsafeMutableRawPointer(progPtr))
                }
                if setRc < 0 {
                    let detail = symbols.errorString(status: setRc, handle: handle)
                    symbols.close(handle)
                    throw PacketCaptureError.invalidBPFFilter(expression: bpfFilter, detail: detail)
                }
            } catch {
                symbols.close(handle)
                throw error
            }
        }

        return LivePcapSession(symbols: symbols, handle: handle, interfaceName: interface)
    }
}
