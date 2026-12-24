//
//  PacketAnalyzerStore+Capture.swift
//  limen
//
//  Live libpcap capture controller, synchronized ByteSpan hex/ASCII AttributedString
//  builder, and filtered PCAP / JSON export helpers for PacketAnalyzerView.
//

import Combine
import Darwin
import Foundation
import SwiftUI

// MARK: - Thread-Safe Live Session Holder

private final class LiveSessionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var session: LivePcapSession?
    private var stopHandler: (@Sendable () -> Void)?
    private var task: Task<Void, Never>?

    func setSession(_ session: LivePcapSession?) {
        lock.lock()
        self.session = session
        lock.unlock()
    }

    func setStopHandler(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        self.stopHandler = handler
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
        let currentStop = stopHandler
        let currentTask = task
        session = nil
        stopHandler = nil
        task = nil
        lock.unlock()
        currentStop?()
        currentSession?.breakLoop()
        currentTask?.cancel()
    }

    func clearSession() {
        lock.lock()
        session = nil
        stopHandler = nil
        lock.unlock()
    }
}

private final class StdinStopBox: @unchecked Sendable {
    private let lock = NSLock()
    private let handle: FileHandle
    private var stopped = false

    init(handle: FileHandle) {
        self.handle = handle
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped else { return }
        stopped = true
        try? handle.write(contentsOf: Data("__LIMEN_STOP__\n".utf8))
        try? handle.close()
    }

    func closeOnly() {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped else { return }
        stopped = true
        try? handle.close()
    }
}

// MARK: - Live Packet Capture Controller

@MainActor
final class LiveCaptureController: ObservableObject {
    enum PasswordSheetPurpose {
        case capture
        case revokeBPF
    }

    static let liveRingBufferCapacity = 10_000

    @Published var availableDevices: [CaptureDeviceInfo] = []
    @Published var selectedInterface: String = "en0"
    @Published var bpfFilter: String = ""
    @Published var maxPackets: Int = 200
    @Published var isCapturing: Bool = false
    @Published var capturedCount: Int = 0
    @Published var totalCapturedPackets: Int = 0
    @Published var hasDirectBPFAccess: Bool = (access("/dev/bpf0", R_OK) == 0)
    @Published var grantBPFAccessOnAuth: Bool = false
    @Published var passwordSheetPurpose: PasswordSheetPurpose = .capture
    @Published var errorMessage: String?
    @Published var isPermissionError: Bool = false
    @Published var statusSummary: String?

    @Published var showPasswordSheet: Bool = false
    @Published var isAuthenticating: Bool = false
    @Published var authErrorMessage: String?

    private weak var pendingStore: PacketAnalyzerStore?
    private var pendingInterface: String = "en0"
    private var pendingBPFFilter: String = ""
    private var pendingMaxPackets: Int = 200

    private let sessionBox = LiveSessionBox()

    deinit {
        sessionBox.stopAll()
    }

    func refreshBPFAccess() {
        hasDirectBPFAccess = (access("/dev/bpf0", R_OK) == 0)
    }

    func requestRevokeDirectBPFAccess() {
        guard !isCapturing && !isAuthenticating else { return }
        errorMessage = nil
        authErrorMessage = nil
        Task.detached(priority: .userInitiated) { [weak self] in
            let cached = Self.hasCachedSudoTicket()
            await MainActor.run { [weak self] in
                guard let self else { return }
                if cached {
                    self.performRevokeDirectBPFAccess(password: nil)
                } else {
                    self.passwordSheetPurpose = .revokeBPF
                    self.showPasswordSheet = true
                }
            }
        }
    }

    private func performRevokeDirectBPFAccess(password: String?) {
        isAuthenticating = password != nil
        authErrorMessage = nil
        errorMessage = nil

        Task.detached(priority: .userInitiated) { [weak self] in
            let script = "/usr/sbin/chown root:wheel /dev/bpf* 2>/dev/null || true; /bin/chmod 600 /dev/bpf* 2>/dev/null || true"
            let proc = Foundation.Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            if password != nil {
                proc.arguments = ["-k", "-S", "-p", "", "/bin/sh", "-c", script]
            } else {
                proc.arguments = ["-n", "/bin/sh", "-c", script]
            }
            let stdinPipe = Pipe()
            let errPipe = Pipe()
            proc.standardInput = stdinPipe
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = errPipe

            guard (try? proc.run()) != nil else {
                await MainActor.run { [weak self] in
                    self?.isAuthenticating = false
                    self?.showPasswordSheet = false
                    self?.errorMessage = "Could not run sudo to restore /dev/bpf* permissions."
                }
                return
            }

            if let pw = password {
                try? stdinPipe.fileHandleForWriting.write(contentsOf: Data((pw + "\n").utf8))
            }
            try? stdinPipe.fileHandleForWriting.close()

            let pid = proc.processIdentifier
            var status: Int32 = 0
            var exitCode: Int32 = -1
            for _ in 0..<80 {
                let rc = waitpid(pid, &status, WNOHANG)
                if rc == pid {
                    exitCode = (status & 0x7F) == 0 ? ((status >> 8) & 0xFF) : -1
                    break
                } else if rc < 0 && errno == ECHILD {
                    break
                }
                usleep(10_000)
            }
            let errData = (try? errPipe.fileHandleForReading.readToEnd()) ?? Data()
            try? errPipe.fileHandleForReading.close()
            let errStr = String(decoding: errData, as: UTF8.self).lowercased()

            let finalExitCode = exitCode
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isAuthenticating = false
                if finalExitCode == 0 {
                    self.showPasswordSheet = false
                    self.authErrorMessage = nil
                    self.refreshBPFAccess()
                    self.statusSummary = "Restored /dev/bpf* to root:wheel (0600)."
                } else if errStr.contains("sorry") || errStr.contains("incorrect") || errStr.contains("authentication failure") || (password != nil && finalExitCode != 0) {
                    self.passwordSheetPurpose = .revokeBPF
                    self.showPasswordSheet = true
                    self.authErrorMessage = "Incorrect administrator password. Please try again."
                } else {
                    self.showPasswordSheet = false
                    self.errorMessage = "Failed to restore /dev/bpf* permissions."
                }
            }
        }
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
        guard !isCapturing && !isAuthenticating else { return }

        let targetInterface = interface.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !targetInterface.isEmpty else {
            errorMessage = "Please select a capture interface."
            isPermissionError = false
            return
        }

        let trimmedFilter = bpfFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        let packetLimit = max(0, maxPackets) // 0 = continuous ring buffer
        refreshBPFAccess()

        // If /dev/bpf0 is directly readable (e.g., ChmodBPF or admin group read), use zero-subprocess libpcap.
        if hasDirectBPFAccess {
            startUnprivilegedCapture(
                interface: targetInterface,
                bpfFilter: trimmedFilter,
                maxPackets: packetLimit,
                into: store
            )
            return
        }

        // Otherwise check for a cached sudo ticket before prompting for a password.
        pendingInterface = targetInterface
        pendingBPFFilter = trimmedFilter
        pendingMaxPackets = packetLimit
        pendingStore = store
        passwordSheetPurpose = .capture
        errorMessage = nil
        isPermissionError = false
        authErrorMessage = nil

        Task.detached(priority: .userInitiated) { [weak self, weak store] in
            let cached = Self.hasCachedSudoTicket()
            await MainActor.run { [weak self, weak store] in
                guard let self, let store else { return }
                if cached {
                    self.startPrivilegedCapture(
                        interface: targetInterface,
                        bpfFilter: trimmedFilter,
                        maxPackets: packetLimit,
                        password: nil,
                        into: store
                    )
                } else {
                    self.passwordSheetPurpose = .capture
                    self.showPasswordSheet = true
                }
            }
        }
    }

    func submitSudoPassword(_ password: String, into store: PacketAnalyzerStore) {
        guard !password.isEmpty, !isAuthenticating, !isCapturing else { return }
        switch passwordSheetPurpose {
        case .capture:
            startPrivilegedCapture(
                interface: pendingInterface,
                bpfFilter: pendingBPFFilter,
                maxPackets: pendingMaxPackets,
                password: password,
                into: store
            )
        case .revokeBPF:
            performRevokeDirectBPFAccess(password: password)
        }
    }

    func cancelPasswordPrompt() {
        let wasCapture = (passwordSheetPurpose == .capture)
        showPasswordSheet = false
        isAuthenticating = false
        authErrorMessage = nil
        if wasCapture {
            isPermissionError = true
            errorMessage = "Administrator authentication cancelled. Click 'Authenticate with Sudo…' to capture live packets on \(pendingInterface)."
        }
    }

    private func startUnprivilegedCapture(
        interface targetInterface: String,
        bpfFilter trimmedFilter: String,
        maxPackets packetLimit: Int,
        into store: PacketAnalyzerStore
    ) {
        let bufferSize = Int32(PacketParallelEngine.hardwareProfile.recommendedPcapBufferBytes)
        let sessionBox = self.sessionBox

        errorMessage = nil
        isPermissionError = false
        statusSummary = nil
        capturedCount = 0
        totalCapturedPackets = 0
        isCapturing = true

        store.packetFileName = "Live: \(targetInterface)"
        store.allPackets = []
        store.filteredPackets = []
        store.packetStats = nil
        store.expertReport = nil
        store.streams = []
        store.displayFilterError = nil
        store.packetLoadSummary = "Capturing on \(targetInterface)…"

        let ringCap = Self.liveRingBufferCapacity
        let isContinuous = (packetLimit == 0)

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

                let attributor = PacketProcessAttributor()
                await attributor.refreshIfNeeded()

                var firstTimestamp: Date?
                var nextNumber = 1
                var pendingRaw: [RawCapturedPacket] = []
                pendingRaw.reserveCapacity(32)
                var allDissected: [DissectedPacket] = []
                allDissected.reserveCapacity(isContinuous ? 1024 : min(packetLimit, 1024))
                var lastFlushNs = DispatchTime.now().uptimeNanoseconds
                var lastDeepAnalysisNs = lastFlushNs

                while !Task.isCancelled && (isContinuous || (nextNumber - 1) < packetLimit) {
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
                        forceFlush = !isContinuous && (nextNumber - 1) >= packetLimit

                    case .timeout:
                        break

                    case .eof:
                        forceFlush = true
                        reachedEOF = true
                    }

                    if !pendingRaw.isEmpty {
                        let nowNs = DispatchTime.now().uptimeNanoseconds
                        if forceFlush || pendingRaw.count >= 16 || (nowNs &- lastFlushNs) >= 180_000_000 {
                            await attributor.refreshIfNeeded()
                            let newlyDissected = Self.dissectAndAttributeBatch(pendingRaw, attributor: attributor)
                            pendingRaw.removeAll(keepingCapacity: true)
                            allDissected.append(contentsOf: newlyDissected)
                            if allDissected.count > ringCap {
                                allDissected.removeFirst(allDissected.count - ringCap)
                            }
                            lastFlushNs = nowNs

                            let shouldAnalyze = forceFlush || (nowNs &- lastDeepAnalysisNs) >= 1_000_000_000
                            if shouldAnalyze {
                                lastDeepAnalysisNs = nowNs
                            }

                            await Self.publishLiveBatch(
                                allDissected,
                                totalSeen: nextNumber - 1,
                                interface: targetInterface,
                                includeDeepAnalysis: shouldAnalyze,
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
                    await attributor.refreshIfNeeded()
                    let newlyDissected = Self.dissectAndAttributeBatch(pendingRaw, attributor: attributor)
                    pendingRaw.removeAll(keepingCapacity: true)
                    allDissected.append(contentsOf: newlyDissected)
                    if allDissected.count > ringCap {
                        allDissected.removeFirst(allDissected.count - ringCap)
                    }
                }

                let totalSeen = nextNumber - 1
                await Self.publishLiveBatch(
                    allDissected,
                    totalSeen: totalSeen,
                    interface: targetInterface,
                    includeDeepAnalysis: true,
                    controller: self,
                    store: store
                )

                let stats = session.stats()
                let dropSuffix = stats.droppedByKernel > 0 ? " (\(stats.droppedByKernel) kernel drops)" : ""
                let ringSuffix = totalSeen > allDissected.count ? " (showing latest \(allDissected.count))" : ""
                let summary = "Captured \(totalSeen) packet\(totalSeen == 1 ? "" : "s") on \(targetInterface)\(ringSuffix)\(dropSuffix)"

                let finalDissectedCount = allDissected.count
                await MainActor.run { [weak self, weak store] in
                    self?.capturedCount = finalDissectedCount
                    self?.totalCapturedPackets = totalSeen
                    self?.isCapturing = false
                    self?.statusSummary = summary
                    store?.packetLoadSummary = summary
                }
            } catch {
                await MainActor.run { [weak self, weak store] in
                    guard let self, let store else { return }
                    self.isCapturing = false
                    if case PacketCaptureError.permissionDenied(let iface, _) = error {
                        // Fall through to the native sudo password flow.
                        self.pendingInterface = iface
                        self.pendingBPFFilter = trimmedFilter
                        self.pendingMaxPackets = packetLimit
                        self.pendingStore = store
                        self.passwordSheetPurpose = .capture
                        self.errorMessage = nil
                        self.isPermissionError = false
                        self.authErrorMessage = nil
                        self.showPasswordSheet = true
                    } else {
                        self.isPermissionError = false
                        self.errorMessage = error.localizedDescription
                    }
                    store.packetLoadSummary = nil
                }
            }
        }
        sessionBox.setTask(task)
    }

    private func startPrivilegedCapture(
        interface targetInterface: String,
        bpfFilter trimmedFilter: String,
        maxPackets packetLimit: Int,
        password: String?,
        into store: PacketAnalyzerStore
    ) {
        let sessionBox = self.sessionBox

        errorMessage = nil
        isPermissionError = false
        statusSummary = nil

        if password != nil {
            isAuthenticating = true
            authErrorMessage = nil
        } else {
            capturedCount = 0
            totalCapturedPackets = 0
            isCapturing = true
            store.packetFileName = "Live: \(targetInterface)"
            store.allPackets = []
            store.filteredPackets = []
            store.packetStats = nil
            store.expertReport = nil
            store.streams = []
            store.displayFilterError = nil
            store.packetLoadSummary = "Capturing on \(targetInterface)…"
        }

        let grantBPF = self.grantBPFAccessOnAuth
        let bpfPrefix = grantBPF
            ? "/usr/bin/chgrp admin /dev/bpf* 2>/dev/null || true; /bin/chmod 640 /dev/bpf* 2>/dev/null || true;\n"
            : ""
        let isContinuous = (packetLimit == 0)
        let ringCap = Self.liveRingBufferCapacity
        let countArg = isContinuous ? "" : "-c \"$2\""

        let script = """
        \(bpfPrefix)if [ -n "$3" ]; then
          /usr/sbin/tcpdump -i "$1" -n -s 65535 -U \(countArg) -w - "$3" &
        else
          /usr/sbin/tcpdump -i "$1" -n -s 65535 -U \(countArg) -w - &
        fi
        pid=$!
        exec >/dev/null
        while IFS= read -r line; do
          [ "$line" = "__LIMEN_STOP__" ] && break
        done
        kill -INT "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        """

        let task = Task.detached(priority: .userInitiated) { [weak self, weak store] in
            let proc = Foundation.Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            if password != nil {
                proc.arguments = ["-k", "-S", "-p", "", "/bin/sh", "-c", script, "--", targetInterface, String(packetLimit), trimmedFilter]
            } else {
                proc.arguments = ["-n", "/bin/sh", "-c", script, "--", targetInterface, String(packetLimit), trimmedFilter]
            }

            let stdinPipe = Pipe()
            let stdoutPipe = Pipe()
            let stderrPipe = Pipe()
            proc.standardInput = stdinPipe
            proc.standardOutput = stdoutPipe
            proc.standardError = stderrPipe

            let stdinStopBox = StdinStopBox(handle: stdinPipe.fileHandleForWriting)

            do {
                try proc.run()
            } catch {
                stdinStopBox.stop()
                await MainActor.run { [weak self, weak store] in
                    guard let self else { return }
                    self.isAuthenticating = false
                    self.isCapturing = false
                    self.showPasswordSheet = false
                    self.errorMessage = "Could not launch sudo capture: \(error.localizedDescription)"
                    store?.packetLoadSummary = nil
                }
                return
            }

            sessionBox.setStopHandler { stdinStopBox.stop() }
            let childPID = proc.processIdentifier

            // Write password strictly over stdin pipe (never argv or disk).
            if let pw = password {
                try? stdinPipe.fileHandleForWriting.write(contentsOf: Data((pw + "\n").utf8))
            }

            // Drain stderr concurrently (capped at 8 KiB) to avoid pipe deadlocks.
            // If sudo rejects the password, immediately close stdin so it doesn't hang waiting for retry #2/#3.
            let stderrFD = stderrPipe.fileHandleForReading.fileDescriptor
            let stderrTask = Task.detached(priority: .utility) { () -> String in
                var data = Data()
                var buf = [UInt8](repeating: 0, count: 1024)
                var closedOnAuthError = false
                while true {
                    let n = Darwin.read(stderrFD, &buf, buf.count)
                    if n > 0 {
                        if data.count < 8192 {
                            data.append(contentsOf: buf[0..<min(n, 8192 - data.count)])
                        }
                        if !closedOnAuthError {
                            let lower = String(decoding: data, as: UTF8.self).lowercased()
                            if lower.contains("sorry, try again")
                                || lower.contains("incorrect password")
                                || lower.contains("authentication failure") {
                                closedOnAuthError = true
                                stdinStopBox.closeOnly()
                            }
                        }
                    } else if n < 0 && errno == EINTR {
                        continue
                    } else {
                        break
                    }
                }
                return String(decoding: data, as: UTF8.self)
            }

            let stdoutFD = stdoutPipe.fileHandleForReading.fileDescriptor

            defer {
                stdinStopBox.stop()
                sessionBox.clearSession()
                try? stdoutPipe.fileHandleForReading.close()
                // Bounded non-blocking reap (never call waitUntilExit() on cooperative threads).
                var status: Int32 = 0
                for _ in 0..<30 {
                    let rc = waitpid(childPID, &status, WNOHANG)
                    if rc == childPID || (rc < 0 && errno == ECHILD) {
                        break
                    }
                    usleep(10_000)
                }
            }

            // Read 24-byte classic PCAP global header.
            guard let globalHeader = Self.readExact(fd: stdoutFD, count: 24),
                  let pcapHeader = PCAPFileReader.parseClassicPCAPGlobalHeader(globalHeader) else {
                stdinStopBox.stop()
                let rawErr = await stderrTask.value

                // Check exit status with short bounded wait.
                var exitStatus: Int32 = -1
                var wstatus: Int32 = 0
                for _ in 0..<30 {
                    let rc = waitpid(childPID, &wstatus, WNOHANG)
                    if rc == childPID {
                        exitStatus = (wstatus >> 8) & 0xFF
                        break
                    } else if rc < 0 && errno == ECHILD {
                        break
                    }
                    usleep(10_000)
                }

                let lowerErr = rawErr.lowercased()
                let isAuthFailure = lowerErr.contains("sorry, try again")
                    || lowerErr.contains("incorrect password")
                    || lowerErr.contains("authentication failure")
                    || (password != nil && rawErr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && exitStatus != 0)
                    || (password == nil && lowerErr.contains("a password is required"))

                if isAuthFailure {
                    await MainActor.run { [weak self, weak store] in
                        guard let self else { return }
                        self.isAuthenticating = false
                        self.isCapturing = false
                        self.showPasswordSheet = true
                        self.authErrorMessage = password != nil
                            ? "Incorrect administrator password. Please try again."
                            : "Administrator authentication required to capture packets."
                        store?.packetLoadSummary = nil
                    }
                } else {
                    let cleaned = rawErr
                        .split(whereSeparator: { $0 == "\n" || $0 == "\r" })
                        .map { $0.trimmingCharacters(in: .whitespaces) }
                        .filter { line in
                            !line.isEmpty &&
                            !line.hasPrefix("tcpdump: listening on ") &&
                            !line.hasPrefix("tcpdump: verbose output suppressed") &&
                            !line.hasPrefix("listening on ") &&
                            !line.hasSuffix("packets captured") &&
                            !line.hasSuffix("packets received by filter") &&
                            !line.hasSuffix("packets dropped by kernel")
                        }
                        .joined(separator: " ")

                    await MainActor.run { [weak self, weak store] in
                        guard let self else { return }
                        self.showPasswordSheet = false
                        self.isAuthenticating = false
                        self.isCapturing = false
                        self.isPermissionError = false
                        self.errorMessage = cleaned.isEmpty
                            ? "Live capture ended without receiving a PCAP stream."
                            : cleaned
                        store?.packetLoadSummary = nil
                    }
                }
                return
            }

            // Authentication & tcpdump startup succeeded.
            await MainActor.run { [weak self, weak store] in
                guard let self else { return }
                self.isAuthenticating = false
                self.showPasswordSheet = false
                self.authErrorMessage = nil
                self.errorMessage = nil
                self.isPermissionError = false
                self.capturedCount = 0
                self.totalCapturedPackets = 0
                self.refreshBPFAccess()
                self.isCapturing = true
                store?.packetFileName = "Live: \(targetInterface)"
                store?.allPackets = []
                store?.filteredPackets = []
                store?.packetStats = nil
                store?.expertReport = nil
                store?.streams = []
                store?.displayFilterError = nil
                store?.packetLoadSummary = "Capturing on \(targetInterface)…"
            }

            let attributor = PacketProcessAttributor()
            await attributor.refreshIfNeeded()

            let littleEndian = pcapHeader.littleEndian
            let isNanosecond = pcapHeader.isNanosecond
            let linkType = pcapHeader.linkType

            var firstTimestamp: Date?
            var nextNumber = 1
            var pendingRaw: [RawCapturedPacket] = []
            pendingRaw.reserveCapacity(32)
            var allDissected: [DissectedPacket] = []
            allDissected.reserveCapacity(isContinuous ? 1024 : min(packetLimit, 1024))
            var lastFlushNs = DispatchTime.now().uptimeNanoseconds
            var lastDeepAnalysisNs = lastFlushNs

            while !Task.isCancelled && (isContinuous || (nextNumber - 1) < packetLimit) {
                guard let pktHeader = Self.readExact(fd: stdoutFD, count: 16) else {
                    break
                }
                let tsSec = Self.readUInt32(pktHeader, at: 0, littleEndian: littleEndian)
                let tsSub = Self.readUInt32(pktHeader, at: 4, littleEndian: littleEndian)
                let inclLen = Int(Self.readUInt32(pktHeader, at: 8, littleEndian: littleEndian))
                let origLen = Int(Self.readUInt32(pktHeader, at: 12, littleEndian: littleEndian))

                guard inclLen >= 0 && inclLen <= 262_144 else {
                    break
                }
                guard let payload = Self.readExact(fd: stdoutFD, count: inclLen) else {
                    break
                }

                let frac = isNanosecond ? Double(tsSub) / 1_000_000_000.0 : Double(tsSub) / 1_000_000.0
                let ts = Date(timeIntervalSince1970: Double(tsSec) + frac)
                if firstTimestamp == nil {
                    firstTimestamp = ts
                }
                let relative = max(0, ts.timeIntervalSince(firstTimestamp ?? ts))

                pendingRaw.append(RawCapturedPacket(
                    number: nextNumber,
                    timestamp: ts,
                    relativeSeconds: relative,
                    linkType: linkType,
                    capturedLength: inclLen,
                    wireLength: max(inclLen, origLen),
                    bytes: payload
                ))
                nextNumber += 1

                let nowNs = DispatchTime.now().uptimeNanoseconds
                let forceFlush = !isContinuous && (nextNumber - 1) >= packetLimit
                if forceFlush || pendingRaw.count >= 16 || (nowNs &- lastFlushNs) >= 180_000_000 {
                    await attributor.refreshIfNeeded()
                    let newlyDissected = Self.dissectAndAttributeBatch(pendingRaw, attributor: attributor)
                    pendingRaw.removeAll(keepingCapacity: true)
                    allDissected.append(contentsOf: newlyDissected)
                    if allDissected.count > ringCap {
                        allDissected.removeFirst(allDissected.count - ringCap)
                    }
                    lastFlushNs = nowNs

                    let shouldAnalyze = forceFlush || (nowNs &- lastDeepAnalysisNs) >= 1_000_000_000
                    if shouldAnalyze {
                        lastDeepAnalysisNs = nowNs
                    }

                    await Self.publishLiveBatch(
                        allDissected,
                        totalSeen: nextNumber - 1,
                        interface: targetInterface,
                        includeDeepAnalysis: shouldAnalyze,
                        controller: self,
                        store: store
                    )
                }
            }

            if !pendingRaw.isEmpty {
                await attributor.refreshIfNeeded()
                let newlyDissected = Self.dissectAndAttributeBatch(pendingRaw, attributor: attributor)
                pendingRaw.removeAll(keepingCapacity: true)
                allDissected.append(contentsOf: newlyDissected)
                if allDissected.count > ringCap {
                    allDissected.removeFirst(allDissected.count - ringCap)
                }
            }

            let totalSeen = nextNumber - 1
            await Self.publishLiveBatch(
                allDissected,
                totalSeen: totalSeen,
                interface: targetInterface,
                includeDeepAnalysis: true,
                controller: self,
                store: store
            )

            stdinStopBox.stop()
            _ = await stderrTask.value

            let ringSuffix = totalSeen > allDissected.count ? " (showing latest \(allDissected.count))" : ""
            let summary = "Captured \(totalSeen) packet\(totalSeen == 1 ? "" : "s") on \(targetInterface)\(ringSuffix)"

            let finalDissectedCount = allDissected.count
            await MainActor.run { [weak self, weak store] in
                self?.capturedCount = finalDissectedCount
                self?.totalCapturedPackets = totalSeen
                self?.isCapturing = false
                self?.isAuthenticating = false
                self?.refreshBPFAccess()
                self?.statusSummary = summary
                store?.packetLoadSummary = summary
            }
        }
        sessionBox.setTask(task)
    }

    func stopCapture() {
        sessionBox.stopAll()
        isCapturing = false
        isAuthenticating = false
    }

    private nonisolated static func hasCachedSudoTicket() -> Bool {
        let proc = Foundation.Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        proc.arguments = ["-n", "/usr/bin/true"]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else { return false }
        let pid = proc.processIdentifier
        var status: Int32 = 0
        for _ in 0..<40 {
            let rc = waitpid(pid, &status, WNOHANG)
            if rc == pid {
                return ((status >> 8) & 0xFF) == 0 && (status & 0x7F) == 0
            } else if rc < 0 && errno == ECHILD {
                return false
            }
            usleep(10_000)
        }
        kill(pid, SIGKILL)
        return false
    }

    private nonisolated static func readExact(fd: Int32, count: Int) -> Data? {
        guard count > 0 else { return Data() }
        var data = Data(count: count)
        let ok: Bool = data.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return false }
            var totalRead = 0
            while totalRead < count {
                let n = Darwin.read(fd, base.advanced(by: totalRead), count - totalRead)
                if n > 0 {
                    totalRead += n
                } else if n == 0 {
                    return false
                } else if errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        return ok ? data : nil
    }

    private nonisolated static func readUInt32(_ data: Data, at offset: Int, littleEndian: Bool) -> UInt32 {
        let b0 = UInt32(data[data.startIndex + offset])
        let b1 = UInt32(data[data.startIndex + offset + 1])
        let b2 = UInt32(data[data.startIndex + offset + 2])
        let b3 = UInt32(data[data.startIndex + offset + 3])
        return littleEndian
            ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
            : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
    }

    private nonisolated static func dissectAndAttributeBatch(
        _ rawPackets: [RawCapturedPacket],
        attributor: PacketProcessAttributor
    ) -> [DissectedPacket] {
        let dissected = PacketParallelEngine.dissectBatch(rawPackets)
        return dissected.map { pkt in
            guard pkt.pid == nil || pkt.processName == nil,
                  let owner = attributor.lookup(for: pkt) else {
                return pkt
            }
            return DissectedPacket(
                number: pkt.number,
                timestamp: pkt.timestamp,
                relativeSeconds: pkt.relativeSeconds,
                source: pkt.source,
                destination: pkt.destination,
                sourcePort: pkt.sourcePort,
                destinationPort: pkt.destinationPort,
                topProtocol: pkt.topProtocol,
                capturedLength: pkt.capturedLength,
                wireLength: pkt.wireLength,
                info: pkt.info,
                pid: pkt.pid ?? owner.pid,
                processName: pkt.processName ?? owner.processName,
                layers: pkt.layers,
                rawBytes: pkt.rawBytes,
                tcpMeta: pkt.tcpMeta
            )
        }
    }

    private nonisolated static func publishLiveBatch(
        _ snapshot: [DissectedPacket],
        totalSeen: Int,
        interface: String,
        includeDeepAnalysis: Bool,
        controller: LiveCaptureController?,
        store: PacketAnalyzerStore?
    ) async {
        let stats = includeDeepAnalysis ? PacketStatisticsEngine.analyze(packets: snapshot) : nil
        let expert = includeDeepAnalysis ? PacketExpertAnalyzer.analyze(packets: snapshot) : nil
        let streams = includeDeepAnalysis ? StreamReassembler.listStreams(packets: snapshot) : nil
        let threats = includeDeepAnalysis ? NetworkThreatAnalyzer.analyzePackets(snapshot) : nil
        let count = snapshot.count
        let ringSuffix = totalSeen > count ? " (ring \(count))" : ""

        await MainActor.run {
            controller?.capturedCount = count
            controller?.totalCapturedPackets = totalSeen
            guard let store else { return }
            store.allPackets = snapshot
            if let stats { store.packetStats = stats }
            if let expert { store.expertReport = expert }
            if let streams { store.streams = streams }
            if let threats { store.packetThreats = threats }
            store.packetLoadSummary = "Live (\(interface)) • \(totalSeen) packets\(ringSuffix)"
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
