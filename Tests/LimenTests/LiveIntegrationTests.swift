//
//  LiveIntegrationTests.swift
//  LimenTests
//

import Foundation
import XCTest
@testable import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

final class LiveIntegrationTests: XCTestCase {
    func testLiveSystemSnapshotAndProviders() async throws {
        let core = LimenCore.shared

        let procs = try await core.processes.listProcesses()
        XCTAssertFalse(procs.isEmpty)

        let ifaces = try await core.network.listInterfaces()
        XCTAssertFalse(ifaces.isEmpty)

        let stats = try await core.network.getStats()
        XCTAssertGreaterThanOrEqual(stats.activeConnections, 0)

        let snapshot = try await core.getSystemSnapshot()
        XCTAssertGreaterThan(snapshot.processCount, 0)
    }

    func testDiscoverAndCloseLiveListeningPort() async throws {
        let script = """
        import signal, socket, sys, time
        if hasattr(signal, 'pthread_sigmask'):
            signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTERM])
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(('127.0.0.1', 0))
        s.listen(1)
        print(s.getsockname()[1], flush=True)
        time.sleep(30)
        """

        let child = Foundation.Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        child.arguments = ["python3", "-c", script]

        let stdoutPipe = Pipe()
        child.standardOutput = stdoutPipe
        child.standardError = FileHandle.nullDevice

        try child.run()
        defer {
            cleanupChild(child)
        }

        // Read single newline-terminated port line via POSIX read.
        let fd = stdoutPipe.fileHandleForReading.fileDescriptor
        var portLineBytes: [UInt8] = []
        var byte: UInt8 = 0
        while true {
            let n = read(fd, &byte, 1)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                break
            }
            if byte == UInt8(ascii: "\n") { break }
            portLineBytes.append(byte)
        }
        let portString = String(decoding: portLineBytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let portNumber = UInt16(portString) else {
            XCTFail("Failed to parse listener port from subprocess output: '\(portString)'")
            return
        }

        SocketSnapshotService.shared.invalidate()
        let detailed = try await LimenCore.shared.getDetailedPorts(listeningOnly: true)
        guard let found = detailed.first(where: { $0.number == portNumber }) else {
            XCTFail("Expected to discover live listening port \(portNumber)")
            return
        }

        XCTAssertEqual(found.pid, child.processIdentifier)
        XCTAssertEqual(found.address, "127.0.0.1")
        XCTAssertNotNil(found.process)

        let closeResult = await LimenCore.shared.closeSelectedPorts([found.port], forceQuit: false)
        XCTAssertEqual(closeResult.succeeded, 1)
        XCTAssertEqual(closeResult.failed, 0)

        // Reap child and confirm termination and closed port.
        child.waitUntilExit()
        XCTAssertFalse(child.isRunning, "Expected child listener process to terminate")

        SocketSnapshotService.shared.invalidate()
        let stillInUse = try await LimenCore.shared.ports.isPortInUse(port: portNumber, protocol: .tcp)
        XCTAssertFalse(stillInUse, "Expected port \(portNumber) to be closed after termination")
    }

    func testStubbornProcessFailsWithoutEscalateAndSucceedsWithEscalate() async throws {
        let script = """
        import signal, socket, time
        if hasattr(signal, 'pthread_sigmask'):
            signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTERM])
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(('127.0.0.1', 0))
        s.listen(1)
        print(s.getsockname()[1], flush=True)
        time.sleep(30)
        """

        let child = Foundation.Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        child.arguments = ["python3", "-c", script]
        let stdoutPipe = Pipe()
        child.standardOutput = stdoutPipe
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer {
            cleanupChild(child)
        }

        let portString = readLineFromFD(stdoutPipe.fileHandleForReading.fileDescriptor)
        guard let portNumber = UInt16(portString) else {
            XCTFail("Failed to parse listener port: '\(portString)'")
            return
        }

        SocketSnapshotService.shared.invalidate()
        let detailed = try await LimenCore.shared.getDetailedPorts(listeningOnly: true)
        guard let found = detailed.first(where: { $0.number == portNumber }) else {
            XCTFail("Expected to discover stubborn listener port \(portNumber)")
            return
        }

        // Without escalation, SIGTERM is ignored -> must report failure, not false success.
        let failResult = await LimenCore.shared.closeDetailedPorts(
            [found],
            forceQuit: false,
            escalate: false,
            graceTimeoutMs: 150
        )
        XCTAssertEqual(failResult.succeeded, 0)
        XCTAssertEqual(failResult.failed, 1)
        XCTAssertTrue(child.isRunning)

        // With escalation, SIGTERM times out and escalates to SIGKILL -> succeeds cleanly.
        let escalatedResult = await LimenCore.shared.closeDetailedPorts(
            [found],
            forceQuit: false,
            escalate: true,
            graceTimeoutMs: 150
        )
        XCTAssertEqual(escalatedResult.succeeded, 1)
        XCTAssertEqual(escalatedResult.failed, 0)

        child.waitUntilExit()
        XCTAssertFalse(child.isRunning)
        SocketSnapshotService.shared.invalidate()
        let stillInUse = try await LimenCore.shared.ports.isPortInUse(port: portNumber, protocol: .tcp)
        XCTAssertFalse(stillInUse)
    }

    func testTOCTOUStartTimeMismatchAbortsSignal() async throws {
        let script = """
        import signal, time
        if hasattr(signal, 'pthread_sigmask'):
            signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTERM])
        print('ready', flush=True)
        time.sleep(30)
        """
        let child = Foundation.Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        child.arguments = ["python3", "-c", script]
        let stdoutPipe = Pipe()
        child.standardOutput = stdoutPipe
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer {
            cleanupChild(child)
        }
        _ = readLineFromFD(stdoutPipe.fileHandleForReading.fileDescriptor)

        let provider = ProcessProvider()
        let result = await provider.executeConfirmedKill(
            pid: child.processIdentifier,
            signal: SIGTERM,
            expectedStartTime: Date(timeIntervalSince1970: 1000)
        )

        if case .failed(let message) = result {
            XCTAssertTrue(message.lowercased().contains("reused"), "Unexpected message: \(message)")
        } else {
            XCTFail("Expected .failed due to mismatched startTime, got \(result)")
        }
        XCTAssertTrue(child.isRunning, "Child must remain alive when startTime check aborts signal")
    }

    private func cleanupChild(_ child: Foundation.Process) {
        let pid = child.processIdentifier
        guard pid > 0 else { return }
        if child.isRunning {
            kill(pid, SIGKILL)
        }
        var status: Int32 = 0
        for _ in 0..<50 {
            let rc = waitpid(pid, &status, WNOHANG)
            if rc == pid || (rc < 0 && errno == ECHILD) {
                break
            }
            usleep(10_000)
        }
    }

    private func readLineFromFD(_ fd: Int32) -> String {
        var bytes: [UInt8] = []
        var byte: UInt8 = 0
        while true {
            let n = read(fd, &byte, 1)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                break
            }
            if byte == UInt8(ascii: "\n") { break }
            bytes.append(byte)
        }
        return String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
