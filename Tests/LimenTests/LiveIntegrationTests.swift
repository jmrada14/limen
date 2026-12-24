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
            if child.isRunning {
                kill(child.processIdentifier, SIGKILL)
                child.waitUntilExit()
            }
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
}
