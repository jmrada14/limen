//
//  ConcurrencyAndUnicodeTests.swift
//  LimenTests
//

import Foundation
import XCTest
@testable import LimenCLICore
@testable import LimenCore

private final class AtomicCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    func increment() -> Int {
        lock.lock()
        defer { lock.unlock() }
        value += 1
        return value
    }

    func get() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

final class ConcurrencyAndUnicodeTests: XCTestCase {
    func testSingleFlightCoalescesConcurrentSnapshots() async throws {
        let counter = AtomicCounter()
        let service = SocketSnapshotService(ttl: 5.0) {
            _ = counter.increment()
            Thread.sleep(forTimeInterval: 0.05)
            return [
                SocketRecord(
                    connection: NetworkConnection(
                        protocol: .tcp,
                        localAddress: "127.0.0.1",
                        localPort: 8080,
                        remoteAddress: "*",
                        remotePort: 0,
                        state: .listen,
                        pid: 1234,
                        processName: "test"
                    ),
                    userId: 1000
                )
            ]
        }

        let results = try await withThrowingTaskGroup(of: SocketSnapshot.self) { group in
            for _ in 0..<10 {
                group.addTask {
                    try await service.snapshotAsync()
                }
            }
            var collected: [SocketSnapshot] = []
            for try await snap in group {
                collected.append(snap)
            }
            return collected
        }

        XCTAssertEqual(results.count, 10)
        XCTAssertEqual(counter.get(), 1, "Concurrent cold-cache callers must share exactly one scan")
        for snap in results {
            XCTAssertEqual(snap.listeningPorts.first?.number, 8080)
        }

        // Subsequent invalidate forces a fresh scan on the next call.
        service.invalidate()
        _ = try await service.snapshotAsync()
        XCTAssertEqual(counter.get(), 2)
    }

    func testUnicodeVisibleLengthAndTruncation() {
        XCTAssertEqual(ANSIStyle.visibleLength("\u{1B}[32mNORM\u{1B}[0m"), 4)
        XCTAssertEqual(ANSIStyle.visibleLength("\u{1B}]8;;https://example.com\u{07}link\u{1B}]8;;\u{07}"), 4)
        XCTAssertEqual(ANSIStyle.visibleLength("日本語テスト"), 12)
        XCTAssertEqual(ANSIStyle.truncate("日本語テスト", to: 7), "日本語…")
        XCTAssertEqual(ANSIStyle.visibleLength(ANSIStyle.truncate("日本語テスト", to: 7)), 7)
        XCTAssertEqual(ANSIStyle.visibleLength("e\u{0301}"), 1)
        XCTAssertEqual(ANSIStyle.visibleLength("🔒"), 2)
        XCTAssertEqual(ANSIStyle.visibleLength("✓"), 1)
    }

    func testKillProcessStateMultiSelectSortAndLocks() {
        let procs = [
            LimenProcess(id: 1, name: "systemd", user: "root", userId: 0, cpuUsage: 0.1, memoryBytes: 100),
            LimenProcess(id: 20, name: "sshd", user: "root", userId: 0, cpuUsage: 1.0, memoryBytes: 500),
            LimenProcess(id: 30, name: "Code", user: "dev", userId: 1000, cpuUsage: 5.0, memoryBytes: 900),
            LimenProcess(id: 40, name: "worker-a", user: "dev", userId: 1000, cpuUsage: 50.0, memoryBytes: 200),
            LimenProcess(id: 50, name: "CacheHelper", user: "dev", userId: 1000, cpuUsage: 10.0, memoryBytes: 300),
        ]

        var state = KillProcessState(items: procs, sortOrder: .pid)
        XCTAssertEqual(state.visibleItems.map(\.id), [1, 20, 30, 40, 50])

        // Critical process (PID 1) is locked.
        XCTAssertEqual(state.handleKey(.space, viewportRows: 10), .none)
        XCTAssertTrue(state.selectedPIDs.isEmpty)
        XCTAssertTrue(state.statusMessage?.contains("protected critical") ?? false)

        // Select-all safe skips critical, system, and important processes.
        _ = state.handleKey(.char("a"), viewportRows: 10)
        XCTAssertEqual(state.selectedPIDs, [40, 50])

        // Sort cycling: pid -> name -> cpu -> mem.
        _ = state.handleKey(.char("s"), viewportRows: 10)
        XCTAssertEqual(state.sortOrder, .name)
        _ = state.handleKey(.char("s"), viewportRows: 10)
        XCTAssertEqual(state.sortOrder, .cpu)
        XCTAssertEqual(state.visibleItems.first?.id, 40)

        // Filter preserves existing selections.
        _ = state.handleKey(.char("/"), viewportRows: 10)
        for ch in "code" {
            _ = state.handleKey(.char(ch), viewportRows: 10)
        }
        XCTAssertEqual(state.visibleItems.map(\.id), [30])
        XCTAssertEqual(state.selectedPIDs, [40, 50])

        // Exit filter, select important process 'Code', toggle auto-escalate, verify inline confirmation.
        _ = state.handleKey(.enter, viewportRows: 10)
        _ = state.handleKey(.space, viewportRows: 10)
        XCTAssertEqual(state.selectedPIDs, [30, 40, 50])
        _ = state.handleKey(.char("e"), viewportRows: 10)
        XCTAssertTrue(state.escalateToKill)
        XCTAssertEqual(state.handleKey(.enter, viewportRows: 10), .none)
        XCTAssertTrue(state.pendingConfirmation)

        let action = state.handleKey(.char("y"), viewportRows: 10)
        if case .confirmAndExecute(let chosen, let force, let escalate) = action {
            XCTAssertEqual(Set(chosen.map(\.id)), [30, 40, 50])
            XCTAssertFalse(force)
            XCTAssertTrue(escalate)
        } else {
            XCTFail("Expected confirmAndExecute action")
        }
    }
}
