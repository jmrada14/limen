//
//  KillPortStateTests.swift
//  LimenTests
//

import XCTest
@testable import LimenCLICore
@testable import LimenCore

final class KillPortStateTests: XCTestCase {
    private func makeFixtureItems() -> [DetailedPort] {
        let sshPort = DetailedPort(
            port: LimenPort(number: 22, protocol: .tcp, state: .listening, address: "0.0.0.0", pid: 10, processName: "sshd", userId: 0),
            process: LimenProcess(id: 10, name: "sshd", user: "root", userId: 0),
            safetyLevel: .critical
        )
        let httpPort = DetailedPort(
            port: LimenPort(number: 443, protocol: .tcp, state: .listening, address: "0.0.0.0", pid: 20, processName: "nginx", userId: 0),
            process: LimenProcess(id: 20, name: "nginx", user: "root", userId: 0),
            safetyLevel: .system
        )
        let appPortA = DetailedPort(
            port: LimenPort(number: 3000, protocol: .tcp, state: .listening, address: "127.0.0.1", pid: 30, processName: "node", userId: 1000),
            process: LimenProcess(id: 30, name: "node", user: "dev", userId: 1000, command: "node server.js"),
            safetyLevel: .important,
            siblingPorts: [3001]
        )
        let appPortB = DetailedPort(
            port: LimenPort(number: 4567, protocol: .tcp, state: .listening, address: "127.0.0.1", pid: 40, processName: "python3", userId: 1000),
            process: LimenProcess(id: 40, name: "python3", user: "dev", userId: 1000, command: "python3 app.py"),
            safetyLevel: .normal
        )
        return [sshPort, httpPort, appPortA, appPortB]
    }

    func testCriticalPortIsLockedAndEmptyEnterWarns() {
        var state = KillPortState(items: makeFixtureItems())

        // Attempt to select critical port at index 0.
        let spaceAction = state.handleKey(.space, viewportRows: 10)
        XCTAssertEqual(spaceAction, .none)
        XCTAssertTrue(state.selectedKeys.isEmpty)
        XCTAssertTrue(state.statusMessage?.contains("protected critical") ?? false)

        // Pressing Enter with 0 selections warns user.
        let enterAction = state.handleKey(.enter, viewportRows: 10)
        XCTAssertEqual(enterAction, .none)
        XCTAssertTrue(state.statusMessage?.contains("Space") ?? false)
    }

    func testSelectAllClosableSkipsCriticalAndSystem() {
        var state = KillPortState(items: makeFixtureItems())
        _ = state.handleKey(.char("a"), viewportRows: 10)
        XCTAssertEqual(Set(state.selectedItems.map(\.number)), [3000, 4567])

        // Pressing 'a' again deselects them.
        _ = state.handleKey(.char("a"), viewportRows: 10)
        XCTAssertTrue(state.selectedItems.isEmpty)
    }

    func testFilterPreservesExistingSelections() {
        var state = KillPortState(items: makeFixtureItems())

        // Navigate to node (3000) and select it.
        _ = state.handleKey(.down, viewportRows: 10)
        _ = state.handleKey(.down, viewportRows: 10)
        _ = state.handleKey(.space, viewportRows: 10)
        XCTAssertEqual(Set(state.selectedItems.map(\.number)), [3000])

        // Enter filter mode, type "python".
        _ = state.handleKey(.char("/"), viewportRows: 10)
        for ch in "python" {
            _ = state.handleKey(.char(ch), viewportRows: 10)
        }
        XCTAssertEqual(state.visibleItems.map(\.number), [4567])
        // Selection of 3000 is preserved!
        XCTAssertEqual(Set(state.selectedItems.map(\.number)), [3000])

        // Exit filter mode and select 4567 too.
        _ = state.handleKey(.enter, viewportRows: 10)
        _ = state.handleKey(.space, viewportRows: 10)
        XCTAssertEqual(Set(state.selectedItems.map(\.number)), [3000, 4567])

        // Toggle forceKill (SIGKILL) and clear filter via Esc.
        _ = state.handleKey(.char("f"), viewportRows: 10)
        XCTAssertTrue(state.forceKill)
        _ = state.handleKey(.escape, viewportRows: 10)
        XCTAssertEqual(state.filterQuery, "")
        XCTAssertEqual(Set(state.selectedItems.map(\.number)), [3000, 4567])

        // Execute returns both selected ports with forceKill == true.
        let action = state.handleKey(.enter, viewportRows: 10)
        if case .confirmAndExecute(let ports, let force) = action {
            XCTAssertEqual(Set(ports.map(\.number)), [3000, 4567])
            XCTAssertTrue(force)
        } else {
            XCTFail("Expected confirmAndExecute action")
        }
    }

    func testSystemPortRequiresInlineConfirmation() {
        var state = KillPortState(items: makeFixtureItems())

        // Select port 443 (system).
        _ = state.handleKey(.down, viewportRows: 10)
        _ = state.handleKey(.space, viewportRows: 10)
        XCTAssertEqual(state.handleKey(.enter, viewportRows: 10), .none)
        XCTAssertTrue(state.pendingSystemConfirmation)

        // Pressing 'n' cancels confirmation modal back to list.
        XCTAssertEqual(state.handleKey(.char("n"), viewportRows: 10), .none)
        XCTAssertFalse(state.pendingSystemConfirmation)

        // Pressing Enter then 'y' confirms execution.
        XCTAssertEqual(state.handleKey(.enter, viewportRows: 10), .none)
        XCTAssertTrue(state.pendingSystemConfirmation)
        let action = state.handleKey(.char("y"), viewportRows: 10)
        if case .confirmAndExecute(let ports, _) = action {
            XCTAssertEqual(ports.map(\.number), [443])
        } else {
            XCTFail("Expected confirmAndExecute after confirming system port")
        }
    }

    func testEscalateToggleAndResizeAreHandled() {
        var state = KillPortState(items: makeFixtureItems())
        XCTAssertFalse(state.escalateToKill)

        XCTAssertEqual(state.handleKey(.char("e"), viewportRows: 10), .none)
        XCTAssertTrue(state.escalateToKill)
        XCTAssertTrue(state.statusMessage?.contains("Auto-escalation enabled") ?? false)

        XCTAssertEqual(state.handleKey(.resize, viewportRows: 10), .none)
        XCTAssertTrue(state.escalateToKill)

        XCTAssertEqual(state.handleKey(.char("e"), viewportRows: 10), .none)
        XCTAssertFalse(state.escalateToKill)
    }
}
