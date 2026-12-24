//
//  LsofFieldParserTests.swift
//  LimenTests
//

import XCTest
@testable import LimenCore

final class LsofFieldParserTests: XCTestCase {
    func testParsesLongProcessNamesIPv4IPv6AndStates() {
        let fixture = """
        p101
        cmDNSResponder
        u65
        f4
        tIPv4
        PUDP
        n*:5353
        p202
        cGoogle Chrome Helper
        u501
        f12
        tIPv6
        PTCP
        n[::1]:3000
        TST=LISTEN
        f13
        tIPv6
        PTCP
        n[::1]:3000->[::1]:55123
        TST=ESTABLISHED
        f14
        tIPv6
        PTCP
        n[::1]:3000->[::1]:55124
        TST=ESTABLISHED
        p303
        cnode
        u501
        f7
        tIPv4
        PTCP
        n127.0.0.1:3000->127.0.0.1:60000
        TST=ESTABLISHED
        f8
        tIPv4
        PTCP
        n127.0.0.1:3000
        TST=LISTEN
        """

        let connections = SocketSnapshotService.parseLsofFieldOutput(fixture)
        XCTAssertEqual(connections.count, 6)

        let mdns = connections[0]
        XCTAssertEqual(mdns.pid, 101)
        XCTAssertEqual(mdns.processName, "mDNSResponder")
        XCTAssertEqual(mdns.protocol, .udp)
        XCTAssertEqual(mdns.localPort, 5353)
        XCTAssertEqual(mdns.state, .none)

        let chromeListen = connections[1]
        XCTAssertEqual(chromeListen.pid, 202)
        XCTAssertEqual(chromeListen.processName, "Google Chrome Helper")
        XCTAssertEqual(chromeListen.protocol, .tcp6)
        XCTAssertEqual(chromeListen.localAddress, "::1")
        XCTAssertEqual(chromeListen.localPort, 3000)
        XCTAssertEqual(chromeListen.state, .listen)

        // Verify UID capture in internal record parser.
        let records = SocketSnapshotService.parseLsofFieldRecords(fixture)
        XCTAssertEqual(records[0].userId, 65)
        XCTAssertEqual(records[1].userId, 501)

        // Verify aggregation: LISTEN wins over ESTABLISHED, distinct PIDs stay separate,
        // and connectionCount accurately counts active ESTABLISHED connections.
        let aggregated = SocketSnapshotService.aggregatePorts(from: records)
        XCTAssertEqual(aggregated.listeningPorts.count, 3)

        let chromePort = aggregated.listeningPorts.first { $0.pid == 202 }
        XCTAssertNotNil(chromePort)
        XCTAssertEqual(chromePort?.state, .listening)
        XCTAssertEqual(chromePort?.connectionCount, 2)
        XCTAssertEqual(chromePort?.userId, 501)
        XCTAssertEqual(chromePort?.serviceName, "Node/Dev")

        let nodePort = aggregated.listeningPorts.first { $0.pid == 303 }
        XCTAssertNotNil(nodePort)
        XCTAssertEqual(nodePort?.state, .listening)
        XCTAssertEqual(nodePort?.address, "127.0.0.1")
        XCTAssertEqual(nodePort?.connectionCount, 1)

        let udpPort = aggregated.listeningPorts.first { $0.pid == 101 }
        XCTAssertNotNil(udpPort)
        XCTAssertEqual(udpPort?.state, .listening)
        XCTAssertEqual(udpPort?.protocol, .udp)
    }

    func testDistinctAddressesWithUnknownPidStaySeparate() {
        let records = [
            SocketRecord(
                connection: NetworkConnection(
                    protocol: .tcp,
                    localAddress: "127.0.0.53",
                    localPort: 53,
                    remoteAddress: "0.0.0.0",
                    remotePort: 0,
                    state: .listen,
                    pid: nil,
                    processName: nil
                ),
                userId: 992
            ),
            SocketRecord(
                connection: NetworkConnection(
                    protocol: .tcp,
                    localAddress: "127.0.0.54",
                    localPort: 53,
                    remoteAddress: "0.0.0.0",
                    remotePort: 0,
                    state: .listen,
                    pid: nil,
                    processName: nil
                ),
                userId: 992
            ),
        ]

        let aggregated = SocketSnapshotService.aggregatePorts(from: records)
        XCTAssertEqual(aggregated.listeningPorts.count, 2)
        XCTAssertEqual(Set(aggregated.listeningPorts.map(\.address)), ["127.0.0.53", "127.0.0.54"])
    }
}
