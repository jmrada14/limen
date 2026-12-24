//
//  PortProvider.swift
//  limen
//
//  Cross-platform implementation of PortProviding backed by SocketSnapshotService.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Cross-platform implementation of PortProviding
public final class PortProvider: PortProviding, @unchecked Sendable {
    private let networkProvider: NetworkProvider
    private let processProvider: ProcessProvider
    private let socketService: SocketSnapshotService

    public init(
        networkProvider: NetworkProvider = NetworkProvider(),
        processProvider: ProcessProvider = ProcessProvider(),
        socketService: SocketSnapshotService = .shared
    ) {
        self.networkProvider = networkProvider
        self.processProvider = processProvider
        self.socketService = socketService
    }

    // MARK: - PortProviding

    public func listPorts() async throws -> [Port] {
        try await socketService.snapshotAsync().allPorts
    }

    public func listListeningPorts() async throws -> [Port] {
        try await socketService.snapshotAsync().listeningPorts
    }

    public func getPorts(forPid pid: Int32) async throws -> [Port] {
        let allPorts = try await listPorts()
        return allPorts.filter { $0.pid == pid }
    }

    public func isPortInUse(port: UInt16, protocol proto: Port.PortProtocol) async throws -> Bool {
        let info = try await getPortInfo(port: port, protocol: proto)
        return info != nil
    }

    public func getPortInfo(port: UInt16, protocol proto: Port.PortProtocol) async throws -> Port? {
        let allPorts = try await listPorts()
        return allPorts.first { $0.number == port && $0.protocol == proto }
    }

    public func getSummary() async throws -> PortSummary {
        let allPorts = try await listPorts()

        let listening = allPorts.filter { $0.state == .listening }
        let established = allPorts.filter { $0.state == .established }
        let tcp = allPorts.filter { $0.protocol == .tcp || $0.protocol == .tcp6 }
        let udp = allPorts.filter { $0.protocol == .udp || $0.protocol == .udp6 }
        let privileged = allPorts.filter { $0.number < 1024 }
        let unprivileged = allPorts.filter { $0.number >= 1024 }

        return PortSummary(
            totalListening: listening.count,
            totalEstablished: established.count,
            tcpPorts: tcp.count,
            udpPorts: udp.count,
            portsUnder1024: privileged.count,
            portsOver1024: unprivileged.count
        )
    }

    public func findProcess(usingPort port: UInt16, protocol proto: Port.PortProtocol) async throws -> (pid: Int32, name: String)? {
        guard let portInfo = try await getPortInfo(port: port, protocol: proto),
              let pid = portInfo.pid,
              let name = portInfo.processName else {
            return nil
        }
        return (pid, name)
    }

    // MARK: - Port Control

    public func closePort(port: UInt16, protocol proto: Port.PortProtocol, force: Bool) async -> PortCloseResult {
        let validation = await validateClosePort(port: port, protocol: proto, force: force)

        switch validation {
        case .blocked, .requiresConfirmation, .accessDenied, .portNotInUse, .failed:
            return validation
        case .success:
            break
        }

        return await executeConfirmedClose(port: port, protocol: proto, forceQuit: force)
    }

    public func validateClosePort(port: UInt16, protocol proto: Port.PortProtocol, force: Bool) async -> PortCloseResult {
        guard let portInfo = try? await getPortInfo(port: port, protocol: proto) else {
            return .portNotInUse
        }

        guard let pid = portInfo.pid else {
            return .failed(error: "Could not determine which process is using this port (insufficient permissions?)")
        }

        let process = try? await processProvider.getProcess(pid: pid)
        let userId = process?.userId ?? portInfo.userId

        return PortSafety.validateKill(
            port: port,
            processName: process?.name ?? portInfo.processName,
            processPid: pid,
            processUserId: userId,
            force: force
        )
    }

    public func executeConfirmedClose(port: UInt16, protocol proto: Port.PortProtocol, forceQuit: Bool) async -> PortCloseResult {
        await executeConfirmedClose(
            port: port,
            protocol: proto,
            forceQuit: forceQuit,
            escalate: false,
            graceTimeoutMs: 800
        )
    }

    public func executeConfirmedClose(
        port: UInt16,
        protocol proto: Port.PortProtocol,
        forceQuit: Bool,
        escalate: Bool,
        graceTimeoutMs: Int = 800
    ) async -> PortCloseResult {
        guard let portInfo = try? await getPortInfo(port: port, protocol: proto) else {
            return .portNotInUse
        }

        guard let pid = portInfo.pid else {
            return .failed(error: "Could not determine which process is using this port (insufficient permissions?)")
        }

        let process = try? await processProvider.getProcess(pid: pid)
        let level = PortSafety.classify(
            port: port,
            processName: process?.name ?? portInfo.processName,
            processPid: pid,
            processUserId: process?.userId ?? portInfo.userId
        )

        if level == .critical {
            return .blocked(reason: "Critical system port - close blocked for safety")
        }

        let killResult = await processProvider.terminateAndVerify(
            pid: pid,
            forceQuit: forceQuit,
            expectedStartTime: process?.startTime,
            escalate: escalate,
            graceTimeoutMs: graceTimeoutMs
        )

        let closeResult = convertKillResult(killResult, portInfo: portInfo)
        if case .success = closeResult {
            socketService.invalidate()
        }
        return closeResult
    }

    // MARK: - Bulk & Multi-Select Operations

    public func getClosablePorts() async throws -> [Port] {
        let allPorts = try await listListeningPorts()
        return allPorts.filter { port in
            let level = port.safetyLevel
            return level != .critical && level != .system
        }
    }

    public func closeAllNonCritical(forceQuit: Bool) async -> BulkCloseResult {
        guard let allPorts = try? await listListeningPorts() else {
            return BulkCloseResult(results: [])
        }
        return await closePorts(allPorts, forceQuit: forceQuit, allowSystem: false)
    }

    /// Close a specific list of selected ports, deduplicating process lookups and
    /// termination signals by PID, verifying exit, and optionally escalating to SIGKILL.
    public func closePorts(
        _ portsToClose: [Port],
        forceQuit: Bool,
        allowSystem: Bool = false,
        escalate: Bool = false,
        graceTimeoutMs: Int = 800,
        knownProcesses: [Int32: Process] = [:]
    ) async -> BulkCloseResult {
        var processCache: [Int32: Process] = knownProcesses
        var pidResults: [Int32: PortCloseResult] = [:]
        var results: [BulkCloseResult.PortCloseResultItem] = []
        results.reserveCapacity(portsToClose.count)

        var invalidated = false

        for port in portsToClose {
            // Fast path: reuse cached process and previous outcome for duplicate PIDs.
            if let pid = port.pid, let existingResult = pidResults[pid] {
                let cachedProc = processCache[pid]
                let level = PortSafety.classify(
                    port: port.number,
                    processName: cachedProc?.name ?? port.processName,
                    processPid: pid,
                    processUserId: cachedProc?.userId ?? port.userId
                )
                if level == .critical {
                    results.append(BulkCloseResult.PortCloseResultItem(
                        port: port.number,
                        protocol: port.protocol,
                        processName: cachedProc?.name ?? port.processName,
                        result: .blocked(reason: "Critical system port"),
                        safetyLevel: level
                    ))
                    continue
                }
                if level == .system && !allowSystem {
                    results.append(BulkCloseResult.PortCloseResultItem(
                        port: port.number,
                        protocol: port.protocol,
                        processName: cachedProc?.name ?? port.processName,
                        result: .blocked(reason: "System port - requires individual confirmation"),
                        safetyLevel: level
                    ))
                    continue
                }
                results.append(BulkCloseResult.PortCloseResultItem(
                    port: port.number,
                    protocol: port.protocol,
                    processName: cachedProc?.name ?? port.processName,
                    result: existingResult,
                    safetyLevel: level
                ))
                continue
            }

            let process: Process?
            if let pid = port.pid {
                if let cached = processCache[pid] {
                    process = cached
                } else if let fetched = try? await processProvider.getProcess(pid: pid) {
                    processCache[pid] = fetched
                    process = fetched
                } else {
                    process = nil
                }
            } else {
                process = nil
            }

            let level = PortSafety.classify(
                port: port.number,
                processName: process?.name ?? port.processName,
                processPid: port.pid,
                processUserId: process?.userId ?? port.userId
            )

            if level == .critical {
                results.append(BulkCloseResult.PortCloseResultItem(
                    port: port.number,
                    protocol: port.protocol,
                    processName: process?.name ?? port.processName,
                    result: .blocked(reason: "Critical system port"),
                    safetyLevel: level
                ))
                continue
            }

            if level == .system && !allowSystem {
                results.append(BulkCloseResult.PortCloseResultItem(
                    port: port.number,
                    protocol: port.protocol,
                    processName: process?.name ?? port.processName,
                    result: .blocked(reason: "System port - requires individual confirmation"),
                    safetyLevel: level
                ))
                continue
            }

            guard let pid = port.pid else {
                results.append(BulkCloseResult.PortCloseResultItem(
                    port: port.number,
                    protocol: port.protocol,
                    processName: port.processName,
                    result: .failed(error: "Could not determine owning PID (insufficient permissions?)"),
                    safetyLevel: level
                ))
                continue
            }

            let killResult = await processProvider.terminateAndVerify(
                pid: pid,
                forceQuit: forceQuit,
                expectedStartTime: process?.startTime,
                escalate: escalate,
                graceTimeoutMs: graceTimeoutMs
            )
            let closeResult = convertKillResult(killResult, portInfo: port)
            pidResults[pid] = closeResult

            if case .success = closeResult {
                invalidated = true
            }

            results.append(BulkCloseResult.PortCloseResultItem(
                port: port.number,
                protocol: port.protocol,
                processName: process?.name ?? port.processName,
                result: closeResult,
                safetyLevel: level
            ))
        }

        if invalidated {
            socketService.invalidate()
        }

        return BulkCloseResult(results: results)
    }

    private func convertKillResult(_ killResult: KillResult, portInfo: Port) -> PortCloseResult {
        switch killResult {
        case .success:
            return .success
        case .blocked(let reason):
            return .blocked(reason: reason)
        case .requiresConfirmation(let level, let message):
            return .requiresConfirmation(
                level: PortSafetyLevel(rawValue: level.rawValue) ?? .normal,
                message: message,
                processName: portInfo.processName
            )
        case .failed(let error):
            return .failed(error: error)
        case .accessDenied:
            return .accessDenied
        case .processNotFound:
            return .success
        }
    }
}
