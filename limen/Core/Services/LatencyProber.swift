//
//  LatencyProber.swift
//  limen
//
//  Cross-platform DNS, TCP non-blocking socket, and ICMP latency/jitter/packet-loss prober.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum LatencyProber {
    // MARK: - Target Parsing

    /// Splits `"host:port"` or `"[::1]:443"` into `(host, port)`.
    nonisolated public static func parseTarget(_ target: String) -> (host: String, port: UInt16?) {
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("["), let closeBracket = trimmed.firstIndex(of: "]") {
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket])
            let after = trimmed[trimmed.index(after: closeBracket)...]
            if after.hasPrefix(":"), let port = UInt16(after.dropFirst()) {
                return (host, port)
            }
            return (host, nil)
        }
        // Only split on ':' if there is a single colon (IPv6 literals have multiple colons).
        let colons = trimmed.filter { $0 == ":" }.count
        if colons == 1, let idx = trimmed.firstIndex(of: ":") {
            let host = String(trimmed[..<idx])
            let portStr = String(trimmed[trimmed.index(after: idx)...])
            if let port = UInt16(portStr), !host.isEmpty {
                return (host, port)
            }
        }
        return (trimmed, nil)
    }

    // MARK: - DNS Lookup Timing

    public static func measureDNSLookup(hostname: String) async -> (resolvedIP: String?, durationMs: Double?) {
        await Task.detached(priority: .userInitiated) {
            self.measureDNSLookupSync(hostname: hostname)
        }.value
    }

    nonisolated private static func measureDNSLookupSync(hostname: String) -> (resolvedIP: String?, durationMs: Double?) {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        #if os(Linux)
        hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
        #else
        hints.ai_socktype = SOCK_STREAM
        #endif

        var result: UnsafeMutablePointer<addrinfo>?
        let start = DispatchTime.now().uptimeNanoseconds
        let status = getaddrinfo(hostname, nil, &hints, &result)
        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0

        guard status == 0, let info = result else {
            return (nil, nil)
        }
        defer { freeaddrinfo(result) }

        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let nameStatus = getnameinfo(
            info.pointee.ai_addr,
            info.pointee.ai_addrlen,
            &hostBuf,
            socklen_t(hostBuf.count),
            nil,
            0,
            NI_NUMERICHOST
        )
        let ip = nameStatus == 0 ? String(cString: hostBuf) : nil
        return (ip, elapsedMs)
    }

    // MARK: - High-Level Probe

    public static func probeHost(
        target: String,
        port: UInt16? = nil,
        count: Int = 4,
        timeoutMs: Int = 1000,
        preferTCP: Bool = false,
        treatRefusedAsReachable: Bool = false
    ) async -> LatencyProbeResult {
        let parsed = parseTarget(target)
        let host = parsed.host
        let effectivePort = port ?? parsed.port

        if !preferTCP && effectivePort == nil {
            if let icmp = await probeICMP(host: host, count: count, timeoutMs: timeoutMs), icmp.received > 0 {
                return icmp
            }
        }

        let tcpPort = effectivePort ?? 443
        return await probeTCP(
            host: host,
            port: tcpPort,
            count: count,
            timeoutMs: timeoutMs,
            treatRefusedAsReachable: treatRefusedAsReachable
        )
    }

    // MARK: - TCP Probe (Non-blocking POSIX Socket)

    public static func probeTCP(
        host: String,
        port: UInt16,
        count: Int = 4,
        timeoutMs: Int = 1000,
        intervalMs: Int = 80,
        treatRefusedAsReachable: Bool = false
    ) async -> LatencyProbeResult {
        let sampleCount = max(1, count)
        return await Task.detached(priority: .userInitiated) {
            var resolvedIP: String?
            var samples: [ProbeSample] = []
            samples.reserveCapacity(sampleCount)

            for seq in 1...sampleCount {
                let single = singleTCPProbe(
                    host: host,
                    port: port,
                    timeoutMs: timeoutMs,
                    treatRefusedAsReachable: treatRefusedAsReachable
                )
                if resolvedIP == nil {
                    resolvedIP = single.resolvedIP
                }
                samples.append(ProbeSample(
                    sequence: seq,
                    rttMs: single.rttMs,
                    succeeded: single.succeeded,
                    error: single.error
                ))
                if seq < sampleCount && intervalMs > 0 {
                    usleep(useconds_t(intervalMs * 1000))
                }
            }

            let stats = summarize(samples: samples)
            return LatencyProbeResult(
                target: host,
                resolvedAddress: resolvedIP,
                port: port,
                method: .tcp,
                samples: samples,
                transmitted: stats.transmitted,
                received: stats.received,
                packetLossPercent: stats.packetLossPercent,
                minMs: stats.minMs,
                avgMs: stats.avgMs,
                p95Ms: stats.p95Ms,
                maxMs: stats.maxMs,
                jitterMs: stats.jitterMs
            )
        }.value
    }

    nonisolated private static func singleTCPProbe(
        host: String,
        port: UInt16,
        timeoutMs: Int,
        treatRefusedAsReachable: Bool
    ) -> (resolvedIP: String?, rttMs: Double?, succeeded: Bool, error: String?) {
        #if os(Linux)
        let sockStream = Int32(SOCK_STREAM.rawValue)
        #else
        let sockStream = SOCK_STREAM
        #endif

        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = sockStream

        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &result)
        guard status == 0, let info = result else {
            return (nil, nil, false, "DNS resolution failed")
        }
        defer { freeaddrinfo(result) }

        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let resolvedIP: String?
        if getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
            resolvedIP = String(cString: hostBuf)
        } else {
            resolvedIP = nil
        }

        let fd = socket(info.pointee.ai_family, sockStream, info.pointee.ai_protocol)
        guard fd >= 0 else {
            return (resolvedIP, nil, false, "Socket creation failed")
        }
        defer { close(fd) }

        let currentFlags = fcntl(fd, F_GETFL, 0)
        if currentFlags >= 0 {
            _ = fcntl(fd, F_SETFL, currentFlags | O_NONBLOCK)
        }

        let start = DispatchTime.now().uptimeNanoseconds
        let rc = connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen)
        if rc == 0 {
            let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0
            return (resolvedIP, elapsedMs, true, nil)
        }

        let connectErr = errno
        if connectErr != EINPROGRESS {
            if treatRefusedAsReachable && connectErr == ECONNREFUSED {
                let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0
                return (resolvedIP, elapsedMs, true, nil)
            }
            return (resolvedIP, nil, false, String(cString: strerror(connectErr)))
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pollRc = poll(&pfd, 1, Int32(max(100, timeoutMs)))
        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0

        if pollRc == 0 {
            return (resolvedIP, nil, false, "Timed out")
        }
        if pollRc < 0 {
            return (resolvedIP, nil, false, String(cString: strerror(errno)))
        }

        var soError: Int32 = 0
        var optLen = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &optLen) == 0 else {
            return (resolvedIP, nil, false, "getsockopt failed")
        }

        if soError == 0 || (treatRefusedAsReachable && soError == ECONNREFUSED) {
            return (resolvedIP, elapsedMs, true, nil)
        }
        return (resolvedIP, nil, false, String(cString: strerror(soError)))
    }

    // MARK: - ICMP Probe (`ping`)

    public static func probeICMP(
        host: String,
        count: Int = 4,
        timeoutMs: Int = 1000
    ) async -> LatencyProbeResult? {
        let sampleCount = max(1, count)
        return await Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            guard let pingPath = ["/sbin/ping", "/usr/bin/ping", "/bin/ping"].first(where: { fm.isExecutableFile(atPath: $0) }) else {
                return nil
            }

            var samples: [ProbeSample] = []
            samples.reserveCapacity(sampleCount)
            var resolvedIP: String?

            #if os(macOS)
            let waitArg = "\(max(100, timeoutMs))"
            #else
            let waitArg = "\(max(1, (timeoutMs + 999) / 1000))"
            #endif

            for seq in 1...sampleCount {
                guard let res = try? SubprocessRunner.run(
                    executable: pingPath,
                    arguments: ["-n", "-c", "1", "-W", waitArg, host]
                ) else {
                    return nil
                }

                if resolvedIP == nil {
                    resolvedIP = extractPingIP(from: res.output)
                }

                if res.exitCode == 0, let rtt = extractPingRTT(from: res.output) {
                    samples.append(ProbeSample(sequence: seq, rttMs: rtt, succeeded: true))
                } else {
                    samples.append(ProbeSample(sequence: seq, rttMs: nil, succeeded: false, error: "No reply"))
                }

                if seq < sampleCount {
                    usleep(60_000)
                }
            }

            let stats = summarize(samples: samples)
            return LatencyProbeResult(
                target: host,
                resolvedAddress: resolvedIP,
                port: nil,
                method: .icmp,
                samples: samples,
                transmitted: stats.transmitted,
                received: stats.received,
                packetLossPercent: stats.packetLossPercent,
                minMs: stats.minMs,
                avgMs: stats.avgMs,
                p95Ms: stats.p95Ms,
                maxMs: stats.maxMs,
                jitterMs: stats.jitterMs
            )
        }.value
    }

    nonisolated public static func extractPingRTT(from output: String) -> Double? {
        guard let range = output.range(of: "time=") ?? output.range(of: "time<") else {
            return nil
        }
        let rest = output[range.upperBound...]
        var token = ""
        for ch in rest {
            if ch.isNumber || ch == "." {
                token.append(ch)
            } else {
                break
            }
        }
        return Double(token)
    }

    nonisolated private static func extractPingIP(from output: String) -> String? {
        guard let open = output.firstIndex(of: "("),
              let close = output[open...].firstIndex(of: ")") else {
            return nil
        }
        let candidate = output[output.index(after: open)..<close].trimmingCharacters(in: .whitespaces)
        return candidate.isEmpty ? nil : candidate
    }

    // MARK: - Statistics Summary

    nonisolated public static func summarize(samples: [ProbeSample]) -> (
        transmitted: Int,
        received: Int,
        packetLossPercent: Double,
        minMs: Double?,
        avgMs: Double?,
        p95Ms: Double?,
        maxMs: Double?,
        jitterMs: Double?
    ) {
        let transmitted = samples.count
        let rtts = samples.compactMap { $0.succeeded ? $0.rttMs : nil }
        let received = rtts.count
        let loss = transmitted > 0
            ? (Double(transmitted - received) / Double(transmitted)) * 100.0
            : 100.0

        guard !rtts.isEmpty else {
            return (transmitted, 0, loss, nil, nil, nil, nil, nil)
        }

        let sorted = rtts.sorted()
        let minVal = sorted.first!
        let maxVal = sorted.last!
        let avgVal = rtts.reduce(0, +) / Double(rtts.count)
        let p95Index = min(sorted.count - 1, max(0, Int(ceil(Double(sorted.count) * 0.95)) - 1))
        let p95Val = sorted[p95Index]

        let jitterVal: Double?
        if rtts.count >= 2 {
            var diffSum = 0.0
            for idx in 1..<rtts.count {
                diffSum += abs(rtts[idx] - rtts[idx - 1])
            }
            jitterVal = diffSum / Double(rtts.count - 1)
        } else {
            jitterVal = 0.0
        }

        return (transmitted, received, loss, minVal, avgVal, p95Val, maxVal, jitterVal)
    }
}
