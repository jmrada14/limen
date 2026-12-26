//
//  ScreenshotShowcaseExporter.swift
//  limen
//
//  Automated Retina (@2x) documentation screenshot generator (`--export-screenshots <dir>`).
//  Populates privacy-sanitized defensive telemetry across all Limen tabs and Menu Bar HUD,
//  captures the native macOS window views in-process (requiring zero Screen Recording TCC prompts),
//  writes crisp PNGs, and exits cleanly.
//

import AppKit
import Foundation
import SwiftUI

@MainActor
enum ScreenshotShowcaseExporter {
    static func exportDirectoryFromCommandLine() -> String? {
        let args = CommandLine.arguments
        guard let idx = args.firstIndex(of: "--export-screenshots"),
              idx + 1 < args.count else {
            return nil
        }
        let raw = args[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return nil }
        return (raw as NSString).expandingTildeInPath
    }

    static func run(
        outputDirectory: String,
        store: LimenDesktopStore,
        packetStore: PacketAnalyzerStore,
        aiAssistant: LimenAIAssistant
    ) async {
        store.isShowcaseMode = true
        store.stopMonitoring()
        store.isMonitoring = true

        let fm = FileManager.default
        try? fm.createDirectory(atPath: outputDirectory, withIntermediateDirectories: true)

        seedPrivacySafeShowcaseState(store: store, packetStore: packetStore, aiAssistant: aiAssistant)

        // Wait briefly for the main desktop window to attach and become key.
        try? await Task.sleep(nanoseconds: 500_000_000)
        NSApplication.shared.activate(ignoringOtherApps: true)

        guard let window = NSApplication.shared.windows.first(where: { $0.frame.width >= 700 })
            ?? NSApplication.shared.windows.first else {
            NSApplication.shared.terminate(nil)
            return
        }

        window.appearance = NSAppearance(named: .darkAqua)
        window.setContentSize(NSSize(width: 1420, height: 900))
        window.center()
        window.makeKeyAndOrderFront(nil)
        try? await Task.sleep(nanoseconds: 450_000_000)

        let captures: [(filename: String, prepare: @MainActor () -> Void)] = [
            ("overview.png", {
                store.selectedSection = .overview
            }),
            ("agent-sandboxes.png", {
                store.selectedSection = .sandboxes
            }),
            ("packet-analyzer.png", {
                store.selectedSection = .packets
            }),
            ("active-defense.png", {
                store.selectedSection = .activeDefense
            }),
            ("ports-and-processes.png", {
                store.navigateToPort(portNumber: 8080)
            }),
            ("network-security.png", {
                store.selectedSection = .network
            }),
            ("host-security.png", {
                store.selectedSection = .hostSecurity
            }),
            ("ai-assistant.png", {
                store.selectedSection = .assistant
            }),
        ]

        for item in captures {
            item.prepare()
            window.displayIfNeeded()
            try? await Task.sleep(nanoseconds: 550_000_000)
            window.displayIfNeeded()
            let outPath = (outputDirectory as NSString).appendingPathComponent(item.filename)
            captureWindowPNG(window: window, toPath: outPath, cornerRadius: 12)
        }

        // Render the modernized Menu Bar Security & Sandbox Command HUD in a dedicated floating window.
        await captureMenuBarHUD(store: store, toPath: (outputDirectory as NSString).appendingPathComponent("menubar-hud.png"))

        try? await Task.sleep(nanoseconds: 150_000_000)
        NSApplication.shared.terminate(nil)
    }

    // MARK: - Native NSWindow Bitmap Capture (Retina @2x, Rounded Frame)

    private static func captureWindowPNG(window: NSWindow, toPath path: String, cornerRadius: CGFloat) {
        guard let targetView = window.contentView?.superview ?? window.contentView else { return }
        targetView.layoutSubtreeIfNeeded()
        let bounds = targetView.bounds
        guard bounds.width > 10, bounds.height > 10,
              let rep = targetView.bitmapImageRepForCachingDisplay(in: bounds) else {
            return
        }
        targetView.cacheDisplay(in: bounds, to: rep)

        let roundedRep = applyRoundedCorners(to: rep, pointSize: bounds.size, radius: cornerRadius) ?? rep
        if let pngData = roundedRep.representation(using: .png, properties: [:]) {
            try? pngData.write(to: URL(fileURLWithPath: path), options: .atomic)
        }
    }

    private static func captureMenuBarHUD(store: LimenDesktopStore, toPath path: String) async {
        let hosting = NSHostingView(rootView:
            MenuBarHUDView(store: store, onOpenDesktop: { _ in })
                .background(Color(nsColor: .windowBackgroundColor))
        )
        let fitting = hosting.fittingSize
        let size = NSSize(width: max(364, fitting.width), height: max(460, fitting.height))
        let panel = NSWindow(
            contentRect: NSRect(origin: NSPoint(x: 220, y: 220), size: size),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        panel.isOpaque = false
        panel.backgroundColor = .windowBackgroundColor
        panel.contentView = hosting
        panel.makeKeyAndOrderFront(nil)

        try? await Task.sleep(nanoseconds: 450_000_000)
        hosting.layoutSubtreeIfNeeded()
        let actualFit = hosting.fittingSize
        if actualFit.height > 200 {
            panel.setContentSize(NSSize(width: 364, height: actualFit.height))
            try? await Task.sleep(nanoseconds: 200_000_000)
        }

        if let cv = panel.contentView {
            let b = cv.bounds
            if let rep = cv.bitmapImageRepForCachingDisplay(in: b) {
                cv.cacheDisplay(in: b, to: rep)
                let rounded = applyRoundedCorners(to: rep, pointSize: b.size, radius: 14) ?? rep
                if let png = rounded.representation(using: .png, properties: [:]) {
                    try? png.write(to: URL(fileURLWithPath: path), options: .atomic)
                }
            }
        }
        panel.orderOut(nil)
    }

    private static func applyRoundedCorners(
        to sourceRep: NSBitmapImageRep,
        pointSize: NSSize,
        radius: CGFloat
    ) -> NSBitmapImageRep? {
        let pxW = sourceRep.pixelsWide
        let pxH = sourceRep.pixelsHigh
        guard pxW > 0, pxH > 0,
              let outRep = NSBitmapImageRep(
                  bitmapDataPlanes: nil,
                  pixelsWide: pxW,
                  pixelsHigh: pxH,
                  bitsPerSample: 8,
                  samplesPerPixel: 4,
                  hasAlpha: true,
                  isPlanar: false,
                  colorSpaceName: .deviceRGB,
                  bytesPerRow: 0,
                  bitsPerPixel: 0
              ) else {
            return nil
        }
        outRep.size = pointSize

        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        guard let ctx = NSGraphicsContext(bitmapImageRep: outRep) else { return nil }
        NSGraphicsContext.current = ctx

        let rect = NSRect(origin: .zero, size: pointSize)
        let clipPath = NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius)
        clipPath.addClip()

        let img = NSImage(size: pointSize)
        img.addRepresentation(sourceRep)
        img.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0)

        NSColor.separatorColor.withAlphaComponent(0.35).setStroke()
        clipPath.lineWidth = 1.0
        clipPath.stroke()

        return outRep
    }

    // MARK: - Privacy-Sanitized Showcase Telemetry Builder

    private static func seedPrivacySafeShowcaseState(
        store: LimenDesktopStore,
        packetStore: PacketAnalyzerStore,
        aiAssistant: LimenAIAssistant
    ) {
        let now = Date()

        // 1. Processes & Process Ancestry (privacy-clean user "dev", zero personal host usernames/paths)
        let procs: [Process] = [
            Process(id: 1, parentId: 0, name: "launchd", path: "/sbin/launchd", user: "root", userId: 0, status: .running, cpuUsage: 0.2, memoryBytes: 38 * 1024 * 1024, memoryPercent: 0.2, threadCount: 6, startTime: now.addingTimeInterval(-86_400), command: "/sbin/launchd"),
            Process(id: 1420, parentId: 1, name: "zsh", path: "/bin/zsh", user: "dev", userId: 501, status: .sleeping, cpuUsage: 0.1, memoryBytes: 14 * 1024 * 1024, memoryPercent: 0.1, threadCount: 2, startTime: now.addingTimeInterval(-7200), command: "-zsh"),
            Process(id: 4821, parentId: 1420, name: "uvicorn", path: "/opt/homebrew/bin/python3.12", user: "dev", userId: 501, status: .running, cpuUsage: 6.8, memoryBytes: 218 * 1024 * 1024, memoryPercent: 1.2, threadCount: 9, startTime: now.addingTimeInterval(-1800), command: "python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8080"),
            Process(id: 3910, parentId: 1420, name: "node", path: "/opt/homebrew/bin/node", user: "dev", userId: 501, status: .running, cpuUsage: 3.4, memoryBytes: 312 * 1024 * 1024, memoryPercent: 1.7, threadCount: 11, startTime: now.addingTimeInterval(-3400), command: "node ./server/dev-gateway.mjs --port 3000"),
            Process(id: 2190, parentId: 1, name: "postgres", path: "/opt/homebrew/opt/postgresql@16/bin/postgres", user: "dev", userId: 501, status: .sleeping, cpuUsage: 0.9, memoryBytes: 164 * 1024 * 1024, memoryPercent: 0.9, threadCount: 5, startTime: now.addingTimeInterval(-28_000), command: "postgres -D /opt/homebrew/var/postgresql@16"),
            Process(id: 6104, parentId: 1, name: "container-apiserver", path: "/usr/local/bin/container-apiserver", user: "dev", userId: 501, status: .running, cpuUsage: 1.6, memoryBytes: 94 * 1024 * 1024, memoryPercent: 0.5, threadCount: 14, startTime: now.addingTimeInterval(-12_000), command: "/usr/local/bin/container-apiserver"),
            Process(id: 7742, parentId: 1420, name: "sync-worker", path: "/tmp/build-cache/sync-worker", user: "dev", userId: 501, status: .running, cpuUsage: 18.5, memoryBytes: 82 * 1024 * 1024, memoryPercent: 0.4, threadCount: 4, startTime: now.addingTimeInterval(-240), command: "/tmp/build-cache/sync-worker --endpoint 198.51.100.42:8443"),
        ]
        store.processes = procs

        // 2. Listening Ports (`LAN` vs `LOCAL`)
        let rawPorts: [(UInt16, Port.PortProtocol, String, Int32, String, Int)] = [
            (8080, .tcp, "0.0.0.0", 4821, "uvicorn", 4),
            (3000, .tcp, "127.0.0.1", 3910, "node", 2),
            (5432, .tcp, "127.0.0.1", 2190, "postgres", 6),
            (5173, .tcp, "127.0.0.1", 3910, "node", 1),
            (9090, .tcp, "0.0.0.0", 7742, "sync-worker", 3),
        ]
        let procMap = Dictionary(uniqueKeysWithValues: procs.map { ($0.id, $0) })
        store.detailedPorts = rawPorts.map { num, proto, addr, pid, pname, conns in
            let p = Port(number: num, protocol: proto, state: .listening, address: addr, pid: pid, processName: pname, serviceName: Port.commonServiceName(for: num), connectionCount: conns, userId: 501)
            return DetailedPort(port: p, process: procMap[pid], siblingPorts: num == 3000 ? [5173] : (num == 5173 ? [3000] : []))
        }
        store.listeningPortCount = store.detailedPorts.count

        // 3. Active Connections & Reverse DNS
        let conns: [NetworkConnection] = [
            NetworkConnection(protocol: .tcp, localAddress: "10.0.1.24", localPort: 54210, remoteAddress: "140.82.114.6", remotePort: 443, state: .established, pid: 3910, processName: "node", bytesIn: 482_100, bytesOut: 91_400, createdAt: now.addingTimeInterval(-420)),
            NetworkConnection(protocol: .tcp, localAddress: "10.0.1.24", localPort: 54388, remoteAddress: "198.51.100.42", remotePort: 8443, state: .established, pid: 7742, processName: "sync-worker", bytesIn: 64_200, bytesOut: 1_940_000, createdAt: now.addingTimeInterval(-180)),
            NetworkConnection(protocol: .tcp, localAddress: "10.0.1.24", localPort: 54102, remoteAddress: "151.101.128.223", remotePort: 443, state: .established, pid: 4821, processName: "uvicorn", bytesIn: 1_820_000, bytesOut: 124_000, createdAt: now.addingTimeInterval(-600)),
            NetworkConnection(protocol: .tcp, localAddress: "10.0.1.24", localPort: 54019, remoteAddress: "104.16.132.229", remotePort: 443, state: .established, pid: 6104, processName: "container-apiserver", bytesIn: 9_410_000, bytesOut: 210_000, createdAt: now.addingTimeInterval(-950)),
            NetworkConnection(protocol: .tcp, localAddress: "127.0.0.1", localPort: 53901, remoteAddress: "127.0.0.1", remotePort: 5432, state: .established, pid: 4821, processName: "uvicorn", bytesIn: 310_000, bytesOut: 280_000, createdAt: now.addingTimeInterval(-1500)),
        ]
        store.connectionRows = conns.enumerated().map { idx, c in
            DesktopConnectionRow(id: "showcase-conn-\(idx)", connection: c)
        }
        store.externalConnectionCount = 4
        store.resolvedHostnames = [
            "140.82.114.6": "api.github.com",
            "151.101.128.223": "files.pythonhosted.org",
            "104.16.132.229": "registry-1.docker.io",
            "198.51.100.42": "telemetry-edge.unverified-cdn.example",
        ]

        // 4. Live Throughput Sparkline & Stats
        var samples: [TrafficSample] = []
        for i in 0..<48 {
            let phase = Double(i) * 0.28
            let rx = 420_000 + 280_000 * sin(phase) + (i % 7 == 0 ? 510_000 : 0)
            let tx = 140_000 + 95_000 * cos(phase * 0.9) + (i == 38 ? 390_000 : 0)
            samples.append(TrafficSample(
                id: i + 1,
                timestamp: now.addingTimeInterval(Double(i - 48) * 2.0),
                rxBytesPerSec: max(25_000, rx),
                txBytesPerSec: max(18_000, tx)
            ))
        }
        store.trafficHistory = samples
        store.networkStats = NetworkStats(
            timestamp: now,
            totalBytesIn: 1_842_910_208,
            totalBytesOut: 412_884_992,
            totalPacketsIn: 1_492_010,
            totalPacketsOut: 628_441,
            activeConnections: 4,
            bytesInPerSecond: 684_200,
            bytesOutPerSecond: 192_400
        )
        store.baselineSamples = 148
        store.lastUpdated = now

        // 5. Anomalies, NIDS, Threat Intel, PF Containment, FIM & Privacy
        let anom1 = Anomaly(
            type: .newListeningPort,
            severity: .medium,
            timestamp: now.addingTimeInterval(-190),
            occurrenceCount: 2,
            title: "LAN-Exposed Port :8080/TCP Opened by uvicorn",
            description: "Wildcard bind 0.0.0.0:8080 exposes local FastAPI service to adjacent LAN peers.",
            relatedPid: 4821,
            relatedPort: 8080,
            relatedAddress: "0.0.0.0"
        )
        store.activeAnomalies = [anom1]
        store.anomalyHistory = [anom1]

        store.firewallRules = [
            FirewallBlockRule(
                kind: .blockIP,
                target: "198.51.100.42",
                proto: "any",
                reason: "C2 Beaconing / Unsigned /tmp binary blocked via PF",
                createdAt: now.addingTimeInterval(-120),
                expiresAt: now.addingTimeInterval(3480)
            ),
            FirewallBlockRule(
                kind: .shieldLANPort,
                target: "8080",
                proto: "tcp",
                reason: "Allow loopback (lo0) only; drop LAN ingress",
                createdAt: now.addingTimeInterval(-95),
                expiresAt: now.addingTimeInterval(3505)
            ),
        ]
        store.suspendedProcesses = [
            SuspendedProcessEntry(pid: 7742, name: "sync-worker", suspendedAt: now.addingTimeInterval(-110), reason: "Unsigned /tmp binary frozen with SIGSTOP for NEON IOC triage"),
        ]
        store.networkThreats = [
            NetworkThreatFinding(
                id: "nids-beacon-1",
                kind: .c2Beaconing,
                severity: .high,
                title: "Low-Jitter Periodic Beaconing (CV = 0.04)",
                detail: "sync-worker (PID 7742) callback every 15.0s ± 0.6s to 198.51.100.42:8443",
                relatedPid: 7742,
                relatedPort: 8443,
                relatedAddress: "198.51.100.42",
                indicator: "198.51.100.42:8443"
            ),
            NetworkThreatFinding(
                id: "nids-dga-1",
                kind: .dnsTunneling,
                severity: .high,
                title: "High-Entropy DNS TXT Query (4.52 bits/byte)",
                detail: "Sandbox VM 192.168.64.6 queried x9q8w7z6k5m4n3b2v1c0.stage-check.example",
                relatedPort: 53,
                relatedAddress: "192.168.64.6",
                indicator: "x9q8w7z6k5m4n3b2v1c0.stage-check.example"
            ),
        ]
        store.isFIMActive = true
        store.privacyState = HardwarePrivacyState(
            microphoneActive: false,
            activeMicrophones: [],
            cameraActive: false,
            activeCameras: [],
            externalNetworkInterfaces: ["en0"],
            activeTunnelInterfaces: ["utun4"]
        )

        // 6. Host Security Hardening & Persistence
        store.hardeningReport = HostHardeningReport(
            timestamp: now,
            score: 91,
            checks: [
                HostHardeningCheck(id: "sip", title: "System Integrity Protection (SIP)", category: "Kernel & Boot", status: .pass, summary: "Enabled (csrutil status: enabled)"),
                HostHardeningCheck(id: "filevault", title: "FileVault Full-Disk Encryption", category: "Storage", status: .pass, summary: "FileVault is On (APFS volume encrypted)"),
                HostHardeningCheck(id: "gatekeeper", title: "Gatekeeper Assessment", category: "Execution Trust", status: .pass, summary: "assessments enabled (Developer ID + Notarization enforced)"),
                HostHardeningCheck(id: "alf", title: "macOS Application Firewall", category: "Network", status: .pass, summary: "Enabled (State = 1) with signed-app validation"),
                HostHardeningCheck(id: "stealth", title: "Firewall Stealth Mode", category: "Network", status: .pass, summary: "Enabled — unsolicited ICMP/TCP probes silently dropped"),
                HostHardeningCheck(id: "xprotect", title: "XProtect & Malware Signatures", category: "Malware Defense", status: .pass, summary: "XProtect.bundle v5286 & XProtectRemediator active"),
                HostHardeningCheck(id: "ssh", title: "Remote Login (sshd)", category: "Remote Access", status: .pass, summary: "Disabled (port :22 closed)"),
                HostHardeningCheck(id: "lan_surface", title: "Wildcard LAN Listening Services", category: "Attack Surface", status: .warn, summary: "2 non-loopback ports listening (shielded via PF anchor)", remediation: "Bind dev servers to 127.0.0.1 or shield with `limen defense shield-port`."),
            ]
        )
        store.persistenceItems = [
            PersistenceItem(
                id: "persist-review-1",
                label: "com.dev.local-metrics-agent",
                scope: .userAgent,
                plistPath: "~/Library/LaunchAgents/com.dev.local-metrics-agent.plist",
                executablePath: "/usr/local/bin/metrics-agent",
                programArguments: ["/usr/local/bin/metrics-agent", "--daemon"],
                runAtLoad: true,
                keepAlive: true,
                executableExists: true,
                trustInfo: BinaryTrustInfo(status: .adHoc, signingIdentifier: "metrics-agent", teamIdentifier: nil, isHardenedRuntime: false, summary: "Ad-Hoc signed (no Apple Developer Team ID)"),
                sha256: "8f4e2b91c7d0a3415e6f718293a4b5c6d7e8f90123456789abcdef0123456789",
                riskLevel: .review,
                riskReasons: ["Ad-hoc signature without Developer ID", "KeepAlive + RunAtLoad user LaunchAgent"]
            ),
            PersistenceItem(
                id: "persist-trusted-1",
                label: "com.apple.container.apiserver",
                scope: .userAgent,
                plistPath: "/Library/LaunchAgents/com.apple.container.apiserver.plist",
                executablePath: "/usr/local/bin/container-apiserver",
                programArguments: ["/usr/local/bin/container-apiserver"],
                runAtLoad: true,
                keepAlive: false,
                executableExists: true,
                trustInfo: BinaryTrustInfo(status: .developerSigned, signingIdentifier: "com.apple.container", teamIdentifier: "APPLE", isHardenedRuntime: true, summary: "Developer Signed • Hardened Runtime"),
                sha256: "4a91c08d3e27b6f512349876fedcba0987654321abcdef1234567890abcdef12",
                riskLevel: .trusted,
                riskReasons: []
            ),
            PersistenceItem(
                id: "persist-shell-1",
                label: "zshrc (~/.zshrc)",
                scope: .shellProfile,
                plistPath: "~/.zshrc",
                executablePath: "/bin/zsh",
                programArguments: ["export PATH=\"$HOME/.local/bin:$PATH\""],
                runAtLoad: true,
                keepAlive: false,
                executableExists: true,
                trustInfo: BinaryTrustInfo(status: .appleSigned, signingIdentifier: "com.apple.zsh", teamIdentifier: "APPLE", isHardenedRuntime: true, summary: "Apple Signed Platform Binary"),
                sha256: "7c31b2089e41d5fa0291bc47823a9e60f4123c89de76543210fedcba98765432",
                riskLevel: .trusted,
                riskReasons: []
            ),
        ]

        // Open the embedded Host Security AI Copilot drawer in Host Security (⌘8) on Persistence!
        store.hostSecurityAI.availability = .available
        store.hostSecurityAI.isDrawerOpen = true
        store.hostSecurityAI.showcaseSubTab = .persistence
        store.hostSecurityAI.showcaseSelectedPersistenceID = "persist-review-1"
        store.hostSecurityAI.messages = [
            HostSecurityAIMessage(
                role: .user,
                content: "Explain com.dev.local-metrics-agent — why is it marked Review and is it safe?"
            ),
            HostSecurityAIMessage(
                role: .assistant,
                content: """
                • **What It Does:** User LaunchAgent (`~/Library/LaunchAgents/com.dev.local-metrics-agent.plist`) launching `/usr/local/bin/metrics-agent --daemon` at login with **`RunAtLoad` + `KeepAlive`**.
                • **Why Marked `REVIEW`:** Binary is **Ad-Hoc signed** (`TeamID=none`, Hardened Runtime off) rather than notarized with an Apple Developer ID — typical for locally compiled Go/Rust/Swift CLI daemons.
                • **NEON & Runtime Check:** **0/100 IOC hits** (no `DYLD_` injection or shell strings, clean SHA-256 `8f4e2b91c7d0…`), and **0 external network sockets**. Safe if you installed `metrics-agent` yourself; unload with `launchctl bootout gui/$UID` if unexpected.
                """,
                usedTools: ["inspect_persistence_entry", "scan_persistence_binary", "correlate_persistence_runtime"],
                actions: [
                    HostSecurityAIAction(
                        id: "show-host-scan",
                        label: "NEON Scan: local-metrics-agent",
                        detail: "Run ARM64 NEON signature & entitlement scan on /usr/local/bin/metrics-agent",
                        icon: "doc.viewfinder",
                        kind: .scanBinary(path: "/usr/local/bin/metrics-agent", label: "local-metrics-agent", pid: nil)
                    ),
                    HostSecurityAIAction(
                        id: "show-host-filter",
                        label: "Filter: Review (1)",
                        detail: "Filter Persistence table to entries marked Review",
                        icon: "magnifyingglass",
                        kind: .filterPersistence(risk: .review, scope: nil, search: "")
                    ),
                    HostSecurityAIAction(
                        id: "show-host-hardening",
                        label: "View Hardening",
                        detail: "Switch to Host Hardening posture checks",
                        icon: "checkmark.shield",
                        kind: .openSubTab(.hardening)
                    ),
                ]
            ),
        ]

        // 7. Native Apple Container Agent Sandboxes (`⌘0`) + PF Tables + Glass-Box Traffic + NEON Stage-Out Gate
        let nowEpoch = Int64(now.timeIntervalSince1970)
        store.containerRuntimeState = AppleContainerRuntimeState(
            status: .ready,
            binaryPath: "/usr/local/bin/container",
            version: "container CLI version 0.10.0 (Apple Virtualization.framework)",
            detail: "Apple Container API server is running and ready."
        )
        let sbx1 = AgentSandboxInstance(
            id: "python-reviewer",
            status: "running",
            image: "python:3.12-slim",
            cpus: 4,
            memoryBytes: 4096 * 1024 * 1024,
            ipAddress: "192.168.64.5",
            networkName: "default",
            gateway: "192.168.64.1",
            readOnlyRootFS: true,
            mounts: ["/workspace/project -> /workspace (ro)"],
            publishedPorts: ["127.0.0.1:8000->8000/tcp"],
            labels: ["com.limen.managed": "true", "com.limen.preset": "workspace-ro"],
            isLimenManaged: true,
            agentId: "code-auditor",
            sessionId: "pr-418",
            purpose: "Audit PR dependencies & run pytest in RO microVM",
            preset: "workspace-ro",
            configSHA256: "936b235eb97929240c444c4c491a06aec6709a52a6d83352d12924c949623bef",
            ttlSeconds: 1800,
            expiresAtEpoch: nowEpoch + 1680,
            memoryUsageBytes: 186 * 1024 * 1024,
            cpuUsageUsec: 4_210_000,
            networkRxBytes: 3_420_000,
            networkTxBytes: 248_000,
            numProcesses: 3
        )
        let sbx2 = AgentSandboxInstance(
            id: "untrusted-pdf-parser",
            status: "running",
            image: "alpine:latest",
            cpus: 2,
            memoryBytes: 1024 * 1024 * 1024,
            ipAddress: "192.168.64.6",
            networkName: "limen-internal",
            gateway: "192.168.64.1",
            readOnlyRootFS: true,
            mounts: [],
            publishedPorts: [],
            labels: ["com.limen.managed": "true", "com.limen.preset": "airgapped"],
            isLimenManaged: true,
            agentId: "doc-extractor",
            sessionId: "job-92",
            purpose: "Zero-mount ephemeral PDF extraction",
            preset: "airgapped",
            configSHA256: "f5499528f5665d65f4c3d79a6d031ffbe187937507a0e081f83e21602442ae7e",
            ttlSeconds: 900,
            expiresAtEpoch: nowEpoch + 620,
            memoryUsageBytes: 42 * 1024 * 1024,
            cpuUsageUsec: 810_000,
            networkRxBytes: 12_400,
            networkTxBytes: 4_100,
            numProcesses: 2
        )
        let sbx3 = AgentSandboxInstance(
            id: "node-web-preview",
            status: "stopped",
            image: "node:22-slim",
            cpus: 2,
            memoryBytes: 2048 * 1024 * 1024,
            ipAddress: nil,
            networkName: "default",
            gateway: nil,
            readOnlyRootFS: false,
            mounts: ["/workspace/ui-demo -> /workspace (rw)"],
            publishedPorts: ["127.0.0.1:5173->5173/tcp"],
            labels: ["com.limen.managed": "true", "com.limen.preset": "workspace-rw"],
            isLimenManaged: true,
            agentId: "ui-builder",
            sessionId: "s-104",
            purpose: "Isolated Vite preview server",
            preset: "workspace-rw",
            configSHA256: "a1d4af06c6e0b3d6ce0ab7effad1039f8d09cb4c390ee7be7d08c987d6f55456"
        )
        store.sandboxes = [sbx1, sbx2, sbx3]

        let pol1 = SandboxNetworkPolicy(
            sandboxName: "python-reviewer",
            vmIPAddress: "192.168.64.5",
            gatewayIP: "192.168.64.1",
            egressMode: .allowlist,
            blockPrivateLAN: true,
            allowDNS: true,
            autoQuarantineOnThreat: true,
            rules: [
                SandboxNetworkRule(id: "r1", action: .allow, direction: .egress, target: "api.github.com", resolvedIPs: ["140.82.114.6"], port: 443, proto: "tcp", note: "GitHub REST API"),
                SandboxNetworkRule(id: "r2", action: .allow, direction: .egress, target: "pypi.org", resolvedIPs: ["151.101.128.223"], port: 443, proto: "tcp", note: "PyPI wheels"),
            ]
        )
        let pol2 = SandboxNetworkPolicy(
            sandboxName: "untrusted-pdf-parser",
            vmIPAddress: "192.168.64.6",
            gatewayIP: "192.168.64.1",
            egressMode: .quarantined,
            blockPrivateLAN: true,
            allowDNS: false,
            autoQuarantineOnThreat: true,
            rules: []
        )
        store.sandboxPolicies = ["python-reviewer": pol1, "untrusted-pdf-parser": pol2]
        store.pfAppliedSandboxPolicies = store.sandboxPolicies
        store.pfKernelStatus = PFKernelAnchorStatus(
            anchor: FirewallContainmentService.pfAnchorName,
            privilegeAvailable: true,
            isAnchorPopulated: true,
            loadedRules: pol1.renderFilterRulesOnly() + pol2.renderFilterRulesOnly(),
            tables: ["limen_r_69b9181efd6c", "limen_r_84a02cd191ab"],
            detail: "Verified live kernel anchor com.apple/limen.defense (14 rules, 2 dynamic PF tables loaded)."
        )
        store.lastStageOutAudit = SandboxStageOutAuditReport(
            passed: true,
            scannedFileCount: 2,
            totalBytes: 18_432,
            scanDurationMs: 0.34,
            manifest: [
                SandboxAuditedFile(relativePath: "audit-summary.json", sizeBytes: 14_200, sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", isExecutable: false, isSymlink: false),
                SandboxAuditedFile(relativePath: "coverage.xml", sizeBytes: 4_232, sha256: "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730", isExecutable: false, isSymlink: false),
            ],
            blockedSymlinks: [],
            threatFindings: [],
            executableFiles: [],
            blockReason: nil
        )
        store.sandboxTraces = [
            SandboxTraceEvent(sandboxName: "python-reviewer", agentId: "code-auditor", sessionId: "pr-418", eventType: .specAction, summary: "Launched from declarative spec 'limen-sandbox.json' (TTL 30m)", configSHA256: sbx1.configSHA256),
            SandboxTraceEvent(sandboxName: "python-reviewer", agentId: "code-auditor", sessionId: "pr-418", eventType: .exec, summary: "Exec exit 0: pytest -q tests/", command: "container exec python-reviewer pytest -q tests/", exitCode: 0, durationMs: 642.5),
            SandboxTraceEvent(sandboxName: "python-reviewer", agentId: "code-auditor", sessionId: "pr-418", eventType: .fileCopy, summary: "Copied python-reviewer:/tmp/audit-summary.json -> ./out/audit-summary.json (2 file(s), 0.34ms NEON clean)", exitCode: 0, durationMs: 28.4),
            SandboxTraceEvent(sandboxName: "untrusted-pdf-parser", agentId: "doc-extractor", sessionId: "job-92", eventType: .autoQuarantined, summary: "Auto-quarantined VM 192.168.64.6 in PF on high-entropy DNS TXT tunneling trigger", vmIPAddress: "192.168.64.6"),
        ]

        // 8. Wireshark-Class Dissected Packet Capture (including Sandbox VM `192.168.64.5` TLS SNI + JA3 packets!)
        seedShowcasePackets(into: packetStore, now: now)

        // 9. On-Device Apple Foundation Models Assistant (`⌘7`) Showcase Conversation
        aiAssistant.availability = .available
        aiAssistant.messages = [
            AssistantMessage(
                role: .user,
                content: "Audit my running Apple Container sandboxes, Glass-Box VM traffic, and any exposed LAN ports.",
                timestamp: now.addingTimeInterval(-25)
            ),
            AssistantMessage(
                role: .assistant,
                content: """
                Here is your live local security assessment:

                • **Running Sandboxes (2 active):** `python-reviewer` (`192.168.64.5`, RO rootfs, TTL 28m left) is enforced in kernel PF (`allowlist` + Anti-SSRF LAN block + 2 PF tables). Glass-Box capture shows clean TLSv1.3 traffic to `api.github.com:443` and `registry.npmjs.org:443`.
                • **Auto-Quarantined VM:** `untrusted-pdf-parser` (`192.168.64.6`) triggered the DNS TXT entropy detector (`4.52 bits/byte`) and is **quarantined** in `com.apple/limen.defense`.
                • **Host Attack Surface:** `uvicorn` (PID 4821) is bound to wildcard `0.0.0.0:8080` (shielded on LAN via PF), and unsigned `/tmp/build-cache/sync-worker` (PID 7742) was frozen with `SIGSTOP` after periodic callbacks to `198.51.100.42:8443`.
                """,
                usedTools: ["inspect_sandboxes", "inspect_sandbox_traffic", "inspect_active_defense", "inspect_port"],
                proposedActions: [
                    ProposedDefenseAction(
                        id: "ai-allow-npm",
                        label: "Allow registry.npmjs.org in python-reviewer",
                        detail: "Learn PF allowlist rule for registry.npmjs.org:443/tcp on sandbox 'python-reviewer'.",
                        icon: "checkmark.shield",
                        kind: .allowSandboxDestination(sandboxName: "python-reviewer", target: "registry.npmjs.org", port: 443, proto: "tcp")
                    ),
                    ProposedDefenseAction(
                        id: "ai-stop-pdf",
                        label: "Stop untrusted-pdf-parser VM",
                        detail: "Gracefully stop quarantined Apple Container VM 'untrusted-pdf-parser'.",
                        icon: "stop.circle",
                        kind: .stopSandbox("untrusted-pdf-parser")
                    ),
                    ProposedDefenseAction(
                        id: "ai-scan-7742",
                        label: "Scan sync-worker IOCs",
                        detail: "Run 50 GB/s ARM64 NEON signature & entitlement scan on PID 7742.",
                        icon: "doc.viewfinder",
                        kind: .scanProcess(7742, "sync-worker")
                    ),
                ],
                timestamp: now.addingTimeInterval(-18)
            ),
        ]
    }

    private static func seedShowcasePackets(into packetStore: PacketAnalyzerStore, now: Date) {
        // Build real raw Ethernet + IPv4 + TCP TLS ClientHello (SNI: api.github.com) + DNS + HTTP frames
        // so PacketDissector produces authentic ByteSpans, ProtocolLayers, and synchronized hex/ASCII dumps!
        func buildTLSClientHelloPayload(sni: String) -> [UInt8] {
            let hostBytes = Array(sni.utf8)
            // server_name extension (0x0000)
            let sniListLen = hostBytes.count + 3
            let sniExtLen = sniListLen + 2
            var ext: [UInt8] = [
                0x00, 0x00,
                UInt8(sniExtLen >> 8), UInt8(sniExtLen & 0xFF),
                UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF),
                0x00,
                UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF),
            ] + hostBytes
            // supported_groups (0x000a) & ec_point_formats (0x000b) for realistic JA3
            ext += [0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]
            ext += [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]

            var ch: [UInt8] = [0x03, 0x03] // TLS 1.2 client_version
            ch += Array(repeating: 0x42, count: 32) // Random
            ch += [0x00] // Session ID len 0
            ch += [0x00, 0x04, 0x13, 0x01, 0x13, 0x02] // Cipher suites (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384)
            ch += [0x01, 0x00] // Compression methods
            ch += [UInt8(ext.count >> 8), UInt8(ext.count & 0xFF)] + ext

            var hs: [UInt8] = [0x01, 0x00, UInt8(ch.count >> 8), UInt8(ch.count & 0xFF)] + ch
            let recLen = hs.count
            let rec: [UInt8] = [0x16, 0x03, 0x01, UInt8(recLen >> 8), UInt8(recLen & 0xFF)]
            hs.insert(contentsOf: rec, at: 0)
            return hs
        }

        func ethIPv4TCP(src: [UInt8], dst: [UInt8], sp: UInt16, dp: UInt16, seq: UInt32, ack: UInt32, flags: UInt8, win: UInt16 = 65535, payload: [UInt8] = []) -> Data {
            var tcp: [UInt8] = [
                UInt8(sp >> 8), UInt8(sp & 0xFF), UInt8(dp >> 8), UInt8(dp & 0xFF),
                UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
                UInt8((ack >> 24) & 0xFF), UInt8((ack >> 16) & 0xFF), UInt8((ack >> 8) & 0xFF), UInt8(ack & 0xFF),
                0x50, flags, UInt8(win >> 8), UInt8(win & 0xFF), 0x00, 0x00, 0x00, 0x00,
            ]
            tcp.append(contentsOf: payload)
            let tot = UInt16(20 + tcp.count)
            var ip: [UInt8] = [
                0x45, 0x00, UInt8(tot >> 8), UInt8(tot & 0xFF),
                0x1a, 0x2b, 0x40, 0x00, 64, 6, 0x00, 0x00,
                src[0], src[1], src[2], src[3], dst[0], dst[1], dst[2], dst[3],
            ]
            ip.append(contentsOf: tcp)
            let eth: [UInt8] = [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00] + ip
            return Data(eth)
        }

        func ethIPv4UDP(src: [UInt8], dst: [UInt8], sp: UInt16, dp: UInt16, payload: [UInt8]) -> Data {
            let ulen = UInt16(8 + payload.count)
            let udp: [UInt8] = [UInt8(sp >> 8), UInt8(sp & 0xFF), UInt8(dp >> 8), UInt8(dp & 0xFF), UInt8(ulen >> 8), UInt8(ulen & 0xFF), 0x00, 0x00] + payload
            let tot = UInt16(20 + udp.count)
            let ip: [UInt8] = [0x45, 0x00, UInt8(tot >> 8), UInt8(tot & 0xFF), 0x00, 0x10, 0x40, 0x00, 64, 17, 0x00, 0x00] + src + dst + udp
            return Data([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00] + ip)
        }

        let vmIP: [UInt8] = [192, 168, 64, 5]
        let ghIP: [UInt8] = [140, 82, 114, 6]
        let pypiIP: [UInt8] = [151, 101, 128, 223]
        let npmIP: [UInt8] = [104, 16, 29, 34]
        let dnsIP: [UInt8] = [1, 1, 1, 1]

        let dnsQuery: [UInt8] = [
            0x4f, 0x12, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, 0x61, 0x70, 0x69, 0x06, 0x67, 0x69, 0x74, 0x68, 0x75, 0x62, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ]
        let httpReq = Array("GET /simple/requests/ HTTP/1.1\r\nHost: pypi.org\r\nUser-Agent: pip/24.3 (AppleContainer)\r\nAccept: application/vnd.pypi.simple.v1+json\r\n\r\n".utf8)
        let httpResp = Array("HTTP/1.1 200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json\r\nContent-Length: 27\r\n\r\n{\"name\":\"requests\",\"ok\":1}".utf8)

        let rawFrames: [(Double, Data, String?)] = [
            (0.000, ethIPv4TCP(src: vmIP, dst: ghIP, sp: 52410, dp: 443, seq: 1001, ack: 5001, flags: 0x18, payload: buildTLSClientHelloPayload(sni: "api.github.com")), "python3 (sbx)"),
            (0.008, ethIPv4UDP(src: vmIP, dst: dnsIP, sp: 55102, dp: 53, payload: dnsQuery), "python3 (sbx)"),
            (0.021, ethIPv4TCP(src: vmIP, dst: pypiIP, sp: 52418, dp: 443, seq: 2001, ack: 9001, flags: 0x18, payload: buildTLSClientHelloPayload(sni: "pypi.org")), "pip (sbx)"),
            (0.037, ethIPv4TCP(src: vmIP, dst: npmIP, sp: 52440, dp: 443, seq: 3001, ack: 7001, flags: 0x18, payload: buildTLSClientHelloPayload(sni: "registry.npmjs.org")), "node (sbx)"),
            (0.055, ethIPv4TCP(src: vmIP, dst: pypiIP, sp: 52500, dp: 80, seq: 4001, ack: 8001, flags: 0x18, payload: httpReq), "pip (sbx)"),
            (0.084, ethIPv4TCP(src: pypiIP, dst: vmIP, sp: 80, dp: 52500, seq: 8001, ack: 4001 + UInt32(httpReq.count), flags: 0x18, payload: httpResp), "pip (sbx)"),
            (0.112, ethIPv4TCP(src: ghIP, dst: vmIP, sp: 443, dp: 52410, seq: 5001, ack: 1200, flags: 0x10, win: 0), "python3 (sbx)"),
            (0.145, ethIPv4TCP(src: ghIP, dst: vmIP, sp: 443, dp: 52410, seq: 5001, ack: 1200, flags: 0x04), "python3 (sbx)"),
        ]

        let rawPackets = rawFrames.enumerated().map { idx, f in
            RawCapturedPacket(
                number: idx + 1,
                timestamp: now.addingTimeInterval(f.0),
                relativeSeconds: f.0,
                linkType: DataLinkType.ethernet.rawValue,
                wireLength: f.1.count,
                bytes: f.1,
                processName: f.2
            )
        }

        let dissected = PacketParallelEngine.dissectBatch(rawPackets)
        packetStore.packetFileName = "bridge100-sandbox-glassbox.pcap"
        packetStore.allPackets = dissected
        packetStore.filteredPackets = dissected
        packetStore.packetStats = PacketStatisticsEngine.analyze(packets: dissected)
        packetStore.expertReport = PacketExpertAnalyzer.analyze(packets: dissected)
        packetStore.streams = StreamReassembler.listStreams(packets: dissected)
        packetStore.packetThreats = NetworkThreatAnalyzer.analyzePackets(dissected)
        packetStore.packetLoadSummary = "\(dissected.count) packets dissected across 6 P-cores in 0.14 ms"

        // Open the embedded Packet AI Copilot drawer in Packet Analyzer (⌘6) with a realistic packet Q&A!
        packetStore.packetAI.availability = .available
        packetStore.packetAI.isDrawerOpen = true
        packetStore.packetAI.messages = [
            PacketAIMessage(
                role: .user,
                content: "What domains and TLS handshakes are in this capture, and why did the GitHub connection stall?"
            ),
            PacketAIMessage(
                role: .assistant,
                content: """
                • **TLS SNIs (3 ClientHellos):** `api.github.com:443` (#1), `pypi.org:443` (#3), and `registry.npmjs.org:443` (#4) from sandbox VM `192.168.64.5` — zero IOC hits.
                • **Plaintext HTTP (#5–#6):** `pip` requested `GET /simple/requests/` on `pypi.org:80` (`200 OK`, 27 B JSON).
                • **GitHub Stall & Reset (#7–#8):** `140.82.114.6:443` advertised a **TCP Zero Window (`win=0`)** in Frame #7 followed by a **TCP `RST`** in Frame #8.
                """,
                usedTools: ["extract_field_values", "analyze_packet_threats", "inspect_packet_detail"],
                actions: [
                    PacketAIAction(
                        id: "show-filter-tls",
                        label: "Filter: tls",
                        detail: "Filter table to TLS handshake packets",
                        icon: "line.3.horizontal.decrease.circle",
                        kind: .applyDisplayFilter("tls")
                    ),
                    PacketAIAction(
                        id: "show-pkt-7",
                        label: "Frame #7",
                        detail: "Jump to TCP Zero-Window packet #7",
                        icon: "exclamationmark.triangle",
                        kind: .selectPacket(7)
                    ),
                    PacketAIAction(
                        id: "show-stream-3",
                        label: "Stream #3",
                        detail: "Open reassembled HTTP stream #3",
                        icon: "arrow.left.arrow.right",
                        kind: .openStream(3)
                    ),
                ]
            ),
        ]
    }
}
