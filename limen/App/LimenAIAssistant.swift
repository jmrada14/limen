//
//  LimenAIAssistant.swift
//  limen
//
//  Native on-device Apple Foundation Models (`FoundationModels`) defensive network security
//  assistant with live Limen telemetry grounding and streaming responses.
//

import Combine
import Foundation
import SwiftUI
#if canImport(FoundationModels)
import FoundationModels
#endif

struct AssistantMessage: Identifiable, Equatable {
    enum Role: Equatable {
        case user
        case assistant
    }

    let id: UUID
    let role: Role
    var content: String
    let timestamp: Date

    init(id: UUID = UUID(), role: Role, content: String, timestamp: Date = Date()) {
        self.id = id
        self.role = role
        self.content = content
        self.timestamp = timestamp
    }
}

enum AppleFMAvailability: Equatable {
    case available
    case unavailable(String)

    var isAvailable: Bool {
        if case .available = self { return true }
        return false
    }

    var badgeText: String {
        switch self {
        case .available: return "Apple FM • On-Device"
        case .unavailable: return "Apple FM Unavailable"
        }
    }

    var detailText: String {
        switch self {
        case .available:
            return "100% local on-device inference via Apple Foundation Models — no telemetry leaves your Mac."
        case .unavailable(let reason):
            return reason
        }
    }
}

@MainActor
final class LimenAIAssistant: ObservableObject {
    @Published var messages: [AssistantMessage] = []
    @Published var isGenerating = false
    @Published var availability: AppleFMAvailability = .unavailable("Checking Apple Foundation Models…")
    @Published var errorMessage: String?

    private var generationTask: Task<Void, Never>?
    #if canImport(FoundationModels)
    private var session: LanguageModelSession?
    #endif

    static let quickPrompts: [(title: String, icon: String, prompt: String)] = [
        ("Audit LAN-exposed ports", "lock.open.display", "Audit my currently exposed LAN listening ports. Which ones are normal macOS services vs. worth investigating or closing?"),
        ("Analyze active anomalies", "exclamationmark.triangle", "Explain my current defensive posture score and any active anomalies or risks."),
        ("Review external sockets", "network", "Review my active external established connections and flag anything unusual or worth verifying."),
        ("Assess Wi-Fi security", "wifi", "Assess my current Wi-Fi link security, signal/SNR quality, and RF channel findings."),
        ("Summarize packet capture", "waveform.and.magnifyingglass", "Summarize the loaded packet capture, highlighting any Expert Info warnings, retransmissions, RSTs, or ARP conflicts."),
    ]

    init() {
        refreshAvailability()
    }

    func refreshAvailability() {
        #if canImport(FoundationModels)
        switch SystemLanguageModel.default.availability {
        case .available:
            availability = .available
        case .unavailable(let reason):
            switch reason {
            case .deviceNotEligible:
                availability = .unavailable("This Mac does not support Apple Intelligence / Foundation Models.")
            case .appleIntelligenceNotEnabled:
                availability = .unavailable("Enable Apple Intelligence in System Settings → Apple Intelligence & Siri.")
            case .modelNotReady:
                availability = .unavailable("On-device Apple Foundation Model is still downloading or preparing.")
            @unknown default:
                availability = .unavailable("Apple Foundation Models is currently unavailable.")
            }
        }
        #else
        availability = .unavailable("FoundationModels framework is not available on this macOS version.")
        #endif
    }

    func resetConversation() {
        stopGenerating()
        messages.removeAll()
        errorMessage = nil
        #if canImport(FoundationModels)
        session = nil
        #endif
    }

    func stopGenerating() {
        generationTask?.cancel()
        generationTask = nil
        isGenerating = false
    }

    func send(
        question: String,
        desktopStore: LimenDesktopStore,
        packetStore: PacketAnalyzerStore
    ) {
        let trimmed = question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isGenerating else { return }

        refreshAvailability()
        guard availability.isAvailable else {
            errorMessage = availability.detailText
            return
        }

        errorMessage = nil
        messages.append(AssistantMessage(role: .user, content: trimmed))
        let assistantId = UUID()
        messages.append(AssistantMessage(role: .assistant, content: ""))
        isGenerating = true

        // Build a compact, live defensive security context snapshot (kept well within on-device token limits)
        let contextSnapshot = buildCompactSecurityContext(
            desktopStore: desktopStore,
            packetStore: packetStore
        )

        #if canImport(FoundationModels)
        let currentSession: LanguageModelSession
        if let existing = session {
            currentSession = existing
        } else {
            let instructions = """
            You are Limen AI, a concise, practical defensive network security analyst running locally on macOS Apple Silicon.
            You are given live telemetry snapshots from Limen (processes, listening ports, external sockets, anomalies, Wi-Fi, and optional packet captures).
            Rules:
            - Be accurate, calm, and actionable. Never fabricate PIDs, ports, IPs, or findings not present in the snapshot.
            - Prioritize concrete defensive guidance (e.g., localhost vs. LAN exposure, binary code signing trust, safe port closing).
            - Keep answers well-structured with short bullet points.
            """
            let created = LanguageModelSession(instructions: instructions)
            session = created
            currentSession = created
        }

        let prompt = """
        [LIVE LIMEN TELEMETRY]
        \(contextSnapshot)

        [USER QUESTION]
        \(trimmed)
        """

        generationTask = Task { [weak self] in
            guard let self else { return }
            do {
                let stream = currentSession.streamResponse(to: prompt)
                for try await partial in stream {
                    if Task.isCancelled { break }
                    let text = partial.content
                    if let idx = self.messages.firstIndex(where: { $0.id == assistantId }) {
                        self.messages[idx].content = text
                    }
                }
            } catch {
                if !Task.isCancelled {
                    self.errorMessage = error.localizedDescription
                    if let idx = self.messages.firstIndex(where: { $0.id == assistantId }),
                       self.messages[idx].content.isEmpty {
                        self.messages[idx].content = "Unable to complete response: \(error.localizedDescription)"
                    }
                }
            }
            self.isGenerating = false
            self.generationTask = nil
        }
        #else
        isGenerating = false
        errorMessage = availability.detailText
        #endif
    }

    // MARK: - Compact Telemetry Context Builder

    private func buildCompactSecurityContext(
        desktopStore: LimenDesktopStore,
        packetStore: PacketAnalyzerStore
    ) -> String {
        var lines: [String] = []
        lines.append("Posture Score: \(desktopStore.defensiveScore)/100 | Processes: \(desktopStore.processes.count) | Listening Ports: \(desktopStore.listeningPortCount) | External Sockets: \(desktopStore.externalConnectionCount)")
        if let stats = desktopStore.networkStats {
            lines.append("Traffic: RX \(LimenCore.formatBytesPerSecond(stats.bytesInPerSecond)), TX \(LimenCore.formatBytesPerSecond(stats.bytesOutPerSecond))")
        }

        // Active anomalies (up to 6)
        if desktopStore.activeAnomalies.isEmpty {
            lines.append("Active Anomalies: None")
        } else {
            lines.append("Active Anomalies (\(desktopStore.activeAnomalies.count)):")
            for a in desktopStore.activeAnomalies.prefix(6) {
                let target = [a.relatedPid.map { "PID \($0)" }, a.relatedPort.map { "Port :\($0)" }].compactMap { $0 }.joined(separator: ", ")
                lines.append("- [\(a.severity.rawValue)] \(a.title)\(target.isEmpty ? "" : " (\(target))"): \(a.description)")
            }
        }

        // Listening ports (prioritize LAN-exposed, up to 12)
        let listening = desktopStore.detailedPorts
            .filter { $0.state == .listening }
            .sorted { ($0.isLANExposed ? 0 : 1) < ($1.isLANExposed ? 0 : 1) }
        if !listening.isEmpty {
            lines.append("Listening Ports (top \(min(12, listening.count)) of \(listening.count)):")
            for p in listening.prefix(12) {
                let scope = p.isLANExposed ? "LAN" : "LOCAL"
                lines.append("- :\(p.number)/\(p.proto.rawValue) [\(scope), \(p.safetyLevel.label)] proc=\(p.processName ?? "unknown") pid=\(p.pid.map(String.init) ?? "-")")
            }
        }

        // External established connections (up to 10 unique remote+process)
        var seenExt = Set<String>()
        var extLines: [String] = []
        for row in desktopStore.connectionRows where row.state == .established &&
            row.remoteAddress != "127.0.0.1" && row.remoteAddress != "::1" && row.remoteAddress != "*" {
            let key = "\(row.processName ?? "-")|\(row.remoteAddress):\(row.remotePort)"
            if seenExt.insert(key).inserted {
                let host = desktopStore.resolvedHostnames[row.remoteAddress].map { " (\($0))" } ?? ""
                extLines.append("- \(row.processName ?? "unknown") (PID \(row.pid.map(String.init) ?? "-")) -> \(row.remoteAddress):\(row.remotePort)\(host)")
                if extLines.count >= 10 { break }
            }
        }
        if !extLines.isEmpty {
            lines.append("External Established Connections:")
            lines.append(contentsOf: extLines)
        }

        // Wi-Fi summary
        if let wifi = desktopStore.wifiReport, let link = wifi.currentInterface ?? wifi.allInterfaces.first {
            let chDesc = link.channel.map { "Ch \($0.number) (\($0.band.rawValue))" } ?? "-"
            lines.append("Wi-Fi: \(link.interfaceName) health=\(wifi.healthScore)/100, sec=\(link.security ?? "unknown"), RSSI=\(link.rssi.map { "\($0)dBm" } ?? "-"), SNR=\(link.snr.map { "\($0)dB" } ?? "-"), \(chDesc), nearbyAPs=\(wifi.nearbyNetworks.count)")
        }

        // Loaded packet capture summary (if any)
        if !packetStore.allPackets.isEmpty {
            let name = packetStore.packetFileName ?? "capture"
            var pktLine = "Packet Capture '\(name)': \(packetStore.allPackets.count) packets"
            if let exp = packetStore.expertReport {
                pktLine += ", Expert(err=\(exp.errorCount), warn=\(exp.warnCount), retrans=\(exp.retransmissionCount), rst=\(exp.rstCount), zeroWin=\(exp.zeroWindowCount))"
            }
            lines.append(pktLine)
            if let exp = packetStore.expertReport, !exp.items.isEmpty {
                for item in exp.items.prefix(5) {
                    lines.append("  * Frame #\(item.packetNumber) [\(item.severity.rawValue)] \(item.title): \(item.detail)")
                }
            }
        }

        return lines.joined(separator: "\n")
    }
}
