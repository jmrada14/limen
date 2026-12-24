//
//  LimenAIAssistant.swift
//  limen
//
//  Native on-device Apple Foundation Models (`FoundationModels`) defensive network security
//  assistant with prewarming, compact live telemetry grounding, and streaming responses.
//

import Combine
import Foundation
import os
import SwiftUI
#if canImport(FoundationModels)
import FoundationModels
#endif

private let aiLogger = Logger(subsystem: "com.ks.limen", category: "AI")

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

    private static let systemInstructions = """
    You are Limen AI, a concise defensive network security assistant running locally on macOS Apple Silicon.
    You receive live telemetry snapshots from Limen (listening ports, external connections, anomalies, Wi-Fi, and optional packet captures).
    Rules:
    - Be concise, accurate, and actionable. Only reference PIDs, ports, IPs, and findings present in the snapshot.
    - Distinguish localhost-only ports from LAN-exposed ports and normal macOS services from unusual ones.
    - Keep replies under 180 words with short bullet points.
    """

    static let quickPrompts: [(title: String, icon: String, prompt: String)] = [
        ("Audit LAN-exposed ports", "lock.open.display", "Audit my LAN-exposed listening ports. Which are normal macOS services vs. worth investigating?"),
        ("Analyze active anomalies", "exclamationmark.triangle", "Explain my defensive posture score and any active anomalies or risks."),
        ("Review external sockets", "network", "Review my active external established connections and flag anything unusual."),
        ("Assess Wi-Fi security", "wifi", "Assess my Wi-Fi link security, signal/SNR quality, and RF channel findings."),
        ("Summarize packet capture", "waveform.and.magnifyingglass", "Summarize the loaded packet capture, highlighting any Expert Info warnings or anomalies."),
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

    func prewarmIfAvailable() {
        refreshAvailability()
        guard availability.isAvailable else { return }
        #if canImport(FoundationModels)
        let current = ensureSession()
        current.prewarm()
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

    #if canImport(FoundationModels)
    private func ensureSession() -> LanguageModelSession {
        if let existing = session {
            return existing
        }
        let created = LanguageModelSession(instructions: Self.systemInstructions)
        session = created
        return created
    }
    #endif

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
        messages.append(AssistantMessage(id: assistantId, role: .assistant, content: ""))
        isGenerating = true

        let contextSnapshot = buildCompactSecurityContext(
            desktopStore: desktopStore,
            packetStore: packetStore
        )

        #if canImport(FoundationModels)
        let prompt = """
        [TELEMETRY]
        \(contextSnapshot)

        [QUESTION]
        \(trimmed)
        """

        let activeSession = ensureSession()

        generationTask = Task { [weak self] in
            guard let self else { return }
            do {
                let finalText = try await self.runStreaming(session: activeSession, prompt: prompt, assistantId: assistantId)
                if finalText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !Task.isCancelled {
                    // Fallback to non-streaming respond(to:) if stream yielded empty content
                    let response = try await activeSession.respond(to: prompt)
                    self.updateMessage(id: assistantId, content: response.content)
                }
            } catch let genError as LanguageModelSession.GenerationError {
                if !Task.isCancelled {
                    switch genError {
                    case .exceededContextWindowSize:
                        // Automatically start a fresh session and retry once with the current snapshot
                        let fresh = LanguageModelSession(instructions: Self.systemInstructions)
                        self.session = fresh
                        do {
                            let retryText = try await self.runStreaming(session: fresh, prompt: prompt, assistantId: assistantId)
                            if retryText.isEmpty {
                                let resp = try await fresh.respond(to: prompt)
                                self.updateMessage(id: assistantId, content: resp.content)
                            }
                        } catch {
                            self.handleError(error, assistantId: assistantId)
                        }
                    case .guardrailViolation:
                        let msg = "Apple Foundation Models safety guardrails declined this prompt. Try rephrasing as a defensive monitoring question."
                        self.errorMessage = msg
                        self.updateMessage(id: assistantId, content: msg)
                    default:
                        self.handleError(genError, assistantId: assistantId)
                    }
                }
            } catch {
                if !Task.isCancelled {
                    self.handleError(error, assistantId: assistantId)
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

    #if canImport(FoundationModels)
    private func runStreaming(
        session: LanguageModelSession,
        prompt: String,
        assistantId: UUID
    ) async throws -> String {
        aiLogger.info("Starting streamResponse promptChars=\(prompt.count)")
        let stream = session.streamResponse(to: prompt)
        var latest = ""
        var chunks = 0
        for try await partial in stream {
            if Task.isCancelled {
                aiLogger.info("Stream cancelled after \(chunks) chunks")
                break
            }
            chunks += 1
            let text = partial.content
            if !text.isEmpty {
                latest = text
                updateMessage(id: assistantId, content: text)
            }
        }
        aiLogger.info("Stream finished chunks=\(chunks) finalChars=\(latest.count)")
        return latest
    }
    #endif

    private func updateMessage(id: UUID, content: String) {
        if let idx = messages.firstIndex(where: { $0.id == id }) {
            messages[idx].content = content
        }
    }

    private func handleError(_ error: Error, assistantId: UUID) {
        errorMessage = error.localizedDescription
        if let idx = messages.firstIndex(where: { $0.id == assistantId }),
           messages[idx].content.isEmpty {
            messages[idx].content = "Unable to generate response: \(error.localizedDescription)"
        }
    }

    // MARK: - Compact Telemetry Context Builder (Fast Prefill)

    private func buildCompactSecurityContext(
        desktopStore: LimenDesktopStore,
        packetStore: PacketAnalyzerStore
    ) -> String {
        var lines: [String] = []
        lines.append("Score: \(desktopStore.defensiveScore)/100 | Procs: \(desktopStore.processes.count) | Listening: \(desktopStore.listeningPortCount) | External: \(desktopStore.externalConnectionCount)")
        if let stats = desktopStore.networkStats {
            lines.append("Traffic: RX \(LimenCore.formatBytesPerSecond(stats.bytesInPerSecond)), TX \(LimenCore.formatBytesPerSecond(stats.bytesOutPerSecond))")
        }

        if desktopStore.activeAnomalies.isEmpty {
            lines.append("Anomalies: None")
        } else {
            lines.append("Anomalies (\(desktopStore.activeAnomalies.count)):")
            for a in desktopStore.activeAnomalies.prefix(5) {
                let target = [a.relatedPid.map { "PID \($0)" }, a.relatedPort.map { ":\($0)" }].compactMap { $0 }.joined(separator: " ")
                lines.append("- [\(a.severity.rawValue)] \(a.title)\(target.isEmpty ? "" : " (\(target))")")
            }
        }

        // Prioritize LAN-exposed listening ports (compact cap of 8 for fast on-device inference)
        let listening = desktopStore.detailedPorts
            .filter { $0.state == .listening }
            .sorted { ($0.isLANExposed ? 0 : 1) < ($1.isLANExposed ? 0 : 1) }
        if !listening.isEmpty {
            lines.append("Listening Ports (top \(min(8, listening.count)) of \(listening.count)):")
            for p in listening.prefix(8) {
                let scope = p.isLANExposed ? "LAN" : "LOCAL"
                lines.append("- :\(p.number)/\(p.proto.rawValue) [\(scope),\(p.safetyLevel.label)] \(p.processName ?? "unknown") (PID \(p.pid.map(String.init) ?? "-"))")
            }
        }

        // Top 6 unique external established connections
        var seenExt = Set<String>()
        var extLines: [String] = []
        for row in desktopStore.connectionRows where row.state == .established &&
            row.remoteAddress != "127.0.0.1" && row.remoteAddress != "::1" && row.remoteAddress != "*" {
            let key = "\(row.processName ?? "-")|\(row.remoteAddress):\(row.remotePort)"
            if seenExt.insert(key).inserted {
                let host = desktopStore.resolvedHostnames[row.remoteAddress].map { " (\($0))" } ?? ""
                extLines.append("- \(row.processName ?? "unknown") -> \(row.remoteAddress):\(row.remotePort)\(host)")
                if extLines.count >= 6 { break }
            }
        }
        if !extLines.isEmpty {
            lines.append("External Connections:")
            lines.append(contentsOf: extLines)
        }

        if let wifi = desktopStore.wifiReport, let link = wifi.currentInterface ?? wifi.allInterfaces.first {
            let chDesc = link.channel.map { "Ch \($0.number) (\($0.band.rawValue))" } ?? "-"
            lines.append("Wi-Fi: \(link.interfaceName) health=\(wifi.healthScore)/100, sec=\(link.security ?? "unknown"), RSSI=\(link.rssi.map { "\($0)dBm" } ?? "-"), SNR=\(link.snr.map { "\($0)dB" } ?? "-"), \(chDesc), nearby=\(wifi.nearbyNetworks.count)")
        }

        if !packetStore.allPackets.isEmpty {
            let name = packetStore.packetFileName ?? "capture"
            var pktLine = "PCAP '\(name)': \(packetStore.allPackets.count) pkts"
            if let exp = packetStore.expertReport {
                pktLine += " (err=\(exp.errorCount), warn=\(exp.warnCount), retrans=\(exp.retransmissionCount), rst=\(exp.rstCount), zeroWin=\(exp.zeroWindowCount))"
            }
            lines.append(pktLine)
            if let exp = packetStore.expertReport, !exp.items.isEmpty {
                for item in exp.items.prefix(4) {
                    lines.append("  * #\(item.packetNumber) [\(item.severity.rawValue)] \(item.title)")
                }
            }
        }

        return lines.joined(separator: "\n")
    }
}
