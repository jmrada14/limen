//
//  PacketAICopilotPane.swift
//  limen
//
//  Docked right-hand AI Copilot sidebar for Packet Analyzer (⌘6).
//  Lets analysts ask natural-language questions about the loaded capture, selected frame,
//  reassembled streams, DNS/TLS SNI/JA3 fields, or Expert/NIDS anomalies, and apply
//  filters or jump to frames/streams in 1 click.
//

import SwiftUI

struct PacketAICopilotPane: View {
    @ObservedObject var assistant: PacketAIAssistant
    @ObservedObject var packetStore: PacketAnalyzerStore
    let desktopStore: LimenDesktopStore?
    let selectedPacket: DissectedPacket?
    let selectedStreamID: Int?
    let onSelectPacket: (Int) -> Void
    let onOpenStream: (Int) -> Void

    @State private var inputText = ""
    @State private var pendingConfirmedAction: PacketAIAction?
    @State private var actionFeedback: String?

    private var contextBadgeText: String {
        if let pkt = selectedPacket {
            return "FRAME #\(pkt.number) • \(pkt.topProtocol.uppercased())"
        }
        if let sid = selectedStreamID {
            return "STREAM #\(sid)"
        }
        return "\(packetStore.allPackets.count) PKTS"
    }

    private var quickChips: [(label: String, icon: String, prompt: String)] {
        let frameNum = selectedPacket?.number ?? 1
        var items: [(String, String, String)] = [
            ("Summarize & Threats", "shield.checkered", "Summarize this packet capture and highlight any NIDS threats, IOC hits, or TCP Expert Info anomalies."),
            ("Explain #\(frameNum)", "doc.text.magnifyingglass", "Inspect and explain Frame #\(frameNum) in detail, including its L4/L7 protocol fields and purpose."),
            ("Domains & SNIs", "globe", "List all queried DNS domains and TLS SNI server names observed in this capture."),
            ("JA3 & TLS", "lock.shield", "Extract all TLS ClientHello JA3 fingerprints and SNIs, and flag any suspicious TLS handshakes."),
            ("TCP Errors & RSTs", "exclamationmark.triangle", "Find any TCP RSTs, zero-window stalls, or retransmissions and explain which endpoints are affected."),
        ]
        if let sid = selectedStreamID ?? packetStore.streams.first?.streamId {
            items.append(("Explain Stream #\(sid)", "arrow.left.arrow.right", "Follow and explain Stream #\(sid), summarizing what the client and server exchanged."))
        }
        return items
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if packetStore.allPackets.isEmpty {
                emptyCaptureState
            } else if assistant.messages.isEmpty {
                welcomePromptsView
            } else {
                conversationListView
                Divider()
                quickChipStrip
            }

            if let feedback = actionFeedback {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.caption2)
                    Text(feedback)
                        .font(.caption2)
                        .lineLimit(1)
                    Spacer()
                    Button {
                        actionFeedback = nil
                    } label: {
                        Image(systemName: "xmark").font(.system(size: 9))
                    }
                    .buttonStyle(.borderless)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 5)
                .background(Color.green.opacity(0.09))
            }

            Divider()
            composerBar
        }
        .frame(minWidth: 335, idealWidth: 380, maxWidth: 480)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            assistant.prewarmIfAvailable()
        }
        .alert(
            pendingConfirmedAction?.label ?? "Confirm Containment Action",
            isPresented: Binding(
                get: { pendingConfirmedAction != nil },
                set: { if !$0 { pendingConfirmedAction = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) { pendingConfirmedAction = nil }
            Button("Execute", role: .destructive) {
                if let act = pendingConfirmedAction {
                    pendingConfirmedAction = nil
                    performAction(act)
                }
            }
        } message: {
            Text(pendingConfirmedAction?.detail ?? "")
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(spacing: 6) {
            Image(systemName: "sparkles")
                .foregroundStyle(.tint)
                .font(.callout)
            Text("Packet AI")
                .font(.subheadline)
                .fontWeight(.semibold)

            StatusPill(
                text: assistant.availability.isAvailable ? "APPLE FM" : "LOCAL ENGINE",
                color: assistant.availability.isAvailable ? .green : .blue
            )

            if !packetStore.allPackets.isEmpty {
                StatusPill(text: contextBadgeText, color: .indigo)
            }

            Spacer()

            if !assistant.messages.isEmpty {
                Button {
                    assistant.resetConversation()
                } label: {
                    Image(systemName: "arrow.counterclockwise")
                }
                .buttonStyle(.borderless)
                .controlSize(.small)
                .help("Clear Packet AI chat")
            }

            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    assistant.isDrawerOpen = false
                }
            } label: {
                Image(systemName: "xmark")
            }
            .buttonStyle(.borderless)
            .controlSize(.small)
            .help("Hide Packet AI sidebar")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(.bar)
    }

    // MARK: - Empty / Welcome States

    private var emptyCaptureState: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "waveform.badge.magnifyingglass")
                .font(.system(size: 28))
                .foregroundStyle(.secondary)
            Text("Load or Capture Packets First")
                .font(.subheadline)
                .fontWeight(.semibold)
            Text("Open a `.pcap`/`.pcapng` file, start a live capture, or load the built-in sample trace to ask questions about packets, streams, DNS/TLS handshakes, and anomalies.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 20)
            Button("Load Sample Trace") {
                packetStore.loadSampleSecurityCapture()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var welcomePromptsView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Ask About This Capture")
                        .font(.subheadline)
                        .fontWeight(.semibold)
                    Text(assistant.availability.isAvailable
                         ? "100% on-device Apple Foundation Models with 6 live Wireshark dissection, stream, field-extraction, and NIDS tools."
                         : assistant.availability.detailText)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                VStack(spacing: 7) {
                    ForEach(quickChips, id: \.label) { chip in
                        Button {
                            sendPrompt(chip.prompt)
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: chip.icon)
                                    .foregroundStyle(.tint)
                                    .font(.caption)
                                    .frame(width: 16)
                                Text(chip.label)
                                    .font(.caption)
                                    .fontWeight(.medium)
                                Spacer()
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 9))
                                    .foregroundStyle(.tertiary)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(14)
        }
    }

    // MARK: - Message Feed & Compact Quick-Prompt Strip

    private var conversationListView: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(assistant.messages) { msg in
                        messageBubble(msg)
                            .id(msg.id)
                    }
                }
                .padding(12)
            }
            .onChange(of: assistant.messages.last?.content) { _, _ in
                if let lastId = assistant.messages.last?.id {
                    proxy.scrollTo(lastId, anchor: .bottom)
                }
            }
            .onChange(of: assistant.messages.count) { _, _ in
                if let lastId = assistant.messages.last?.id {
                    proxy.scrollTo(lastId, anchor: .bottom)
                }
            }
        }
    }

    private var quickChipStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(quickChips, id: \.label) { chip in
                    Button {
                        sendPrompt(chip.prompt)
                    } label: {
                        Label(chip.label, systemImage: chip.icon)
                            .font(.system(size: 10.5, weight: .medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(assistant.isGenerating)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
        .background(Color.primary.opacity(0.02))
    }

    @ViewBuilder
    private func messageBubble(_ msg: PacketAIMessage) -> some View {
        if msg.role == .user {
            HStack {
                Spacer(minLength: 28)
                Text(verbatim: msg.content)
                    .font(.caption)
                    .textSelection(.enabled)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(Color.accentColor.opacity(0.18), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
        } else {
            VStack(alignment: .leading, spacing: 6) {
                if !msg.usedTools.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 4) {
                            ForEach(msg.usedTools, id: \.self) { tool in
                                HStack(spacing: 3) {
                                    Image(systemName: "wrench.and.screwdriver.fill")
                                        .font(.system(size: 7.5))
                                    Text(verbatim: tool)
                                        .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                                }
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.purple.opacity(0.15), in: Capsule())
                                .foregroundStyle(.purple)
                            }
                        }
                    }
                }

                if msg.content.isEmpty && assistant.isGenerating {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.mini)
                        Text("Inspecting packets locally…")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Text(renderedMarkdown(msg.content))
                        .font(.caption)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if !msg.actions.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 5) {
                            ForEach(msg.actions) { action in
                                Button {
                                    handleActionTap(action)
                                } label: {
                                    Label(action.label, systemImage: action.icon)
                                        .font(.system(size: 10.5, weight: .medium))
                                }
                                .buttonStyle(.bordered)
                                .tint(action.requiresConfirmation ? .red : .accentColor)
                                .controlSize(.mini)
                                .help(action.detail)
                            }
                        }
                    }
                    .padding(.top, 2)
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
            )
        }
    }

    // MARK: - Composer

    private var composerBar: some View {
        HStack(spacing: 6) {
            TextField(
                selectedPacket.map { "Ask about Frame #\($0.number), streams, DNS/TLS, or filters…" }
                    ?? "Ask about packets, streams, or filters…",
                text: $inputText
            )
            .textFieldStyle(.roundedBorder)
            .font(.caption)
            .disabled(assistant.isGenerating || packetStore.allPackets.isEmpty)
            .onSubmit {
                submitComposer()
            }

            if assistant.isGenerating {
                Button(role: .destructive) {
                    assistant.stopGenerating()
                } label: {
                    Image(systemName: "stop.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Stop generating")
            } else {
                Button {
                    submitComposer()
                } label: {
                    Image(systemName: "arrow.up.circle.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || packetStore.allPackets.isEmpty)
                .help("Ask Packet AI")
            }
        }
        .padding(10)
        .background(.bar)
    }

    // MARK: - Helpers

    private func submitComposer() {
        let q = inputText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return }
        inputText = ""
        sendPrompt(q)
    }

    private func sendPrompt(_ prompt: String) {
        assistant.ask(
            question: prompt,
            packetStore: packetStore,
            desktopStore: desktopStore,
            selectedPacket: selectedPacket,
            selectedStreamID: selectedStreamID
        )
    }

    private func handleActionTap(_ action: PacketAIAction) {
        if action.requiresConfirmation {
            pendingConfirmedAction = action
        } else {
            performAction(action)
        }
    }

    private func performAction(_ action: PacketAIAction) {
        switch action.kind {
        case .applyDisplayFilter(let expr):
            packetStore.displayFilterText = expr
            packetStore.applyDisplayFilter()
            actionFeedback = "Applied filter: \(expr)"
        case .selectPacket(let num):
            onSelectPacket(num)
            actionFeedback = "Selected Frame #\(num)"
        case .openStream(let sid):
            onOpenStream(sid)
            actionFeedback = "Opened Stream #\(sid)"
        case .blockIP(let ip):
            desktopStore?.requestBlockIP(ip, duration: .oneHour, reason: "Approved from Packet Analyzer AI")
            actionFeedback = "Prepared PF block for \(ip)"
        case .quarantineSandbox(let name):
            if let inst = desktopStore?.sandboxes.first(where: { $0.id == name }) {
                desktopStore?.quarantineAgentSandbox(instance: inst)
                actionFeedback = "Prepared PF quarantine for '\(name)'"
            }
        }
    }

    private func renderedMarkdown(_ raw: String) -> AttributedString {
        if let attr = try? AttributedString(
            markdown: raw,
            options: AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        ) {
            return attr
        }
        return AttributedString(raw)
    }
}
