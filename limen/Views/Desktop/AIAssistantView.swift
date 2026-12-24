//
//  AIAssistantView.swift
//  limen
//
//  Minimalistic on-device defensive security AI assistant powered by Apple Foundation Models.
//

import SwiftUI

struct AIAssistantView: View {
    @ObservedObject var assistant: LimenAIAssistant
    let desktopStore: LimenDesktopStore
    @ObservedObject var packetStore: PacketAnalyzerStore
    @State private var inputText = ""

    var body: some View {
        VStack(spacing: 0) {
            // Top bar
            HStack(spacing: 10) {
                StatusPill(
                    text: assistant.availability.badgeText,
                    color: assistant.availability.isAvailable ? .green : .orange
                )
                StatusPill(text: "LOCAL TELEMETRY", color: .cyan)
                if !packetStore.allPackets.isEmpty {
                    StatusPill(text: "PCAP (\(packetStore.allPackets.count) PKTS)", color: .indigo)
                }

                Spacer()

                if !assistant.messages.isEmpty {
                    Button {
                        assistant.resetConversation()
                    } label: {
                        Label("New Chat", systemImage: "square.and.pencil")
                    }
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.bar)

            Divider()

            // Main conversation area
            if !assistant.availability.isAvailable {
                ContentUnavailableView {
                    Label("Apple Foundation Models Unavailable", systemImage: "sparkles")
                } description: {
                    Text(assistant.availability.detailText)
                } actions: {
                    Button("Re-check Availability") {
                        assistant.refreshAvailability()
                    }
                    .buttonStyle(.borderedProminent)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if assistant.messages.isEmpty {
                emptyWelcomeView
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 14) {
                            ForEach(assistant.messages) { msg in
                                messageRow(msg)
                                    .id(msg.id)
                            }
                        }
                        .padding(20)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .onChange(of: assistant.messages.last?.content) { _, _ in
                        if let lastId = assistant.messages.last?.id {
                            proxy.scrollTo(lastId, anchor: .bottom)
                        }
                    }
                }
            }

            if let err = assistant.errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    Text(err).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Dismiss") { assistant.errorMessage = nil }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                .background(Color.orange.opacity(0.08))
            }

            Divider()

            // Bottom composer
            HStack(spacing: 10) {
                TextField("Ask Limen AI about your network, ports, anomalies, Wi-Fi, or capture…", text: $inputText)
                    .textFieldStyle(.roundedBorder)
                    .disabled(!assistant.availability.isAvailable || assistant.isGenerating)
                    .onSubmit {
                        submitInput()
                    }

                if assistant.isGenerating {
                    Button(role: .destructive) {
                        assistant.stopGenerating()
                    } label: {
                        Label("Stop", systemImage: "stop.fill")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                    .fixedSize()
                } else {
                    Button {
                        submitInput()
                    } label: {
                        Label("Ask", systemImage: "arrow.up.circle.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.regular)
                    .fixedSize()
                    .disabled(inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !assistant.availability.isAvailable)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(.bar)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            assistant.prewarmIfAvailable()
        }
    }

    private var emptyWelcomeView: some View {
        ScrollView {
            VStack(spacing: 20) {
                VStack(spacing: 8) {
                    Image(systemName: "sparkles")
                        .font(.system(size: 34, weight: .medium))
                        .foregroundStyle(.tint)
                    Text("Limen Security Assistant")
                        .font(.title2)
                        .fontWeight(.semibold)
                    Text(assistant.availability.detailText)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 480)
                }
                .padding(.top, 36)

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 10)], spacing: 10) {
                    ForEach(LimenAIAssistant.quickPrompts, id: \.title) { item in
                        Button {
                            assistant.send(
                                question: item.prompt,
                                desktopStore: desktopStore,
                                packetStore: packetStore
                            )
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: item.icon)
                                    .foregroundStyle(.tint)
                                    .frame(width: 20)
                                Text(item.title)
                                    .font(.callout)
                                    .fontWeight(.medium)
                                    .multilineTextAlignment(.leading)
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
                .frame(maxWidth: 740)
            }
            .padding(24)
            .frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder
    private func messageRow(_ msg: AssistantMessage) -> some View {
        HStack(alignment: .top, spacing: 10) {
            if msg.role == .user {
                Spacer(minLength: 80)
                Text(verbatim: msg.content)
                    .font(.body)
                    .textSelection(.enabled)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color.accentColor.opacity(0.16), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            } else {
                Image(systemName: "sparkles")
                    .font(.caption)
                    .foregroundStyle(.tint)
                    .padding(7)
                    .background(Color.accentColor.opacity(0.12), in: Circle())

                VStack(alignment: .leading, spacing: 4) {
                    if msg.content.isEmpty && assistant.isGenerating {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("Analyzing live telemetry on Apple Silicon…")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } else if let attributed = try? AttributedString(
                        markdown: msg.content,
                        options: AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
                    ) {
                        Text(attributed)
                            .font(.body)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(verbatim: msg.content)
                            .font(.body)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.06), lineWidth: 1)
                )

                Spacer(minLength: 40)
            }
        }
    }

    private func submitInput() {
        let q = inputText
        inputText = ""
        assistant.send(question: q, desktopStore: desktopStore, packetStore: packetStore)
    }
}
