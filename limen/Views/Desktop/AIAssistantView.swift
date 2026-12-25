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
    @State private var pendingAction: ProposedDefenseAction?
    @State private var actionFeedback: String?

    var body: some View {
        VStack(spacing: 0) {
            // Top bar
            HStack(spacing: 10) {
                StatusPill(
                    text: assistant.availability.badgeText,
                    color: assistant.availability.isAvailable ? .green : .orange
                )
                StatusPill(text: "LOCAL TELEMETRY", color: .cyan)
                if assistant.availability.isAvailable {
                    StatusPill(text: "9 LIVE TOOLS", color: .purple)
                }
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

            if let feedback = actionFeedback {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                    Text(feedback).font(.caption)
                    Spacer()
                    Button("Dismiss") { actionFeedback = nil }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                .background(Color.green.opacity(0.08))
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
        .alert(
            pendingAction?.label ?? "Confirm Containment Action",
            isPresented: Binding(
                get: { pendingAction != nil },
                set: { if !$0 { pendingAction = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) { pendingAction = nil }
            Button("Execute", role: .destructive) {
                if let action = pendingAction {
                    pendingAction = nil
                    executeProposedAction(action)
                }
            }
        } message: {
            Text(pendingAction?.detail ?? "")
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

                VStack(alignment: .leading, spacing: 6) {
                    if !msg.usedTools.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 5) {
                                ForEach(msg.usedTools, id: \.self) { toolName in
                                    HStack(spacing: 4) {
                                        Image(systemName: "wrench.and.screwdriver.fill")
                                            .font(.system(size: 8))
                                        Text(verbatim: toolName)
                                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                                    }
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.purple.opacity(0.14), in: Capsule())
                                    .foregroundStyle(.purple)
                                }
                            }
                        }
                    }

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
                    if !msg.proposedActions.isEmpty {
                        VStack(alignment: .leading, spacing: 5) {
                            Text("Recommended Actions (requires approval)")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.secondary)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(msg.proposedActions) { action in
                                        Button {
                                            pendingAction = action
                                        } label: {
                                            Label(action.label, systemImage: action.icon)
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }
                            }
                        }
                        .padding(.top, 4)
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

    private func executeProposedAction(_ action: ProposedDefenseAction) {
        switch action.kind {
        case .blockIP(let ip):
            desktopStore.requestBlockIP(ip, duration: .oneHour, reason: "Approved from Limen AI playbook")
            actionFeedback = "Prepared PF block for \(ip)."
        case .shieldPort(let port, let proto):
            desktopStore.requestShieldPort(port, proto: proto, duration: .oneHour, reason: "Approved from Limen AI playbook")
            actionFeedback = "Prepared LAN shield for :\(port)/\(proto)."
        case .suspendProcess(let pid, _):
            actionFeedback = desktopStore.suspendProcess(pid: pid, reason: "Approved from Limen AI playbook")
        case .scanProcess(let pid, _):
            Task {
                if let report = await desktopStore.scanProcessBinary(pid: pid) {
                    actionFeedback = "IOC Scan complete: risk \(report.riskScore)/100 (\(report.matchedSignatures.count) signature hit(s))."
                }
            }
        case .quarantineSandbox(let sandboxName):
            if let inst = desktopStore.sandboxes.first(where: { $0.id == sandboxName }) {
                desktopStore.quarantineAgentSandbox(instance: inst)
                actionFeedback = "Prepared PF quarantine for sandbox '\(sandboxName)'."
            } else {
                actionFeedback = "Sandbox '\(sandboxName)' is no longer running."
            }
        case .stopSandbox(let sandboxName):
            Task {
                actionFeedback = await desktopStore.stopAgentSandbox(name: sandboxName)
            }
        case .allowSandboxDestination(let sandboxName, let target, let port, let proto):
            Task {
                actionFeedback = await learnSandboxRuleFromAI(
                    sandboxName: sandboxName,
                    action: .allow,
                    target: target,
                    port: port,
                    proto: proto
                )
            }
        case .blockSandboxDestination(let sandboxName, let target, let port, let proto):
            Task {
                actionFeedback = await learnSandboxRuleFromAI(
                    sandboxName: sandboxName,
                    action: .block,
                    target: target,
                    port: port,
                    proto: proto
                )
            }
        }
    }

    private func learnSandboxRuleFromAI(
        sandboxName: String,
        action: SandboxRuleAction,
        target: String,
        port: UInt16?,
        proto: String
    ) async -> String {
        let inst = desktopStore.sandboxes.first(where: { $0.id == sandboxName })
        var policy = desktopStore.sandboxPolicies[sandboxName] ?? SandboxNetworkPolicy(
            sandboxName: sandboxName,
            vmIPAddress: inst?.ipAddress,
            gatewayIP: inst?.gateway,
            egressMode: action == .allow ? .allowlist : .unrestricted,
            blockPrivateLAN: true,
            allowDNS: true
        )
        let normProto = (proto == "tcp" || proto == "udp") ? proto : "any"
        let rule = SandboxNetworkRule(
            action: action,
            direction: .egress,
            target: target,
            port: port,
            proto: normProto,
            note: "Approved from Limen AI Glass-Box playbook"
        )
        let duplicate = policy.rules.contains {
            $0.action == rule.action
                && $0.target.lowercased() == rule.target.lowercased()
                && $0.port == rule.port
                && $0.proto.lowercased() == rule.proto.lowercased()
        }
        if !duplicate {
            policy.rules.append(rule)
        }
        return await desktopStore.saveSandboxNetworkPolicy(policy, applyPF: false)
    }
}
