//
//  HostSecurityAICopilotPane.swift
//  limen
//
//  Docked right-hand AI Copilot sidebar for Host Security (⌘8).
//  Lets users ask natural-language questions about LaunchAgents, LaunchDaemons, shell startup
//  profiles, SSH keys, code signatures, risky Mach-O entitlements, macOS hardening checks,
//  and Known-Good Baseline drift, with 1-click UI filtering, NEON binary scanning, and deep links.
//

import AppKit
import SwiftUI

struct HostSecurityAICopilotPane: View {
    @ObservedObject var assistant: HostSecurityAIAssistant
    let store: LimenDesktopStore
    let activeSubTab: HostSecuritySubTab
    let selectedPersistence: PersistenceItem?
    let onSelectSubTab: (HostSecuritySubTab) -> Void
    let onSelectPersistence: (String) -> Void
    let onApplyPersistenceFilter: (PersistenceRiskLevel?, PersistenceScope?, String) -> Void

    @State private var inputText = ""
    @State private var pendingConfirmedAction: HostSecurityAIAction?
    @State private var actionFeedback: String?
    @State private var isRunningInlineScan = false

    private var contextBadgeText: String {
        switch activeSubTab {
        case .persistence:
            if let item = selectedPersistence {
                return HostSecurityAIToolBridge.shortPersistenceLabel(item.label)
            }
            return "\(store.persistenceItems.count) ENTRIES"
        case .hardening:
            if let score = store.hardeningReport?.score {
                return "SCORE \(score)/100"
            }
            return "HARDENING"
        case .baseline:
            return "\(store.baselineDrifts.count) DRIFTS"
        }
    }

    private var quickChips: [(label: String, icon: String, prompt: String)] {
        var items: [(String, String, String)] = [
            (
                "Audit Persistence Risks",
                "shippingbox.and.arrow.backward",
                "Audit my persistence entries, explain any High Risk or Review items, and tell me which ones need investigation versus safe developer/system services."
            ),
        ]

        if let sel = selectedPersistence {
            let short = HostSecurityAIToolBridge.shortPersistenceLabel(sel.label)
            items.append((
                "Explain \(short)",
                "doc.text.magnifyingglass",
                "Inspect and explain persistence entry '\(sel.label)' in detail: what it does, its code signature and Team ID, auto-run triggers, whether it is currently running, and whether it is safe."
            ))
            items.append((
                "NEON Scan \(short)",
                "doc.viewfinder",
                "Run an ARM64 NEON binary IOC signature and Mach-O entitlement scan on '\(sel.label)' and explain the risk score."
            ))
        }

        items.append(contentsOf: [
            (
                "Running Agents & Sockets",
                "network",
                "Which persistent LaunchAgents or LaunchDaemons are currently running right now, listening on ports, or holding external network connections?"
            ),
            (
                "Hardening & Fixes",
                "checkmark.shield",
                "Review my macOS Host Hardening checks and explain any warnings or failures with step-by-step remediation."
            ),
            (
                "Baseline & FIM Drift",
                "bookmark.shield",
                "Check Known-Good Baseline drift alerts and real-time kqueue File Integrity Monitor mutations across persistence paths."
            ),
        ])
        return items
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if store.hardeningReport == nil && store.persistenceItems.isEmpty && store.isAuditingHostSecurity {
                auditingStateView
            } else if assistant.messages.isEmpty {
                welcomePromptsView
            } else {
                conversationListView
                Divider()
                quickChipStrip
            }

            if let feedback = actionFeedback {
                HStack(spacing: 6) {
                    if isRunningInlineScan {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                            .font(.caption2)
                    }
                    Text(feedback)
                        .font(.caption2)
                        .lineLimit(2)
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
        .frame(minWidth: 330, idealWidth: 375, maxWidth: 470)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            assistant.prewarmIfAvailable()
        }
        .alert(
            pendingConfirmedAction?.label ?? "Confirm Host Security Action",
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
            Text("Host AI")
                .font(.subheadline)
                .fontWeight(.semibold)

            StatusPill(
                text: assistant.availability.isAvailable ? "APPLE FM" : "LOCAL ENGINE",
                color: assistant.availability.isAvailable ? .green : .blue
            )

            StatusPill(text: contextBadgeText, color: .indigo)

            Spacer()

            if !assistant.messages.isEmpty {
                Button {
                    assistant.resetConversation()
                } label: {
                    Image(systemName: "arrow.counterclockwise")
                }
                .buttonStyle(.borderless)
                .controlSize(.small)
                .help("Clear Host AI chat")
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
            .help("Hide Host AI sidebar")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(.bar)
    }

    // MARK: - States

    private var auditingStateView: some View {
        VStack(spacing: 10) {
            Spacer()
            ProgressView()
            Text("Auditing Host Hardening & Persistence…")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var welcomePromptsView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Understand Persistence & Hardening")
                        .font(.subheadline)
                        .fontWeight(.semibold)
                    Text(assistant.availability.isAvailable
                         ? "100% on-device Apple Foundation Models with 6 live tools for LaunchAgent/Daemon plists, SecCode signatures, risky entitlements, ARM64 NEON binary IOC scans, running process correlation, and macOS hardening."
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
                                    .lineLimit(1)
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
    private func messageBubble(_ msg: HostSecurityAIMessage) -> some View {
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
                        Text("Inspecting persistence & host posture locally…")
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
                selectedPersistence.map { "Ask about \(HostSecurityAIToolBridge.shortPersistenceLabel($0.label)), LaunchAgents, or hardening…" }
                    ?? "Ask about LaunchAgents, signatures, shell profiles, or hardening…",
                text: $inputText
            )
            .textFieldStyle(.roundedBorder)
            .font(.caption)
            .disabled(assistant.isGenerating)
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
                .disabled(inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .help("Ask Host AI")
            }
        }
        .padding(10)
        .background(.bar)
    }

    // MARK: - Action Execution

    private func submitComposer() {
        let q = inputText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return }
        inputText = ""
        sendPrompt(q)
    }

    private func sendPrompt(_ prompt: String) {
        assistant.ask(
            question: prompt,
            store: store,
            activeSubTab: activeSubTab,
            selectedPersistence: selectedPersistence
        )
    }

    private func handleActionTap(_ action: HostSecurityAIAction) {
        if action.requiresConfirmation {
            pendingConfirmedAction = action
        } else {
            performAction(action)
        }
    }

    private func performAction(_ action: HostSecurityAIAction) {
        switch action.kind {
        case .selectPersistence(let id):
            onSelectPersistence(id)
            if let label = store.persistenceItems.first(where: { $0.id == id })?.label {
                actionFeedback = "Selected \(HostSecurityAIToolBridge.shortPersistenceLabel(label))"
            }
        case .filterPersistence(let risk, let scope, let search):
            onApplyPersistenceFilter(risk, scope, search)
            let desc = risk?.rawValue ?? scope?.rawValue ?? (search.isEmpty ? "All" : search)
            actionFeedback = "Applied Persistence filter: \(desc)"
        case .openSubTab(let tab):
            onSelectSubTab(tab)
            actionFeedback = "Opened \(tab.rawValue) tab"
        case .scanBinary(let path, let label, let pid):
            isRunningInlineScan = true
            actionFeedback = "Scanning \(label) with ARM64 NEON…"
            Task {
                let rep = await store.scanBinaryAtPath(path, pid: pid, processName: label)
                isRunningInlineScan = false
                let sigSummary = rep.matchedSignatures.isEmpty ? "0 suspicious strings" : "\(rep.matchedSignatures.count) sig(s): \(rep.matchedSignatures.prefix(2).joined(separator: ", "))"
                actionFeedback = "\(label): Risk \(rep.riskScore)/100 • \(rep.trustInfo.status.rawValue) • \(sigSummary) (\(String(format: "%.2f", rep.scanDurationMs)) ms)"
            }
        case .revealPath(let path):
            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
            actionFeedback = "Revealed \((path as NSString).lastPathComponent) in Finder"
        case .navigateProcess(let pid):
            store.navigateToProcess(pid: pid)
        case .navigatePort(let port):
            store.navigateToPort(portNumber: port)
        case .suspendProcess(let pid, _):
            actionFeedback = store.suspendProcess(pid: pid, reason: "Suspended from Host Security AI")
        case .saveBaseline:
            store.saveCurrentAsBaseline()
            actionFeedback = "Saved Known-Good Baseline snapshot"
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
