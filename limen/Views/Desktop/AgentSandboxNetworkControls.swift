//
//  AgentSandboxNetworkControls.swift
//  limen
//
//  Interactive per-sandbox PF firewall rule editor, published port helper, and
//  Apple Container `vmnet` network manager views for Agent Sandboxes (⌘0).
//

import AppKit
import SwiftUI

// MARK: - Live Per-Sandbox Firewall Policy Editor (Inside Fleet Inspector)

struct SandboxNetworkPolicyEditorCard: View {
    @ObservedObject var store: LimenDesktopStore
    let sandbox: AgentSandboxInstance
    @Binding var actionFeedback: String?

    @State private var draftMode: SandboxEgressMode = .unrestricted
    @State private var draftBlockLAN: Bool = false
    @State private var draftAllowDNS: Bool = true
    @State private var draftAutoQuarantine: Bool = false
    @State private var draftRules: [SandboxNetworkRule] = []
    @State private var showPFPreview: Bool = false

    // New rule builder fields
    @State private var newAction: SandboxRuleAction = .allow
    @State private var newDirection: SandboxRuleDirection = .egress
    @State private var newTarget: String = ""
    @State private var newPortText: String = ""
    @State private var newProto: String = "tcp"
    @State private var newNote: String = ""
    @State private var ruleError: String?

    private var currentPolicy: SandboxNetworkPolicy {
        SandboxNetworkPolicy(
            sandboxName: sandbox.id,
            vmIPAddress: sandbox.ipAddress,
            gatewayIP: sandbox.gateway,
            egressMode: draftMode,
            blockPrivateLAN: draftBlockLAN,
            allowDNS: draftAllowDNS,
            autoQuarantineOnThreat: draftAutoQuarantine,
            rules: draftRules
        )
    }

    private var compiledPFLines: [String] {
        currentPolicy.renderPFRules(
            overrideVMIP: sandbox.ipAddress ?? "192.168.64.2",
            overrideGateway: sandbox.gateway ?? "192.168.64.1"
        )
    }

    private var enforcementBadge: (text: String, color: Color) {
        let saved = store.sandboxPolicies[sandbox.id]
        let applied = store.pfAppliedSandboxPolicies[sandbox.id]
        if let saved {
            if !policiesMatch(currentPolicy, saved) {
                return ("UNSAVED CHANGES", .orange)
            }
            if let applied, policiesMatch(saved, applied) {
                return ("ENFORCED IN PF", .green)
            }
            return saved.hasActiveRestrictions ? ("SAVED • NOT APPLIED", .yellow) : ("NO PF RULES", .secondary)
        } else {
            return currentPolicy.hasActiveRestrictions ? ("UNSAVED DRAFT", .orange) : ("NO PF RULES", .secondary)
        }
    }

    private func policiesMatch(_ a: SandboxNetworkPolicy, _ b: SandboxNetworkPolicy) -> Bool {
        a.egressMode == b.egressMode
            && a.blockPrivateLAN == b.blockPrivateLAN
            && a.allowDNS == b.allowDNS
            && a.autoQuarantineOnThreat == b.autoQuarantineOnThreat
            && a.rules == b.rules
    }

    var body: some View {
        SectionCard(
            title: "Network Firewall Rules (PF)",
            subtitle: sandbox.ipAddress.map { "Enforced in \(FirewallContainmentService.pfAnchorName) for VM \($0)" }
                ?? "Policy will compile once this sandbox receives a vmnet IP"
        ) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Picker("Egress Mode", selection: $draftMode) {
                        ForEach(SandboxEgressMode.allCases) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()

                    StatusPill(text: enforcementBadge.text, color: enforcementBadge.color)
                }

                Text(draftMode.summary)
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                if draftMode != .quarantined {
                    HStack(spacing: 16) {
                        Toggle("Block Private LAN (Anti-SSRF)", isOn: $draftBlockLAN)
                        Toggle("Allow DNS (:53)", isOn: $draftAllowDNS)
                        Toggle("Auto-Quarantine on Threat", isOn: $draftAutoQuarantine)
                    }
                    .controlSize(.small)

                    // Quick rule templates
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Quick Templates")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                ForEach(SandboxNetworkRuleTemplate.builtIn) { tmpl in
                                    Button {
                                        applyTemplate(tmpl)
                                    } label: {
                                        Label(tmpl.title, systemImage: "plus.circle")
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .help(tmpl.subtitle)
                                }
                            }
                        }
                    }

                    Divider()

                    // Inline add-rule row
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Add Allow / Block Rule")
                            .font(.caption2)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 6) {
                            Picker("", selection: $newAction) {
                                ForEach(SandboxRuleAction.allCases) { act in
                                    Text(act.title).tag(act)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 74)

                            Picker("", selection: $newDirection) {
                                ForEach(SandboxRuleDirection.allCases) { dir in
                                    Text(dir.title).tag(dir)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 92)

                            TextField("Domain, IP, CIDR, or any", text: $newTarget)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.caption, design: .monospaced))
                                .onSubmit { addCustomRule() }

                            TextField("Port", text: $newPortText)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 58)
                                .font(.system(.caption, design: .monospaced))
                                .onSubmit { addCustomRule() }

                            Picker("", selection: $newProto) {
                                Text("tcp").tag("tcp")
                                Text("udp").tag("udp")
                                Text("any").tag("any")
                            }
                            .labelsHidden()
                            .frame(width: 60)

                            TextField("Note (opt)", text: $newNote)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 96)
                                .font(.caption)
                                .onSubmit { addCustomRule() }

                            Button {
                                addCustomRule()
                            } label: {
                                Label("Add", systemImage: "plus")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        if let ruleError {
                            Text(ruleError).font(.caption2).foregroundStyle(.red)
                        }
                    }

                    // Active rules list
                    if !draftRules.isEmpty {
                        VStack(alignment: .leading, spacing: 5) {
                            ForEach(draftRules) { rule in
                                HStack(spacing: 8) {
                                    StatusPill(
                                        text: rule.action.rawValue.uppercased(),
                                        color: rule.action == .allow ? .green : .red
                                    )
                                    StatusPill(text: rule.direction.title.uppercased(), color: .secondary)
                                    Text(rule.displayTarget)
                                        .font(.system(.caption, design: .monospaced))
                                        .textSelection(.enabled)
                                    if !rule.resolvedIPs.isEmpty {
                                        Text("→ \(rule.resolvedIPs.prefix(2).joined(separator: ", "))")
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    if !rule.note.isEmpty {
                                        Text(rule.note)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Button {
                                        draftRules.removeAll { $0.id == rule.id }
                                    } label: {
                                        Image(systemName: "trash").foregroundStyle(.red)
                                    }
                                    .buttonStyle(.borderless)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                    }
                }

                // Collapsible PF rules preview
                DisclosureGroup("Compiled PF Preview (\(compiledPFLines.count) lines)", isExpanded: $showPFPreview) {
                    Text(compiledPFLines.isEmpty
                         ? "# No active PF restrictions for this sandbox."
                         : compiledPFLines.joined(separator: "\n"))
                        .font(.system(size: 10.5, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
                }
                .font(.caption)

                HStack(spacing: 8) {
                    Button {
                        Task {
                            actionFeedback = await store.saveSandboxNetworkPolicy(currentPolicy, applyPF: false)
                        }
                    } label: {
                        Label("Save Policy", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(store.isPerformingSandboxAction)

                    Button {
                        Task {
                            actionFeedback = await store.saveSandboxNetworkPolicy(currentPolicy, applyPF: true)
                        }
                    } label: {
                        Label("Apply PF Rules", systemImage: "flame.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(draftMode == .quarantined ? .red : .accentColor)
                    .controlSize(.small)
                    .disabled(sandbox.ipAddress == nil || store.isPerformingSandboxAction || store.isApplyingFirewall)

                    Spacer()

                    if store.sandboxPolicies[sandbox.id] != nil || currentPolicy.hasActiveRestrictions {
                        Button("Clear Rules", role: .destructive) {
                            draftMode = .unrestricted
                            draftBlockLAN = false
                            draftAllowDNS = true
                            draftRules = []
                            store.clearSandboxNetworkPolicy(sandboxName: sandbox.id, applyPF: sandbox.ipAddress != nil)
                            actionFeedback = "Cleared network policy for '\(sandbox.id)'."
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
        }
        .onAppear { loadPolicyFromStore() }
        .onChange(of: sandbox.id) { _, _ in loadPolicyFromStore() }
        .onChange(of: store.sandboxPolicies[sandbox.id]) { _, _ in loadPolicyFromStore() }
    }

    private func loadPolicyFromStore() {
        if let saved = store.sandboxPolicies[sandbox.id] {
            draftMode = saved.egressMode
            draftBlockLAN = saved.blockPrivateLAN
            draftAllowDNS = saved.allowDNS
            draftAutoQuarantine = saved.autoQuarantineOnThreat
            draftRules = saved.rules
        } else {
            draftMode = .unrestricted
            draftBlockLAN = false
            draftAllowDNS = true
            draftAutoQuarantine = false
            draftRules = []
        }
        ruleError = nil
    }

    private func applyTemplate(_ tmpl: SandboxNetworkRuleTemplate) {
        for r in tmpl.rules {
            let duplicate = draftRules.contains {
                $0.action == r.action && $0.direction == r.direction
                    && $0.target.lowercased() == r.target.lowercased()
                    && $0.port == r.port && $0.proto.lowercased() == r.proto.lowercased()
            }
            if !duplicate {
                var copy = r
                copy.id = String(UUID().uuidString.prefix(8)).lowercased()
                draftRules.append(copy)
            }
        }
    }

    private func addCustomRule() {
        ruleError = nil
        let targetText = newTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveTarget = targetText.isEmpty ? "any" : targetText

        var portValue: UInt16? = nil
        let trimmedPort = newPortText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedPort.isEmpty {
            guard let p = UInt16(trimmedPort), p > 0 else {
                ruleError = "Port must be between 1 and 65535."
                return
            }
            portValue = p
        }

        let candidate = SandboxNetworkRule(
            action: newAction,
            direction: newDirection,
            target: effectiveTarget,
            port: portValue,
            proto: newProto,
            note: newNote.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        if case .failure(let err) = SandboxNetworkPolicy.validateRule(candidate) {
            ruleError = err.localizedDescription
            return
        }
        draftRules.append(candidate)
        newTarget = ""
        newPortText = ""
        newNote = ""
    }
}

// MARK: - Initial PF Policy Builder (Inside Create Sandbox)

struct SandboxInitialPolicyEditor: View {
    @Binding var egressMode: SandboxEgressMode
    @Binding var blockPrivateLAN: Bool
    @Binding var rules: [SandboxNetworkRule]
    @Binding var applyOnLaunch: Bool

    @State private var newAction: SandboxRuleAction = .allow
    @State private var newDirection: SandboxRuleDirection = .egress
    @State private var newTarget: String = ""
    @State private var newPortText: String = ""
    @State private var newProto: String = "tcp"
    @State private var ruleError: String?

    private var hasRestrictions: Bool {
        egressMode != .unrestricted || blockPrivateLAN || !rules.isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Picker("", selection: $egressMode) {
                    Text("Open + Rules").tag(SandboxEgressMode.unrestricted)
                    Text("HTTPS-Only").tag(SandboxEgressMode.httpsOnly)
                    Text("Allowlist Only").tag(SandboxEgressMode.allowlist)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 300)

                Toggle("Block Private LAN (Anti-SSRF)", isOn: $blockPrivateLAN)
                    .controlSize(.small)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(SandboxNetworkRuleTemplate.builtIn) { tmpl in
                        Button("+ \(tmpl.title)") {
                            for r in tmpl.rules {
                                if !rules.contains(where: {
                                    $0.action == r.action && $0.direction == r.direction
                                        && $0.target.lowercased() == r.target.lowercased()
                                        && $0.port == r.port && $0.proto.lowercased() == r.proto.lowercased()
                                }) {
                                    var copy = r
                                    copy.id = String(UUID().uuidString.prefix(8)).lowercased()
                                    rules.append(copy)
                                }
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .help(tmpl.subtitle)
                    }
                }
            }

            HStack(spacing: 6) {
                Picker("", selection: $newAction) {
                    ForEach(SandboxRuleAction.allCases) { act in
                        Text(act.title).tag(act)
                    }
                }
                .labelsHidden()
                .frame(width: 72)

                Picker("", selection: $newDirection) {
                    ForEach(SandboxRuleDirection.allCases) { dir in
                        Text(dir.title).tag(dir)
                    }
                }
                .labelsHidden()
                .frame(width: 90)

                TextField("Domain, IP, CIDR, or any", text: $newTarget)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                    .onSubmit { addRule() }

                TextField("Port", text: $newPortText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 58)
                    .font(.system(.caption, design: .monospaced))
                    .onSubmit { addRule() }

                Picker("", selection: $newProto) {
                    Text("tcp").tag("tcp")
                    Text("udp").tag("udp")
                    Text("any").tag("any")
                }
                .labelsHidden()
                .frame(width: 60)

                Button {
                    addRule()
                } label: {
                    Label("Add", systemImage: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if let ruleError {
                Text(ruleError).font(.caption2).foregroundStyle(.red)
            }

            if !rules.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(rules) { rule in
                        HStack(spacing: 6) {
                            StatusPill(
                                text: rule.action.rawValue.uppercased(),
                                color: rule.action == .allow ? .green : .red
                            )
                            StatusPill(text: rule.direction.title.uppercased(), color: .secondary)
                            Text(rule.displayTarget)
                                .font(.system(.caption, design: .monospaced))
                            if !rule.note.isEmpty {
                                Text(rule.note).font(.caption2).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button {
                                rules.removeAll { $0.id == rule.id }
                            } label: {
                                Image(systemName: "trash").foregroundStyle(.red)
                            }
                            .buttonStyle(.borderless)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 6))
                    }
                }
            }

            if hasRestrictions {
                Toggle("Apply PF firewall rules automatically after launch (prompts sudo if needed)", isOn: $applyOnLaunch)
                    .controlSize(.small)
            }
        }
    }

    private func addRule() {
        ruleError = nil
        let targetText = newTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveTarget = targetText.isEmpty ? "any" : targetText
        var portVal: UInt16? = nil
        let trimmedPort = newPortText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedPort.isEmpty {
            guard let p = UInt16(trimmedPort), p > 0 else {
                ruleError = "Port must be between 1 and 65535."
                return
            }
            portVal = p
        }
        let candidate = SandboxNetworkRule(
            action: newAction,
            direction: newDirection,
            target: effectiveTarget,
            port: portVal,
            proto: newProto
        )
        if case .failure(let err) = SandboxNetworkPolicy.validateRule(candidate) {
            ruleError = err.localizedDescription
            return
        }
        rules.append(candidate)
        newTarget = ""
        newPortText = ""
    }
}

// MARK: - Networks & Rules Sub-Tab

struct SandboxNetworksAndRulesTab: View {
    @ObservedObject var store: LimenDesktopStore
    @Binding var actionFeedback: String?
    let onSelectSandbox: (String) -> Void

    @State private var newNetName = ""
    @State private var newNetInternal = true
    @State private var newNetSubnet = ""
    @State private var showCombinedPF = false
    @State private var showKernelPF = false

    private var sortedPolicies: [SandboxNetworkPolicy] {
        Array(store.sandboxPolicies.values).sorted {
            $0.sandboxName.localizedCaseInsensitiveCompare($1.sandboxName) == .orderedAscending
        }
    }

    private var combinedPFRules: String {
        FirewallContainmentService.renderPFAnchorRules(
            rules: store.firewallRules,
            lockdownEnabled: store.isLockdownEnabled,
            sandboxPolicies: sortedPolicies
        )
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                SectionCard(
                    title: "Apple Container Virtual Networks (vmnet)",
                    subtitle: "Create isolated host-only or custom-subnet vmnet networks for agent groups"
                ) {
                    HStack(spacing: 8) {
                        TextField("Network name (e.g. agent-isolated)", text: $newNetName)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 220)
                        TextField("IPv4 Subnet (optional, e.g. 10.88.0.0/24)", text: $newNetSubnet)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.caption, design: .monospaced))
                            .frame(width: 230)
                        Toggle("Internal (No WAN)", isOn: $newNetInternal)
                            .controlSize(.small)
                        Spacer()
                        Button {
                            let name = newNetName.trimmingCharacters(in: .whitespacesAndNewlines)
                            let subnet = newNetSubnet.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task {
                                actionFeedback = await store.createContainerNetwork(
                                    name: name,
                                    internalOnly: newNetInternal,
                                    subnet: subnet.isEmpty ? nil : subnet
                                )
                                newNetName = ""
                                newNetSubnet = ""
                            }
                        } label: {
                            Label("Create Network", systemImage: "plus.circle.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(newNetName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                  || !store.containerRuntimeState.isReady
                                  || store.isPerformingSandboxAction)
                    }

                    Divider()

                    if store.containerNetworks.isEmpty {
                        Text(store.containerRuntimeState.isReady
                             ? "No virtual networks returned yet. Click Refresh or create one above."
                             : "Start the Apple Container service to list or create virtual networks.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(store.containerNetworks) { net in
                                HStack(spacing: 10) {
                                    Image(systemName: net.isInternal ? "lock.shield" : "network")
                                        .foregroundStyle(net.isInternal ? .green : .orange)
                                    Text(net.id)
                                        .font(.subheadline)
                                        .fontWeight(.semibold)
                                    StatusPill(
                                        text: net.isInternal ? "INTERNAL" : "NAT",
                                        color: net.isInternal ? .green : .orange
                                    )
                                    StatusPill(text: net.state.uppercased(), color: .secondary)
                                    if let sub = net.subnet {
                                        Text(sub)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    if let gw = net.gateway {
                                        Text("gw \(gw)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if !net.isDefault {
                                        Button(role: .destructive) {
                                            Task {
                                                actionFeedback = await store.deleteContainerNetwork(name: net.id)
                                            }
                                        } label: {
                                            Label("Delete", systemImage: "trash")
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                        .disabled(store.isPerformingSandboxAction)
                                    }
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                }

                SectionCard(
                    title: "Per-Sandbox PF Firewall Policies & Live Kernel Verification",
                    subtitle: "Enforced inside \(FirewallContainmentService.pfAnchorName) with dynamic PF tables for CDN domains"
                ) {
                    HStack(spacing: 8) {
                        if let k = store.pfKernelStatus {
                            StatusPill(
                                text: k.privilegeAvailable
                                    ? (k.isAnchorPopulated ? "KERNEL ACTIVE (\(k.loadedRules.count))" : "KERNEL EMPTY")
                                    : "KERNEL UNVERIFIED",
                                color: k.privilegeAvailable ? (k.isAnchorPopulated ? .green : .yellow) : .secondary
                            )
                        }
                        Text("\(sortedPolicies.count) sandbox policy set(s) saved")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button {
                            Task { actionFeedback = await store.refreshSandboxDynamicDNS(applyToKernel: true) }
                        } label: {
                            Label("Refresh CDN DNS", systemImage: "arrow.triangle.2.circlepath")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button {
                            Task { actionFeedback = await store.verifyKernelPFStatus() }
                        } label: {
                            Label("Verify Kernel PF", systemImage: "checkmark.shield")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button {
                            store.applyAllSandboxPoliciesToPF()
                        } label: {
                            Label("Apply All PF Rules", systemImage: "flame.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(sortedPolicies.isEmpty || store.isApplyingFirewall)
                    }

                    if let k = store.pfKernelStatus, k.privilegeAvailable && !k.loadedRules.isEmpty {
                        DisclosureGroup("Loaded Kernel Rules (\(k.loadedRules.count) rule(s), \(k.tables.count) table(s))", isExpanded: $showKernelPF) {
                            Text(k.loadedRules.joined(separator: "\n"))
                                .font(.system(size: 10.5, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                                .background(Color.green.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                        }
                        .font(.caption)
                    }

                    if sortedPolicies.isEmpty {
                        Text("No per-sandbox PF network policies configured yet. Select any sandbox in Fleet & Inspector or set an initial policy in Create Sandbox.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(sortedPolicies) { policy in
                                HStack(spacing: 8) {
                                    Text(policy.sandboxName)
                                        .font(.subheadline)
                                        .fontWeight(.semibold)
                                    StatusPill(
                                        text: policy.egressMode.title.uppercased(),
                                        color: policyColor(policy.egressMode)
                                    )
                                    if policy.blockPrivateLAN {
                                        StatusPill(text: "ANTI-SSRF", color: .purple)
                                    }
                                    if let ip = policy.vmIPAddress {
                                        Text(ip)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                    Text("\(policy.rules.count) rule(s)")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button("Inspect") {
                                        onSelectSandbox(policy.sandboxName)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    Button("Clear", role: .destructive) {
                                        store.clearSandboxNetworkPolicy(sandboxName: policy.sandboxName, applyPF: true)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }

                    DisclosureGroup("Combined PF Anchor Preview (\(FirewallContainmentService.pfAnchorName))", isExpanded: $showCombinedPF) {
                        Text(combinedPFRules)
                            .font(.system(size: 10.5, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                            .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
                    }
                    .font(.caption)
                }
            }
            .padding(16)
        }
    }

    private func policyColor(_ mode: SandboxEgressMode) -> Color {
        switch mode {
        case .unrestricted: return .blue
        case .httpsOnly: return .teal
        case .allowlist: return .orange
        case .quarantined: return .red
        }
    }
}
