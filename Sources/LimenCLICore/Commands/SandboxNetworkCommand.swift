//
//  SandboxNetworkCommand.swift
//  LimenCLICore
//
//  `limen sandbox network` (alias `net`) and `limen sandbox net-policy`
//  (aliases `fw`, `rules`, `firewall`) for managing Apple Container virtual
//  networks (`vmnet`) and per-sandbox kernel PF egress/ingress rules.
//

import ArgumentParser
import Foundation
import LimenCore

// MARK: - `limen sandbox network`

public struct SandboxNetworkCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "network",
        abstract: "List, create, or delete Apple Container virtual networks (vmnet).",
        discussion: """
        EXAMPLES:
          limen sandbox network list --json
          limen sandbox network create agent-isolated --internal --subnet 10.88.0.0/24 --json
          limen sandbox network delete agent-isolated -y --json
        """,
        subcommands: [
            SandboxNetworkListCommand.self,
            SandboxNetworkCreateCommand.self,
            SandboxNetworkDeleteCommand.self,
        ],
        defaultSubcommand: SandboxNetworkListCommand.self,
        aliases: ["net"]
    )

    public init() {}
}

public struct SandboxNetworkListCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "List Apple Container virtual networks.",
        aliases: ["ls"]
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        switch AppleContainerService.listNetworks() {
        case .success(let networks):
            if json {
                try JSONOutput.printJSON(networks)
                return
            }
            guard !networks.isEmpty else {
                print(style.dim("No container networks found."))
                return
            }
            let columns = [
                TableColumn("NAME", minWidth: 14),
                TableColumn("MODE", minWidth: 10),
                TableColumn("STATE", minWidth: 8),
                TableColumn("SUBNET", minWidth: 16),
                TableColumn("GATEWAY", minWidth: 14),
            ]
            let rows = networks.map { n in
                [
                    n.id,
                    n.isInternal ? style.green("INTERNAL") : style.yellow("NAT"),
                    n.state,
                    n.subnet ?? "-",
                    n.gateway ?? "-",
                ]
            }
            print(TableFormatter.render(columns: columns, rows: rows, style: style))
        case .failure(let err):
            if json {
                try SandboxCLIHelpers.printErrorJSON(err.localizedDescription)
            } else {
                fputs("Error: \(err.localizedDescription)\n", stderr)
            }
            throw ExitCode.failure
        }
    }
}

public struct SandboxNetworkCreateCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "create",
        abstract: "Create a custom Apple Container virtual network (internal host-only or NAT)."
    )

    @Argument(help: "Network name.")
    var name: String

    @Flag(name: .long, help: "Create an internal host-only network with no external WAN routing.")
    var `internal`: Bool = false

    @Option(name: .long, help: "Optional IPv4 CIDR subnet (e.g. 10.88.0.0/24).")
    var subnet: String?

    @Option(name: .long, help: "Optional IPv6 CIDR prefix.")
    var subnetV6: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let res = AppleContainerService.createNetwork(
            name: name,
            internalOnly: `internal`,
            subnet: subnet,
            subnetV6: subnetV6
        )
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

public struct SandboxNetworkDeleteCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "delete",
        abstract: "Delete a custom Apple Container virtual network.",
        aliases: ["rm"]
    )

    @Argument(help: "Network name to delete.")
    var name: String

    @Flag(name: [.short, .long], help: "Skip interactive confirmation prompt.")
    var yes: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        if !yes {
            guard isatty(STDIN_FILENO) != 0 else {
                let msg = "Refusing to delete network '\(name)' in non-TTY mode without -y/--yes."
                if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
                throw ExitCode.failure
            }
            fputs("Delete container network '\(name)'? [y/N]: ", stdout)
            fflush(stdout)
            let answer = readLine()?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            guard answer == "y" || answer == "yes" else {
                print("Cancelled.")
                return
            }
        }
        let res = AppleContainerService.deleteNetwork(name: name)
        try SandboxCLIHelpers.emitActionResult(res, json: json)
    }
}

// MARK: - `limen sandbox net-policy`

public enum SandboxEgressModeArg: String, ExpressibleByArgument, CaseIterable {
    case unrestricted
    case httpsOnly = "https-only"
    case allowlist
    case quarantined

    public var modelValue: SandboxEgressMode {
        switch self {
        case .unrestricted: return .unrestricted
        case .httpsOnly: return .httpsOnly
        case .allowlist: return .allowlist
        case .quarantined: return .quarantined
        }
    }
}

public enum SandboxRuleActionArg: String, ExpressibleByArgument, CaseIterable {
    case allow
    case block

    public var modelValue: SandboxRuleAction {
        switch self {
        case .allow: return .allow
        case .block: return .block
        }
    }
}

public enum SandboxRuleDirectionArg: String, ExpressibleByArgument, CaseIterable {
    case egress
    case ingress
    case both

    public var modelValue: SandboxRuleDirection {
        switch self {
        case .egress: return .egress
        case .ingress: return .ingress
        case .both: return .both
        }
    }
}

public struct SandboxNetPolicyCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "net-policy",
        abstract: "Manage per-sandbox PF firewall rules (egress modes, Anti-SSRF LAN blocking, domain/IP/port allow & block lists).",
        discussion: """
        EXAMPLES:
          limen sandbox net-policy show --json
          limen sandbox net-policy set agent-sbx-1 --mode https-only --block-lan --dry-run --json
          limen sandbox net-policy set agent-sbx-1 --mode allowlist --block-lan --allow api.github.com:443 --allow pypi.org:443 --dry-run
          limen sandbox net-policy add agent-sbx-1 --action block --direction egress --target any --port 22 --proto tcp --dry-run
          limen sandbox net-policy remove agent-sbx-1 <rule-id> --dry-run
          limen sandbox net-policy clear agent-sbx-1 --dry-run
        """,
        subcommands: [
            SandboxNetPolicyShowCommand.self,
            SandboxNetPolicyVerifyCommand.self,
            SandboxNetPolicyRefreshDNSCommand.self,
            SandboxNetPolicySetCommand.self,
            SandboxNetPolicyAddCommand.self,
            SandboxNetPolicyRemoveCommand.self,
            SandboxNetPolicyClearCommand.self,
        ],
        defaultSubcommand: SandboxNetPolicyShowCommand.self,
        aliases: ["fw", "rules", "firewall"]
    )

    public init() {}
}

public struct SandboxNetPolicyShowCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "show",
        abstract: "Show saved per-sandbox network policies and compiled PF anchor rules."
    )

    @Argument(help: "Optional sandbox name.")
    var name: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    struct PolicyShowPayload: Encodable {
        let storePath: String
        let anchor: String
        let policies: [SandboxNetworkPolicy]
        let renderedPFRules: String
    }

    public func run() async throws {
        let all = SandboxNetworkPolicyStore.shared.loadAll()
        let selected: [SandboxNetworkPolicy]
        if let name {
            selected = all.filter { $0.sandboxName == name }
        } else {
            selected = all
        }

        let pf = FirewallContainmentService.renderPFAnchorRules(
            rules: [],
            lockdownEnabled: false,
            sandboxPolicies: selected
        )

        if json {
            try JSONOutput.printJSON(PolicyShowPayload(
                storePath: SandboxNetworkPolicyStore.shared.path,
                anchor: FirewallContainmentService.pfAnchorName,
                policies: selected,
                renderedPFRules: pf
            ))
            return
        }

        let style = ANSIStyle.standard
        guard !selected.isEmpty else {
            print(style.dim("No per-sandbox network policies configured (\(SandboxNetworkPolicyStore.shared.path))."))
            return
        }

        for policy in selected {
            print(style.bold(style.cyan("SANDBOX POLICY: \(policy.sandboxName)")))
            print("  Mode        : \(policy.egressMode.rawValue) (\(policy.egressMode.title))")
            print("  VM IP / GW  : \(policy.vmIPAddress ?? "-") / \(policy.gatewayIP ?? "-")")
            print("  Block LAN   : \(policy.blockPrivateLAN ? style.green("YES (Anti-SSRF)") : "no")  •  Allow DNS: \(policy.allowDNS ? "yes" : "no")")
            if policy.rules.isEmpty {
                print("  Rules       : none")
            } else {
                print("  Rules (\(policy.rules.count)):")
                for r in policy.rules {
                    let act = r.action == .allow ? style.green("ALLOW") : style.red("BLOCK")
                    let resolved = r.resolvedIPs.isEmpty ? "" : " -> [\(r.resolvedIPs.joined(separator: ", "))]"
                    let note = r.note.isEmpty ? "" : " (\(r.note))"
                    print("    [\(r.id)] \(act) \(r.direction.rawValue.uppercased()) \(r.displayTarget)\(resolved)\(note)")
                }
            }
            print("")
        }
        print(style.bold("Compiled PF Preview (\(FirewallContainmentService.pfAnchorName)):"))
        print(pf, terminator: "")
    }
}

public struct SandboxNetPolicyVerifyCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "verify",
        abstract: "Read back live kernel PF rules and dynamic tables loaded inside com.apple/limen.defense."
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let status = FirewallContainmentService.readKernelAnchorStatus()
        if json {
            try JSONOutput.printJSON(status)
            return
        }
        let style = ANSIStyle.standard
        print(style.bold("Kernel PF Anchor (\(status.anchor)): ") +
              (status.privilegeAvailable
               ? (status.isAnchorPopulated ? style.green("ACTIVE") : style.yellow("EMPTY"))
               : style.yellow("SUDO REQUIRED")))
        print("  Detail : \(status.detail)")
        if !status.tables.isEmpty {
            print("  Tables : \(status.tables.joined(separator: ", "))")
        }
        for line in status.loadedRules {
            print("    \(line)")
        }
    }
}

public struct SandboxNetPolicyRefreshDNSCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "refresh-dns",
        abstract: "Re-resolve all hostname rules across saved sandbox policies and optionally hot-reload kernel PF tables."
    )

    @Flag(name: .long, help: "Hot-reload updated IPs directly into live kernel PF tables (`pfctl -T replace`, requires sudo).")
    var apply: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    struct RefreshPayload: Encodable {
        let ok: Bool
        let changedRules: Int
        let tableCount: Int
        let appliedKernelTables: Bool
        let message: String
    }

    public func run() async throws {
        let result = SandboxNetworkPolicyStore.shared.refreshAllDynamicDNS()
        var applied = false
        var msg = "Refreshed dynamic DNS targets (\(result.changedRules) rule(s) changed across \(result.tables.count) PF table(s))."
        if apply && !result.tables.isEmpty {
            switch FirewallContainmentService.refreshKernelTables(result.tables) {
            case .success(let applyMsg):
                applied = true
                msg += " \(applyMsg)"
            case .requiresPassword:
                msg += " Run with sudo to hot-reload live kernel PF tables."
            case .authFailed(let err), .blockedSafety(let err), .failed(let err):
                msg += " Kernel table update warning: \(err)"
            }
        }
        if json {
            try JSONOutput.printJSON(RefreshPayload(
                ok: true,
                changedRules: result.changedRules,
                tableCount: result.tables.count,
                appliedKernelTables: applied,
                message: msg
            ))
        } else {
            print(msg)
        }
    }
}

public struct SandboxNetPolicySetCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "set",
        abstract: "Configure a sandbox's egress mode, Anti-SSRF private LAN block, DNS allowance, and rules."
    )

    @Argument(help: "Sandbox name.")
    var name: String

    @Option(name: .long, help: "Egress mode: unrestricted, https-only, allowlist, or quarantined.")
    var mode: SandboxEgressModeArg?

    @Flag(name: .long, help: "Block private RFC1918 & link-local CIDRs (Anti-SSRF).")
    var blockLan: Bool = false

    @Flag(name: .long, help: "Disable private LAN blocking.")
    var allowLan: Bool = false

    @Flag(name: .long, help: "Allow DNS (port 53) in restricted egress modes.")
    var allowDns: Bool = false

    @Flag(name: .long, help: "Disable automatic DNS allowance in restricted egress modes.")
    var noDns: Bool = false

    @Flag(name: .long, help: "Automatically PF-quarantine this sandbox VM if NIDS or Threat Intel flags malicious traffic.")
    var autoQuarantine: Bool = false

    @Flag(name: .long, help: "Disable automatic threat-triggered PF quarantine.")
    var noAutoQuarantine: Bool = false

    @Option(name: .long, help: "Add an outbound ALLOW rule as <target>[:port[/proto]] (repeatable).")
    var allow: [String] = []

    @Option(name: .long, help: "Add an outbound BLOCK rule as <target>[:port[/proto]] (repeatable).")
    var block: [String] = []

    @Option(name: .long, help: "Explicit VM IPv4/IPv6 address (auto-detected via `container inspect` if omitted).")
    var vmIp: String?

    @Flag(name: .long, help: "Clear existing custom rules before applying new --allow/--block flags.")
    var clearRules: Bool = false

    @Flag(name: .long, help: "Preview compiled PF rules without persisting or calling pfctl.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Apply the compiled PF anchor immediately (requires sudo).")
    var apply: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        var policy = SandboxNetworkPolicyStore.shared.policy(for: name)
            ?? SandboxNetworkPolicy(sandboxName: name)

        if let mode { policy.egressMode = mode.modelValue }
        if blockLan { policy.blockPrivateLAN = true }
        if allowLan { policy.blockPrivateLAN = false }
        if allowDns { policy.allowDNS = true }
        if noDns { policy.allowDNS = false }
        if autoQuarantine { policy.autoQuarantineOnThreat = true }
        if noAutoQuarantine { policy.autoQuarantineOnThreat = false }
        if clearRules { policy.rules.removeAll() }

        for spec in allow {
            let rule = try SandboxNetworkRule.parseSpec(spec, action: .allow, direction: .egress).get()
            policy.rules.append(rule)
        }
        for spec in block {
            let rule = try SandboxNetworkRule.parseSpec(spec, action: .block, direction: .egress).get()
            policy.rules.append(rule)
        }

        if let vmIp, !vmIp.isEmpty {
            guard let valid = FirewallContainmentService.validateIPOrCIDR(vmIp) else {
                throw ValidationError("Invalid --vm-ip '\(vmIp)'.")
            }
            policy.vmIPAddress = valid
        } else if case .success(let inst) = AppleContainerService.inspectSandbox(name: name) {
            if let ip = inst.ipAddress { policy.vmIPAddress = ip }
            if let gw = inst.gateway { policy.gatewayIP = gw }
        }

        policy = policy.resolvingHostTargets()
        try SandboxNetPolicyHelpers.finishPolicyMutation(
            policy: policy,
            dryRun: dryRun,
            apply: apply,
            json: json,
            summary: "Updated network policy for '\(name)' (mode=\(policy.egressMode.rawValue), blockLAN=\(policy.blockPrivateLAN), rules=\(policy.rules.count))"
        )
    }
}

public struct SandboxNetPolicyAddCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "add",
        abstract: "Add a single allow/block network rule to a sandbox policy."
    )

    @Argument(help: "Sandbox name.")
    var name: String

    @Option(name: .long, help: "Rule action: allow or block.")
    var action: SandboxRuleActionArg

    @Option(name: .long, help: "Traffic direction: egress, ingress, or both.")
    var direction: SandboxRuleDirectionArg = .egress

    @Option(name: .long, help: "Target IP, CIDR, hostname, or 'any'.")
    var target: String = "any"

    @Option(name: .long, help: "Optional port number (1-65535).")
    var port: UInt16?

    @Option(name: .long, help: "Protocol: tcp, udp, or any.")
    var proto: String = "tcp"

    @Option(name: .long, help: "Optional human-readable note.")
    var note: String = ""

    @Option(name: .long, help: "Explicit VM IPv4/IPv6 address (auto-detected if omitted).")
    var vmIp: String?

    @Flag(name: .long, help: "Preview compiled PF rules without persisting or calling pfctl.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Apply the compiled PF anchor immediately (requires sudo).")
    var apply: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let rule = SandboxNetworkRule(
            action: action.modelValue,
            direction: direction.modelValue,
            target: target,
            port: port,
            proto: proto.lowercased(),
            note: note
        )
        if case .failure(let err) = SandboxNetworkPolicy.validateRule(rule) {
            throw ValidationError(err.localizedDescription)
        }

        var policy = SandboxNetworkPolicyStore.shared.policy(for: name)
            ?? SandboxNetworkPolicy(sandboxName: name)
        policy.rules.append(rule)

        if let vmIp, !vmIp.isEmpty {
            guard let valid = FirewallContainmentService.validateIPOrCIDR(vmIp) else {
                throw ValidationError("Invalid --vm-ip '\(vmIp)'.")
            }
            policy.vmIPAddress = valid
        } else if case .success(let inst) = AppleContainerService.inspectSandbox(name: name) {
            if let ip = inst.ipAddress { policy.vmIPAddress = ip }
            if let gw = inst.gateway { policy.gatewayIP = gw }
        }

        policy = policy.resolvingHostTargets()
        try SandboxNetPolicyHelpers.finishPolicyMutation(
            policy: policy,
            dryRun: dryRun,
            apply: apply,
            json: json,
            summary: "Added \(rule.action.rawValue.uppercased()) \(rule.direction.rawValue) rule \(rule.displayTarget) to '\(name)'"
        )
    }
}

public struct SandboxNetPolicyRemoveCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "remove",
        abstract: "Remove a rule by ID from a sandbox network policy.",
        aliases: ["rm"]
    )

    @Argument(help: "Sandbox name.")
    var name: String

    @Argument(help: "Rule ID to remove.")
    var ruleId: String

    @Flag(name: .long, help: "Preview compiled PF rules without persisting or calling pfctl.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Apply updated PF anchor immediately (requires sudo).")
    var apply: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        guard var policy = SandboxNetworkPolicyStore.shared.policy(for: name) else {
            let msg = "No saved network policy found for sandbox '\(name)'."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }
        let before = policy.rules.count
        policy.rules.removeAll { $0.id == ruleId }
        guard policy.rules.count < before else {
            let msg = "Rule '\(ruleId)' not found in policy for '\(name)'."
            if json { try SandboxCLIHelpers.printErrorJSON(msg) } else { fputs("Error: \(msg)\n", stderr) }
            throw ExitCode.failure
        }

        try SandboxNetPolicyHelpers.finishPolicyMutation(
            policy: policy,
            dryRun: dryRun,
            apply: apply,
            json: json,
            summary: "Removed rule '\(ruleId)' from sandbox '\(name)'"
        )
    }
}

public struct SandboxNetPolicyClearCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "clear",
        abstract: "Clear a sandbox's saved network policy and optionally re-apply/flush PF."
    )

    @Argument(help: "Sandbox name.")
    var name: String

    @Flag(name: .long, help: "Preview remaining PF anchor rules without persisting or calling pfctl.")
    var dryRun: Bool = false

    @Flag(name: .long, help: "Apply updated PF anchor immediately (requires sudo).")
    var apply: Bool = false

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let remaining = SandboxNetworkPolicyStore.shared.loadAll().filter { $0.sandboxName != name }
        let pfText = FirewallContainmentService.renderPFAnchorRules(
            rules: [],
            lockdownEnabled: false,
            sandboxPolicies: remaining
        )

        if dryRun {
            try SandboxNetPolicyHelpers.emitDryRun(
                sandbox: name,
                policy: nil,
                pfText: pfText,
                json: json
            )
            return
        }

        SandboxNetworkPolicyStore.shared.remove(sandboxName: name)
        AppleContainerTraceStore.shared.record(SandboxTraceEvent(
            sandboxName: name,
            eventType: .pfReleased,
            summary: "Cleared network firewall policy for sandbox '\(name)'"
        ))

        if apply {
            let res = FirewallContainmentService.applyAnchorRules(
                rules: [],
                lockdownEnabled: false,
                sandboxPolicies: remaining,
                password: nil
            )
            try DefenseHelpers.handlePFResult(res, json: json)
            return
        }

        if json {
            struct ClearPayload: Encodable {
                let ok: Bool
                let sandbox: String
                let appliedPF: Bool
                let renderedPFRules: String
            }
            try JSONOutput.printJSON(ClearPayload(ok: true, sandbox: name, appliedPF: false, renderedPFRules: pfText))
        } else {
            print("Cleared saved network policy for '\(name)'. Pass --apply (with sudo) to update live PF rules.")
        }
    }
}

enum SandboxNetPolicyHelpers {
    struct PolicyMutationPayload: Encodable {
        let ok: Bool
        let dryRun: Bool
        let appliedPF: Bool
        let sandbox: String
        let anchor: String
        let policy: SandboxNetworkPolicy?
        let renderedPFRules: String
    }

    static func emitDryRun(
        sandbox: String,
        policy: SandboxNetworkPolicy?,
        pfText: String,
        json: Bool
    ) throws {
        if json {
            try JSONOutput.printJSON(PolicyMutationPayload(
                ok: true,
                dryRun: true,
                appliedPF: false,
                sandbox: sandbox,
                anchor: FirewallContainmentService.pfAnchorName,
                policy: policy,
                renderedPFRules: pfText
            ))
        } else {
            print(pfText, terminator: "")
        }
    }

    static func finishPolicyMutation(
        policy: SandboxNetworkPolicy,
        dryRun: Bool,
        apply: Bool,
        json: Bool,
        summary: String
    ) throws {
        var merged = SandboxNetworkPolicyStore.shared.loadAll().filter { $0.sandboxName != policy.sandboxName }
        merged.append(policy)

        let pfText = FirewallContainmentService.renderPFAnchorRules(
            rules: [],
            lockdownEnabled: false,
            sandboxPolicies: merged
        )

        if dryRun {
            try emitDryRun(sandbox: policy.sandboxName, policy: policy, pfText: pfText, json: json)
            return
        }

        SandboxNetworkPolicyStore.shared.upsert(policy)
        AppleContainerTraceStore.shared.record(SandboxTraceEvent(
            sandboxName: policy.sandboxName,
            eventType: .networkPolicyUpdated,
            summary: summary,
            vmIPAddress: policy.vmIPAddress
        ))

        if apply {
            let res = FirewallContainmentService.applyAnchorRules(
                rules: [],
                lockdownEnabled: false,
                sandboxPolicies: merged,
                password: nil
            )
            try DefenseHelpers.handlePFResult(res, json: json)
            return
        }

        if json {
            try JSONOutput.printJSON(PolicyMutationPayload(
                ok: true,
                dryRun: false,
                appliedPF: false,
                sandbox: policy.sandboxName,
                anchor: FirewallContainmentService.pfAnchorName,
                policy: policy,
                renderedPFRules: pfText
            ))
        } else {
            print("\(summary).")
            if policy.vmIPAddress == nil {
                print("Note: sandbox VM IP is not active yet; policy is saved and will compile once running.")
            } else {
                print("Compiled PF rules (pass --apply with sudo to enforce live in \(FirewallContainmentService.pfAnchorName)):")
                print(pfText, terminator: "")
            }
        }
    }
}
