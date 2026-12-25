//
//  SandboxNetworkPolicyService.swift
//  limen
//
//  Per-sandbox network firewall rules (macOS PF anchor compilation), domain-to-IP
//  resolution, quick templates, persistent policy store, socket publishing, and
//  Apple Container virtual network (`vmnet`) models.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Socket Publishing Model

public struct SandboxSocketPublish: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var hostPath: String
    public var containerPath: String

    nonisolated public init(
        id: String = UUID().uuidString,
        hostPath: String,
        containerPath: String
    ) {
        self.id = id
        self.hostPath = hostPath
        self.containerPath = containerPath
    }
}

// MARK: - Apple Container Virtual Network Model

public struct AppleContainerNetwork: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let state: String
    public let isInternal: Bool
    public let subnet: String?
    public let subnetV6: String?
    public let gateway: String?
    public let plugin: String?
    public let labels: [String: String]

    public var isDefault: Bool {
        id == "default"
    }

    public var isLimenInternal: Bool {
        id == AppleContainerService.internalNetworkName
    }

    nonisolated public init(
        id: String,
        state: String = "running",
        isInternal: Bool = false,
        subnet: String? = nil,
        subnetV6: String? = nil,
        gateway: String? = nil,
        plugin: String? = nil,
        labels: [String: String] = [:]
    ) {
        self.id = id
        self.state = state
        self.isInternal = isInternal
        self.subnet = subnet
        self.subnetV6 = subnetV6
        self.gateway = gateway
        self.plugin = plugin
        self.labels = labels
    }

    /// Tolerant parser for `container network list --format json` / `container network inspect` payloads.
    nonisolated public static func parseNetworksJSON(_ data: Data) -> [AppleContainerNetwork] {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) else {
            return []
        }

        let dicts: [[String: Any]]
        if let arr = json as? [[String: Any]] {
            dicts = arr
        } else if let obj = json as? [String: Any] {
            if let nested = obj["networks"] as? [[String: Any]] {
                dicts = nested
            } else {
                dicts = [obj]
            }
        } else {
            return []
        }

        return dicts.compactMap { parseNetworkDict($0) }.sorted { lhs, rhs in
            if lhs.isDefault != rhs.isDefault { return lhs.isDefault }
            if lhs.isLimenInternal != rhs.isLimenInternal { return lhs.isLimenInternal }
            return lhs.id.localizedCaseInsensitiveCompare(rhs.id) == .orderedAscending
        }
    }

    nonisolated private static func parseNetworkDict(_ dict: [String: Any]) -> AppleContainerNetwork? {
        let config = (dict["config"] as? [String: Any])
            ?? (dict["configuration"] as? [String: Any])
            ?? [:]
        let status = (dict["status"] as? [String: Any]) ?? [:]

        let id = (dict["id"] as? String)
            ?? (config["id"] as? String)
            ?? (dict["name"] as? String)
            ?? (config["name"] as? String)
            ?? ""
        guard !id.isEmpty else { return nil }

        let state = (dict["state"] as? String)
            ?? (status["state"] as? String)
            ?? "running"

        let modeStr = ((config["mode"] as? String) ?? (dict["mode"] as? String) ?? "").lowercased()
        let isInternal = (config["internal"] as? Bool)
            ?? (dict["internal"] as? Bool)
            ?? (modeStr == "internal" || modeStr == "host" || modeStr == "isolated" || id == AppleContainerService.internalNetworkName)

        let pluginInfo = (config["pluginInfo"] as? [String: Any]) ?? [:]
        let plugin = (pluginInfo["plugin"] as? String)
            ?? (config["plugin"] as? String)
            ?? (dict["plugin"] as? String)

        let subnet = (status["ipv4Subnet"] as? String)
            ?? (status["address"] as? String)
            ?? (config["ipv4Subnet"] as? String)
            ?? (config["subnet"] as? String)
            ?? (dict["subnet"] as? String)

        let subnetV6 = (status["ipv6Subnet"] as? String)
            ?? (config["ipv6Subnet"] as? String)
            ?? (dict["subnetV6"] as? String)

        let gateway = (status["ipv4Gateway"] as? String)
            ?? (status["gateway"] as? String)
            ?? (config["gateway"] as? String)
            ?? (dict["gateway"] as? String)

        let labels = (config["labels"] as? [String: String])
            ?? (dict["labels"] as? [String: String])
            ?? [:]

        return AppleContainerNetwork(
            id: id,
            state: state,
            isInternal: isInternal,
            subnet: subnet,
            subnetV6: subnetV6,
            gateway: gateway,
            plugin: plugin,
            labels: labels
        )
    }
}

// MARK: - Per-Sandbox Network Policy & Firewall Rules

public enum SandboxEgressMode: String, CaseIterable, Codable, Equatable, Sendable, Identifiable {
    case unrestricted
    case httpsOnly = "https-only"
    case allowlist
    case quarantined

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .unrestricted: return "Open + Rules"
        case .httpsOnly: return "HTTPS-Only"
        case .allowlist: return "Allowlist Only"
        case .quarantined: return "Quarantined"
        }
    }

    public var summary: String {
        switch self {
        case .unrestricted:
            return "Allows outbound traffic except explicit block rules and optional LAN protection."
        case .httpsOnly:
            return "Permits only outbound TCP 443 (+ DNS if enabled) and explicit allow rules; drops all other ports."
        case .allowlist:
            return "Zero-trust default-deny egress: permits only explicit allow rules (+ DNS if enabled)."
        case .quarantined:
            return "Hard PF isolation: drops all inbound and outbound traffic for this sandbox VM IP."
        }
    }
}

public enum SandboxRuleAction: String, CaseIterable, Codable, Equatable, Sendable, Identifiable {
    case allow
    case block

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .allow: return "Allow"
        case .block: return "Block"
        }
    }
}

public enum SandboxRuleDirection: String, CaseIterable, Codable, Equatable, Sendable, Identifiable {
    case egress
    case ingress
    case both

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .egress: return "Outbound"
        case .ingress: return "Inbound"
        case .both: return "Both"
        }
    }
}

public struct SandboxNetworkRule: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var action: SandboxRuleAction
    public var direction: SandboxRuleDirection
    /// `"any"`, IPv4/IPv6, CIDR (e.g. `10.0.0.0/8`), or domain hostname (e.g. `api.github.com`).
    public var target: String
    /// Cached validated IPs resolved from `target` when `target` is a hostname.
    public var resolvedIPs: [String]
    public var port: UInt16?
    /// `"tcp"`, `"udp"`, or `"any"`.
    public var proto: String
    public var note: String

    nonisolated public init(
        id: String = String(UUID().uuidString.prefix(8)).lowercased(),
        action: SandboxRuleAction,
        direction: SandboxRuleDirection = .egress,
        target: String = "any",
        resolvedIPs: [String] = [],
        port: UInt16? = nil,
        proto: String = "tcp",
        note: String = ""
    ) {
        self.id = id
        self.action = action
        self.direction = direction
        self.target = target
        self.resolvedIPs = resolvedIPs
        self.port = port
        self.proto = proto
        self.note = note
    }

    public var isAnyTarget: Bool {
        let t = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return t.isEmpty || t == "any" || t == "*"
    }

    public var isHostnameTarget: Bool {
        guard !isAnyTarget else { return false }
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        return FirewallContainmentService.validateIPOrCIDR(trimmed) == nil
            && SandboxNetworkPolicy.isValidHostname(trimmed)
    }

    /// Deterministic PF table identifier (`<= 31` chars, strictly `[a-z0-9_]`) for dynamic CDN/DNS hostname rules.
    nonisolated public func pfTableName(sandboxName: String) -> String {
        let digest = HostSecurityAuditor.sha256Hex(data: Data("\(sandboxName)|\(id)|\(target.lowercased())".utf8))
        return "limen_r_\(digest.prefix(12))"
    }

    public var displayTarget: String {
        let base = isAnyTarget ? "any" : target
        if let port {
            let p = proto.lowercased() == "any" ? "tcp/udp" : proto.lowercased()
            return "\(base):\(port)/\(p)"
        }
        return proto.lowercased() == "any" ? base : "\(base) (\(proto.lowercased()))"
    }

    /// Parses compact specs like `api.github.com:443`, `api.github.com:443/tcp`, `10.0.0.0/8`, `*:22/tcp`, or `any:53/udp`.
    nonisolated public static func parseSpec(
        _ raw: String,
        action: SandboxRuleAction,
        direction: SandboxRuleDirection = .egress,
        note: String = ""
    ) -> Result<SandboxNetworkRule, SandboxServiceError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failure(.validationFailed("Rule specification cannot be empty."))
        }

        var mainPart = trimmed
        var proto = "any"
        var hasExplicitProto = false

        // Extract trailing /tcp, /udp, or /any without breaking CIDR prefixes like 10.0.0.0/8.
        if let slashIdx = trimmed.lastIndex(of: "/") {
            let suffix = String(trimmed[trimmed.index(after: slashIdx)...]).lowercased()
            if suffix == "tcp" || suffix == "udp" || suffix == "any" {
                proto = suffix
                hasExplicitProto = true
                mainPart = String(trimmed[..<slashIdx])
            }
        }

        var target = mainPart
        var port: UInt16? = nil

        // Parse optional :port (handling bracketed IPv6 like [2001:db8::1]:443 or non-IPv6 host:port).
        if mainPart.hasPrefix("["), let closeBracket = mainPart.firstIndex(of: "]") {
            target = String(mainPart[mainPart.index(after: mainPart.startIndex)..<closeBracket])
            let remainder = mainPart[mainPart.index(after: closeBracket)...]
            if remainder.hasPrefix(":") {
                let pStr = String(remainder.dropFirst())
                guard let parsedPort = UInt16(pStr), parsedPort > 0 else {
                    return .failure(.validationFailed("Invalid port '\(pStr)' in rule '\(raw)'."))
                }
                port = parsedPort
            }
        } else {
            let colonCount = mainPart.filter { $0 == ":" }.count
            if colonCount == 1, let colonIdx = mainPart.lastIndex(of: ":") {
                let hostPart = String(mainPart[..<colonIdx])
                let portPart = String(mainPart[mainPart.index(after: colonIdx)...])
                guard let parsedPort = UInt16(portPart), parsedPort > 0 else {
                    return .failure(.validationFailed("Invalid port '\(portPart)' in rule '\(raw)'."))
                }
                target = hostPart.isEmpty ? "any" : hostPart
                port = parsedPort
            }
        }

        if port != nil && !hasExplicitProto {
            proto = "tcp"
        }

        let normalizedTarget = (target == "*" || target.isEmpty) ? "any" : target
        let rule = SandboxNetworkRule(
            action: action,
            direction: direction,
            target: normalizedTarget,
            port: port,
            proto: proto,
            note: note
        )
        if case .failure(let err) = SandboxNetworkPolicy.validateRule(rule) {
            return .failure(err)
        }
        return .success(rule)
    }
}

public struct SandboxNetworkRuleTemplate: Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let rules: [SandboxNetworkRule]

    public static let builtIn: [SandboxNetworkRuleTemplate] = [
        SandboxNetworkRuleTemplate(
            id: "github",
            title: "GitHub HTTPS",
            subtitle: "Allow github.com & api.github.com :443",
            rules: [
                SandboxNetworkRule(action: .allow, direction: .egress, target: "github.com", port: 443, proto: "tcp", note: "GitHub"),
                SandboxNetworkRule(action: .allow, direction: .egress, target: "api.github.com", port: 443, proto: "tcp", note: "GitHub API"),
            ]
        ),
        SandboxNetworkRuleTemplate(
            id: "pypi",
            title: "PyPI HTTPS",
            subtitle: "Allow pypi.org & files.pythonhosted.org :443",
            rules: [
                SandboxNetworkRule(action: .allow, direction: .egress, target: "pypi.org", port: 443, proto: "tcp", note: "PyPI"),
                SandboxNetworkRule(action: .allow, direction: .egress, target: "files.pythonhosted.org", port: 443, proto: "tcp", note: "PyPI Files"),
            ]
        ),
        SandboxNetworkRuleTemplate(
            id: "npm",
            title: "npm Registry",
            subtitle: "Allow registry.npmjs.org :443",
            rules: [
                SandboxNetworkRule(action: .allow, direction: .egress, target: "registry.npmjs.org", port: 443, proto: "tcp", note: "npm"),
            ]
        ),
        SandboxNetworkRuleTemplate(
            id: "block-ssh",
            title: "Block SSH :22",
            subtitle: "Prevent outbound SSH pivoting",
            rules: [
                SandboxNetworkRule(action: .block, direction: .egress, target: "any", port: 22, proto: "tcp", note: "No outbound SSH"),
            ]
        ),
        SandboxNetworkRuleTemplate(
            id: "block-smtp",
            title: "Block SMTP :25",
            subtitle: "Prevent outbound spam/mail relay",
            rules: [
                SandboxNetworkRule(action: .block, direction: .egress, target: "any", port: 25, proto: "tcp", note: "No outbound SMTP"),
            ]
        ),
        SandboxNetworkRuleTemplate(
            id: "block-metadata",
            title: "Block Cloud Metadata",
            subtitle: "Drop 169.254.169.254 SSRF probes",
            rules: [
                SandboxNetworkRule(action: .block, direction: .egress, target: "169.254.169.254", port: nil, proto: "any", note: "Cloud Metadata SSRF"),
            ]
        ),
    ]
}

public struct SandboxNetworkPolicy: Identifiable, Codable, Equatable, Sendable {
    public var id: String { sandboxName }
    public var sandboxName: String
    public var vmIPAddress: String?
    public var gatewayIP: String?
    public var egressMode: SandboxEgressMode
    public var blockPrivateLAN: Bool
    public var allowDNS: Bool
    public var autoQuarantineOnThreat: Bool
    public var rules: [SandboxNetworkRule]
    public var updatedAt: Date

    public static let privateLANCIDRs: [String] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
    ]

    private enum CodingKeys: String, CodingKey {
        case sandboxName, vmIPAddress, gatewayIP, egressMode, blockPrivateLAN, allowDNS, autoQuarantineOnThreat, rules, updatedAt
    }

    nonisolated public init(
        sandboxName: String,
        vmIPAddress: String? = nil,
        gatewayIP: String? = nil,
        egressMode: SandboxEgressMode = .unrestricted,
        blockPrivateLAN: Bool = false,
        allowDNS: Bool = true,
        autoQuarantineOnThreat: Bool = false,
        rules: [SandboxNetworkRule] = [],
        updatedAt: Date = Date()
    ) {
        self.sandboxName = sandboxName
        self.vmIPAddress = vmIPAddress
        self.gatewayIP = gatewayIP
        self.egressMode = egressMode
        self.blockPrivateLAN = blockPrivateLAN
        self.allowDNS = allowDNS
        self.autoQuarantineOnThreat = autoQuarantineOnThreat
        self.rules = rules
        self.updatedAt = updatedAt
    }

    nonisolated public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.sandboxName = try c.decode(String.self, forKey: .sandboxName)
        self.vmIPAddress = try c.decodeIfPresent(String.self, forKey: .vmIPAddress)
        self.gatewayIP = try c.decodeIfPresent(String.self, forKey: .gatewayIP)
        self.egressMode = try c.decodeIfPresent(SandboxEgressMode.self, forKey: .egressMode) ?? .unrestricted
        self.blockPrivateLAN = try c.decodeIfPresent(Bool.self, forKey: .blockPrivateLAN) ?? false
        self.allowDNS = try c.decodeIfPresent(Bool.self, forKey: .allowDNS) ?? true
        self.autoQuarantineOnThreat = try c.decodeIfPresent(Bool.self, forKey: .autoQuarantineOnThreat) ?? false
        self.rules = try c.decodeIfPresent([SandboxNetworkRule].self, forKey: .rules) ?? []
        self.updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
    }

    public var hasActiveRestrictions: Bool {
        egressMode != .unrestricted || blockPrivateLAN || !rules.isEmpty
    }

    nonisolated public static func isValidHostname(_ raw: String) -> Bool {
        let host = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, host.count <= 253, !host.hasPrefix("-"), !host.hasSuffix("-") else {
            return false
        }
        guard let regex = try? NSRegularExpression(pattern: "^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$") else {
            return false
        }
        return regex.firstMatch(in: host, range: NSRange(location: 0, length: host.utf16.count)) != nil
    }

    nonisolated public static func validateRule(_ rule: SandboxNetworkRule) -> Result<Void, SandboxServiceError> {
        let lowerProto = rule.proto.lowercased()
        guard lowerProto == "tcp" || lowerProto == "udp" || lowerProto == "any" else {
            return .failure(.validationFailed("Rule protocol '\(rule.proto)' must be 'tcp', 'udp', or 'any'."))
        }
        if let port = rule.port, port == 0 {
            return .failure(.validationFailed("Rule port must be between 1 and 65535."))
        }
        if !rule.isAnyTarget {
            let trimmed = rule.target.trimmingCharacters(in: .whitespacesAndNewlines)
            let isIPOrCIDR = FirewallContainmentService.validateIPOrCIDR(trimmed) != nil
            let isHost = isValidHostname(trimmed)
            guard isIPOrCIDR || isHost else {
                return .failure(.validationFailed("Rule target '\(rule.target)' must be 'any', a valid IP/CIDR, or a valid hostname."))
            }
        }
        return .success(())
    }

    /// Resolves any hostname targets in `rules` to validated IPv4/IPv6 addresses for PF compilation.
    nonisolated public func resolvingHostTargets() -> SandboxNetworkPolicy {
        var copy = self
        copy.rules = rules.map { rule in
            var r = rule
            guard !r.isAnyTarget else {
                r.resolvedIPs = []
                return r
            }
            let trimmed = r.target.trimmingCharacters(in: .whitespacesAndNewlines)
            if FirewallContainmentService.validateIPOrCIDR(trimmed) != nil {
                r.resolvedIPs = []
                return r
            }
            if Self.isValidHostname(trimmed) {
                let resolved = Self.resolveHostname(trimmed)
                if !resolved.isEmpty {
                    r.resolvedIPs = resolved
                }
            }
            return r
        }
        return copy
    }

    nonisolated public static func resolveHostname(_ hostname: String, maxAddresses: Int = 8) -> [String] {
        guard isValidHostname(hostname) else { return [] }
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_family = AF_UNSPEC
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(hostname, nil, &hints, &res) == 0, let head = res else {
            return []
        }
        defer { freeaddrinfo(head) }

        var ips: [String] = []
        var seen: Set<String> = []
        var cur: UnsafeMutablePointer<addrinfo>? = head
        while let node = cur, ips.count < maxAddresses {
            if let sa = node.pointee.ai_addr {
                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, node.pointee.ai_addrlen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: hostBuf)
                    // Strip IPv6 scope IDs (e.g. fe80::1%en0) and validate strictly for PF safety.
                    let cleanIP = ip.split(separator: "%").first.map(String.init) ?? ip
                    if let validated = FirewallContainmentService.validateIPOrCIDR(cleanIP),
                       !seen.contains(validated) {
                        seen.insert(validated)
                        ips.append(validated)
                    }
                }
            }
            cur = node.pointee.ai_next
        }
        return ips
    }

    /// Returns `(tableName, validatedIPs)` pairs for all resolved hostname rules matching the VM's IP family.
    /// Must be emitted at the top of a PF anchor before any `pass`/`block` filter rules.
    nonisolated public func pfTableDefinitions(overrideVMIP: String? = nil) -> [(name: String, ips: [String])] {
        guard hasActiveRestrictions, egressMode != .quarantined else { return [] }
        guard let rawVMIP = overrideVMIP ?? vmIPAddress,
              let vmIP = FirewallContainmentService.validateIPOrCIDR(rawVMIP) else {
            return []
        }
        let isVMV6 = vmIP.contains(":")
        var tables: [(name: String, ips: [String])] = []
        var seen: Set<String> = []
        for rule in rules where rule.isHostnameTarget {
            let matchingIPs = rule.resolvedIPs
                .compactMap { FirewallContainmentService.validateIPOrCIDR($0) }
                .filter { $0.contains(":") == isVMV6 }
            guard !matchingIPs.isEmpty else { continue }
            let tName = rule.pfTableName(sandboxName: sandboxName)
            if !seen.contains(tName) {
                seen.insert(tName)
                tables.append((tName, matchingIPs))
            }
        }
        return tables
    }

    /// Compiles this sandbox's complete standalone `pf.conf(5)` snippet (tables first, then filter rules).
    nonisolated public func renderPFRules(
        overrideVMIP: String? = nil,
        overrideGateway: String? = nil
    ) -> [String] {
        let filterLines = renderFilterRulesOnly(overrideVMIP: overrideVMIP, overrideGateway: overrideGateway)
        guard !filterLines.isEmpty else { return [] }
        let tableLines = pfTableDefinitions(overrideVMIP: overrideVMIP).map {
            "table <\($0.name)> persist { \($0.ips.joined(separator: ", ")) }"
        }
        return tableLines + filterLines
    }

    /// Compiles only the filter (`pass` / `block`) lines for `com.apple/limen.defense`
    /// (used by `FirewallContainmentService.renderPFAnchorRules` after emitting all anchor tables at the top).
    nonisolated public func renderFilterRulesOnly(
        overrideVMIP: String? = nil,
        overrideGateway: String? = nil
    ) -> [String] {
        guard hasActiveRestrictions else { return [] }
        guard let rawVMIP = overrideVMIP ?? vmIPAddress,
              let vmIP = FirewallContainmentService.validateIPOrCIDR(rawVMIP) else {
            return []
        }

        let safeGateway = (overrideGateway ?? gatewayIP).flatMap { FirewallContainmentService.validateIPOrCIDR($0) }
        var lines: [String] = [
            "# Sandbox '\(sandboxName)' (\(vmIP)) — mode=\(egressMode.rawValue) blockLAN=\(blockPrivateLAN) allowDNS=\(allowDNS)"
        ]

        if egressMode == .quarantined {
            lines.append("block drop quick from \(vmIP) to any")
            lines.append("block drop quick from any to \(vmIP)")
            return lines
        }

        // 1. Explicit BLOCK rules take highest precedence.
        for rule in rules where rule.action == .block {
            lines.append(contentsOf: Self.renderSingleRule(rule, sandboxName: sandboxName, vmIP: vmIP))
        }

        // 2. Anti-SSRF Private LAN protection (permits VM gateway DNS first if allowDNS is enabled).
        if blockPrivateLAN {
            if allowDNS, let gw = safeGateway {
                lines.append("pass quick proto { tcp, udp } from \(vmIP) to \(gw) port = 53 keep state")
            }
            for cidr in Self.privateLANCIDRs {
                lines.append("block drop quick from \(vmIP) to \(cidr)")
            }
        }

        // 3. Explicit ALLOW rules.
        for rule in rules where rule.action == .allow {
            lines.append(contentsOf: Self.renderSingleRule(rule, sandboxName: sandboxName, vmIP: vmIP))
        }

        // 4. Mode defaults.
        switch egressMode {
        case .unrestricted:
            break
        case .httpsOnly:
            if allowDNS {
                lines.append("pass quick proto { tcp, udp } from \(vmIP) to any port = 53 keep state")
            }
            lines.append("pass quick proto tcp from \(vmIP) to any port = 443 keep state")
            lines.append("block drop quick from \(vmIP) to any")
        case .allowlist:
            if allowDNS {
                lines.append("pass quick proto { tcp, udp } from \(vmIP) to any port = 53 keep state")
            }
            lines.append("block drop quick from \(vmIP) to any")
        case .quarantined:
            break
        }

        return lines
    }

    nonisolated private static func renderSingleRule(
        _ rule: SandboxNetworkRule,
        sandboxName: String,
        vmIP: String
    ) -> [String] {
        let isVMV6 = vmIP.contains(":")
        let lowerProto = rule.proto.lowercased()
        let protoClause: String
        if lowerProto == "tcp" {
            protoClause = "proto tcp "
        } else if lowerProto == "udp" {
            protoClause = "proto udp "
        } else if rule.port != nil {
            protoClause = "proto { tcp, udp } "
        } else {
            protoClause = ""
        }

        let portClause = rule.port.map { " port = \($0)" } ?? ""
        let verb = rule.action == .allow ? "pass quick" : "block drop quick"
        let tail = rule.action == .allow ? " keep state" : ""

        // Hostname targets compile to a PF table `<limen_r_...>` so CDN IP rotations can hot-reload via `pfctl -T replace`.
        if rule.isHostnameTarget {
            let validResolved = rule.resolvedIPs
                .compactMap { FirewallContainmentService.validateIPOrCIDR($0) }
                .filter { $0.contains(":") == isVMV6 }
            guard !validResolved.isEmpty else {
                return ["# Skipped unresolved hostname '\(rule.target)' (rule \(rule.id))"]
            }
            let tableRef = "<\(rule.pfTableName(sandboxName: sandboxName))>"
            switch rule.direction {
            case .egress:
                return ["\(verb) \(protoClause)from \(vmIP) to \(tableRef)\(portClause)\(tail)"]
            case .ingress:
                return ["\(verb) \(protoClause)from \(tableRef) to \(vmIP)\(portClause)\(tail)"]
            case .both:
                return [
                    "\(verb) \(protoClause)from \(vmIP) to \(tableRef)\(portClause)\(tail)",
                    "\(verb) \(protoClause)from \(tableRef) to \(vmIP)\(portClause)\(tail)",
                ]
            }
        }

        let target: String
        if rule.isAnyTarget {
            target = "any"
        } else if let direct = FirewallContainmentService.validateIPOrCIDR(rule.target) {
            if direct.contains(":") != isVMV6 {
                return []
            }
            target = direct
        } else {
            return ["# Skipped invalid target '\(rule.target)' (rule \(rule.id))"]
        }

        switch rule.direction {
        case .egress:
            return ["\(verb) \(protoClause)from \(vmIP) to \(target)\(portClause)\(tail)"]
        case .ingress:
            return ["\(verb) \(protoClause)from \(target) to \(vmIP)\(portClause)\(tail)"]
        case .both:
            return [
                "\(verb) \(protoClause)from \(vmIP) to \(target)\(portClause)\(tail)",
                "\(verb) \(protoClause)from \(target) to \(vmIP)\(portClause)\(tail)",
            ]
        }
    }
}

// MARK: - Persistent Sandbox Network Policy Store

public final class SandboxNetworkPolicyStore: @unchecked Sendable {
    public static let shared = SandboxNetworkPolicyStore()

    private let fileURL: URL
    private let lock = NSLock()

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            self.fileURL = base
                .appendingPathComponent("Limen", isDirectory: true)
                .appendingPathComponent("sandbox-network-policies.json")
        }
    }

    public var path: String { fileURL.path }

    public func loadAll() -> [SandboxNetworkPolicy] {
        lock.lock()
        defer { lock.unlock() }
        return loadLocked().sorted { $0.sandboxName.localizedCaseInsensitiveCompare($1.sandboxName) == .orderedAscending }
    }

    public func policy(for sandboxName: String) -> SandboxNetworkPolicy? {
        lock.lock()
        defer { lock.unlock() }
        return loadLocked().first { $0.sandboxName == sandboxName }
    }

    public func upsert(_ policy: SandboxNetworkPolicy) {
        lock.lock()
        defer { lock.unlock() }
        var all = loadLocked().filter { $0.sandboxName != policy.sandboxName }
        var updated = policy
        updated.updatedAt = Date()
        all.append(updated)
        saveLocked(all)
    }

    public func remove(sandboxName: String) {
        lock.lock()
        defer { lock.unlock() }
        let remaining = loadLocked().filter { $0.sandboxName != sandboxName }
        saveLocked(remaining)
    }

    public func clearAll() {
        lock.lock()
        defer { lock.unlock() }
        try? FileManager.default.removeItem(at: fileURL)
    }

    /// Re-resolves all hostname rules across saved policies (unioning previous + fresh CDN IPs up to 12 entries
    /// so active CDN edges don't flap) and returns updated policies + live PF table mappings.
    public func refreshAllDynamicDNS() -> (policies: [SandboxNetworkPolicy], tables: [String: [String]], changedRules: Int) {
        let snapshot = loadAll()
        guard !snapshot.isEmpty else { return ([], [:], 0) }

        var updatedList: [SandboxNetworkPolicy] = []
        var tableMap: [String: [String]] = [:]
        var changedCount = 0

        for var policy in snapshot {
            var policyChanged = false
            for idx in policy.rules.indices where policy.rules[idx].isHostnameTarget {
                let host = policy.rules[idx].target.trimmingCharacters(in: .whitespacesAndNewlines)
                let fresh = SandboxNetworkPolicy.resolveHostname(host, maxAddresses: 8)
                if !fresh.isEmpty {
                    // Keep fresh IPs first, then retain recent previous IPs (capped at 12) for smooth CDN rollover.
                    var merged: [String] = []
                    for ip in fresh + policy.rules[idx].resolvedIPs {
                        if !merged.contains(ip) && merged.count < 12 {
                            merged.append(ip)
                        }
                    }
                    if Set(merged) != Set(policy.rules[idx].resolvedIPs) {
                        policy.rules[idx].resolvedIPs = merged
                        policyChanged = true
                        changedCount += 1
                    }
                }
            }
            if policyChanged {
                policy.updatedAt = Date()
                upsert(policy)
            }
            for def in policy.pfTableDefinitions() {
                tableMap[def.name] = def.ips
            }
            updatedList.append(policy)
        }

        return (updatedList, tableMap, changedCount)
    }

    private func loadLocked() -> [SandboxNetworkPolicy] {
        guard let raw = try? Data(contentsOf: fileURL), !raw.isEmpty else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([SandboxNetworkPolicy].self, from: raw)) ?? []
    }

    private func saveLocked(_ items: [SandboxNetworkPolicy]) {
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if items.isEmpty {
            try? FileManager.default.removeItem(at: fileURL)
            return
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(items) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }
}
