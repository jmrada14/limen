//
//  WiFiAnalyzer.swift
//  limen
//
//  Cross-platform Wi-Fi CLI/system output parsers and RF channel congestion analyzer.
//

import Foundation

public struct LinuxWirelessStat: Hashable, Sendable {
    public let interfaceName: String
    public let linkQuality: Int?
    public let rssi: Int?
    public let noise: Int?
    public let missedBeacons: UInt64?

    public init(interfaceName: String, linkQuality: Int?, rssi: Int?, noise: Int?, missedBeacons: UInt64?) {
        self.interfaceName = interfaceName
        self.linkQuality = linkQuality
        self.rssi = rssi
        self.noise = noise
        self.missedBeacons = missedBeacons
    }
}

public enum WiFiSystemOutputParser {
    // MARK: - Channel String Parsing

    /// Parses strings like `"44 (5GHz, 80MHz)"`, `"6 (2GHz, 20MHz)"`, `"37 (6GHz, 160MHz)"`, or `"11"`.
    public static func parseChannelString(_ raw: String) -> WiFiChannel? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let numberToken = trimmed.prefix { $0.isNumber }
        guard let number = Int(numberToken), number > 0 else { return nil }

        let lower = trimmed.lowercased()
        let band: WiFiBand
        if lower.contains("6ghz") || lower.contains("6 ghz") {
            band = .band6GHz
        } else if lower.contains("5ghz") || lower.contains("5 ghz") {
            band = .band5GHz
        } else if lower.contains("2ghz") || lower.contains("2.4ghz") || lower.contains("2.4 ghz") || lower.contains("2 ghz") {
            band = .band2_4GHz
        } else {
            band = WiFiBand.infer(channelNumber: number)
        }

        var widthMHz: Int?
        for candidate in [320, 160, 80, 40, 20] {
            if lower.contains("\(candidate)mhz") || lower.contains("\(candidate) mhz") {
                widthMHz = candidate
                break
            }
        }

        return WiFiChannel(number: number, band: band, widthMHz: widthMHz)
    }

    // MARK: - macOS `system_profiler SPAirPortDataType`

    public static func parseMacOSSystemProfiler(_ text: String) -> (interfaces: [WiFiInterfaceSnapshot], nearby: [WiFiNetworkRecord]) {
        enum Section {
            case none
            case interfaces
            case currentNetwork
            case otherNetworks
        }

        struct MutableInterface {
            var name: String
            var hardwareAddress: String?
            var isPoweredOn: Bool = true
            var isAssociated: Bool = false
            var ssid: String?
            var isSSIDRedacted: Bool = false
            var bssid: String?
            var countryCode: String?
            var phyMode: String?
            var security: String?
            var channel: WiFiChannel?
            var rssi: Int?
            var noise: Int?
            var txRateMbps: Double?
            var mcsIndex: Int?
        }

        struct MutableNetwork {
            var ssid: String?
            var isSSIDRedacted: Bool = false
            var bssid: String?
            var channel: WiFiChannel?
            var rssi: Int?
            var noise: Int?
            var security: [String] = []
            var phyModes: [String] = []
            var countryCode: String?
        }

        func leadingSpaces(_ line: Substring) -> Int {
            line.prefix { $0 == " " }.count
        }

        func splitKeyValue(_ line: String) -> (key: String, value: String)? {
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces)
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            return (key, val)
        }

        func parseSignalNoise(_ value: String) -> (rssi: Int?, noise: Int?) {
            let parts = value.split(separator: "/")
            let rssi = parts.first.flatMap { parseLeadingInt(String($0)) }
            let noise = parts.count > 1 ? parseLeadingInt(String(parts[1])) : nil
            return (rssi, noise)
        }

        func parseLeadingInt(_ value: String) -> Int? {
            let trimmed = value.trimmingCharacters(in: .whitespaces)
            var token = ""
            for ch in trimmed {
                if ch == "-" && token.isEmpty {
                    token.append(ch)
                } else if ch.isNumber {
                    token.append(ch)
                } else if !token.isEmpty {
                    break
                }
            }
            return Int(token)
        }

        func parseLeadingDouble(_ value: String) -> Double? {
            let trimmed = value.trimmingCharacters(in: .whitespaces)
            var token = ""
            var sawDot = false
            for ch in trimmed {
                if ch.isNumber {
                    token.append(ch)
                } else if ch == "." && !sawDot && !token.isEmpty {
                    sawDot = true
                    token.append(ch)
                } else if !token.isEmpty {
                    break
                }
            }
            return Double(token)
        }

        var interfaces: [MutableInterface] = []
        var nearby: [MutableNetwork] = []
        var section: Section = .none
        var interfacesIndent = 0
        var ifaceIndent = -1
        var subsectionIndent = 0
        var networkIndent = -1

        func finalizeCurrentNetwork(into iface: inout MutableInterface, from net: MutableNetwork) {
            if let ch = net.channel { iface.channel = ch }
            if let r = net.rssi { iface.rssi = r }
            if let n = net.noise { iface.noise = n }
            if !net.security.isEmpty { iface.security = net.security.joined(separator: ", ") }
            if !net.phyModes.isEmpty { iface.phyMode = net.phyModes.joined(separator: ", ") }
            if let cc = net.countryCode { iface.countryCode = cc }
            if let b = net.bssid { iface.bssid = b }
        }

        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let indent = leadingSpaces(rawLine)
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }

            if trimmed == "Interfaces:" {
                section = .interfaces
                interfacesIndent = indent
                ifaceIndent = -1
                continue
            }

            if section == .none { continue }

            if section != .none && indent <= interfacesIndent && trimmed.hasSuffix(":") && trimmed != "Interfaces:" {
                section = .none
                continue
            }

            if section != .interfaces && indent <= subsectionIndent {
                if trimmed == "Current Network Information:" {
                    section = .currentNetwork
                    subsectionIndent = indent
                    networkIndent = -1
                    continue
                } else if trimmed == "Other Local Wireless Networks:" {
                    section = .otherNetworks
                    subsectionIndent = indent
                    networkIndent = -1
                    continue
                } else if indent <= ifaceIndent {
                    section = .interfaces
                }
            }

            if section == .interfaces {
                if ifaceIndent < 0 && trimmed.hasSuffix(":") {
                    ifaceIndent = indent
                }
                if indent == ifaceIndent && trimmed.hasSuffix(":") {
                    let name = String(trimmed.dropLast())
                    interfaces.append(MutableInterface(name: name))
                    continue
                }
                if indent > ifaceIndent && !interfaces.isEmpty {
                    if trimmed == "Current Network Information:" {
                        section = .currentNetwork
                        subsectionIndent = indent
                        networkIndent = -1
                        continue
                    }
                    if trimmed == "Other Local Wireless Networks:" {
                        section = .otherNetworks
                        subsectionIndent = indent
                        networkIndent = -1
                        continue
                    }
                    if let kv = splitKeyValue(trimmed) {
                        let last = interfaces.count - 1
                        switch kv.key {
                        case "MAC Address":
                            interfaces[last].hardwareAddress = kv.value.isEmpty ? nil : kv.value
                        case "Country Code":
                            interfaces[last].countryCode = kv.value.isEmpty ? nil : kv.value
                        case "Status":
                            let low = kv.value.lowercased()
                            if low.contains("connected") && !low.contains("not connected") {
                                interfaces[last].isAssociated = true
                            } else if low.contains("off") {
                                interfaces[last].isPoweredOn = false
                            }
                        default:
                            break
                        }
                    }
                }
                continue
            }

            if section == .currentNetwork, !interfaces.isEmpty {
                let last = interfaces.count - 1
                if networkIndent < 0 && trimmed.hasSuffix(":") {
                    networkIndent = indent
                    let ssidName = String(trimmed.dropLast())
                    interfaces[last].isAssociated = true
                    if ssidName.lowercased() == "<redacted>" {
                        interfaces[last].isSSIDRedacted = true
                    } else if !ssidName.isEmpty {
                        interfaces[last].ssid = ssidName
                    }
                    continue
                }
                if let kv = splitKeyValue(trimmed) {
                    switch kv.key {
                    case "PHY Mode":
                        interfaces[last].phyMode = kv.value
                    case "BSSID":
                        if kv.value.lowercased() != "<redacted>" {
                            interfaces[last].bssid = kv.value
                        }
                    case "Channel":
                        interfaces[last].channel = parseChannelString(kv.value)
                    case "Country Code":
                        interfaces[last].countryCode = kv.value
                    case "Security":
                        interfaces[last].security = kv.value
                    case "Signal / Noise":
                        let sn = parseSignalNoise(kv.value)
                        interfaces[last].rssi = sn.rssi
                        interfaces[last].noise = sn.noise
                    case "Transmit Rate":
                        interfaces[last].txRateMbps = parseLeadingDouble(kv.value)
                    case "MCS Index":
                        interfaces[last].mcsIndex = parseLeadingInt(kv.value)
                    default:
                        break
                    }
                }
                continue
            }

            if section == .otherNetworks {
                if networkIndent < 0 && trimmed.hasSuffix(":") {
                    networkIndent = indent
                }
                if indent == networkIndent && trimmed.hasSuffix(":") {
                    let ssidName = String(trimmed.dropLast())
                    var net = MutableNetwork()
                    if ssidName.lowercased() == "<redacted>" {
                        net.isSSIDRedacted = true
                    } else if !ssidName.isEmpty {
                        net.ssid = ssidName
                    }
                    nearby.append(net)
                    continue
                }
                if indent > networkIndent && !nearby.isEmpty, let kv = splitKeyValue(trimmed) {
                    let last = nearby.count - 1
                    switch kv.key {
                    case "PHY Mode":
                        nearby[last].phyModes = kv.value
                            .split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespaces) }
                    case "BSSID":
                        if kv.value.lowercased() != "<redacted>" && !kv.value.isEmpty {
                            nearby[last].bssid = kv.value
                        }
                    case "Channel":
                        nearby[last].channel = parseChannelString(kv.value)
                    case "Country Code":
                        nearby[last].countryCode = kv.value
                    case "Security":
                        nearby[last].security = [kv.value]
                    case "Signal / Noise":
                        let sn = parseSignalNoise(kv.value)
                        nearby[last].rssi = sn.rssi
                        nearby[last].noise = sn.noise
                    default:
                        break
                    }
                }
            }
        }

        let builtInterfaces = interfaces.map { i in
            WiFiInterfaceSnapshot(
                interfaceName: i.name,
                hardwareAddress: i.hardwareAddress,
                isPoweredOn: i.isPoweredOn,
                isAssociated: i.isAssociated,
                ssid: i.ssid,
                isSSIDRedacted: i.isSSIDRedacted,
                bssid: i.bssid,
                countryCode: i.countryCode,
                interfaceMode: "Station",
                phyMode: i.phyMode,
                security: i.security,
                channel: i.channel,
                rssi: i.rssi,
                noise: i.noise,
                txRateMbps: i.txRateMbps,
                mcsIndex: i.mcsIndex
            )
        }

        let current = builtInterfaces.first(where: \.isAssociated)
        let builtNearby = nearby.map { n in
            let isCurrent = current?.bssid != nil && n.bssid != nil && current?.bssid?.lowercased() == n.bssid?.lowercased()
            return WiFiNetworkRecord(
                ssid: n.ssid,
                isSSIDRedacted: n.isSSIDRedacted,
                bssid: n.bssid,
                channel: n.channel,
                rssi: n.rssi,
                noise: n.noise,
                security: n.security,
                phyModes: n.phyModes,
                countryCode: n.countryCode,
                isCurrentNetwork: isCurrent
            )
        }

        return (builtInterfaces, builtNearby)
    }

    // MARK: - Linux `/proc/net/wireless`

    public static func parseLinuxProcWireless(_ text: String) -> [String: LinuxWirelessStat] {
        var result: [String: LinuxWirelessStat] = [:]
        for line in text.split(separator: "\n").dropFirst(2) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces)
            let cols = line[line.index(after: colon)...].split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard cols.count >= 4 else { continue }

            let linkQ = parseDotTrimmedDouble(cols[1]).map { Int($0.rounded()) }
            let rawLevel = parseDotTrimmedDouble(cols[2]).map { Int($0.rounded()) }
            let rawNoise = parseDotTrimmedDouble(cols[3]).map { Int($0.rounded()) }

            // `/proc/net/wireless` often reports -256 or 0 when noise floor is unavailable.
            let noise: Int? = (rawNoise != nil && rawNoise! < 0 && rawNoise! > -200) ? rawNoise : nil
            let rssi: Int? = (rawLevel != nil && rawLevel! < 0 && rawLevel! > -200) ? rawLevel : nil
            let missedBeacon = cols.count >= 10 ? parseDotTrimmedDouble(cols[9]).map { UInt64(max(0, $0)) } : nil

            result[name] = LinuxWirelessStat(
                interfaceName: name,
                linkQuality: linkQ,
                rssi: rssi,
                noise: noise,
                missedBeacons: missedBeacon
            )
        }
        return result
    }

    // MARK: - Linux `iw dev <iface> link`

    public static func parseLinuxIwLink(_ text: String, interfaceName: String) -> WiFiInterfaceSnapshot? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.lowercased().hasPrefix("not connected") {
            return WiFiInterfaceSnapshot(
                interfaceName: interfaceName,
                isPoweredOn: true,
                isAssociated: false
            )
        }

        var bssid: String?
        var ssid: String?
        var freqMHz: Int?
        var rssi: Int?
        var txRate: Double?
        var rxRate: Double?
        var widthMHz: Int?
        var mcs: Int?

        for rawLine in trimmed.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Connected to ") {
                let rest = line.dropFirst("Connected to ".count)
                bssid = rest.split(separator: " ").first.map(String.init)
            } else if line.hasPrefix("SSID:") {
                ssid = line.dropFirst("SSID:".count).trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("freq:") {
                freqMHz = Int(line.dropFirst("freq:".count).trimmingCharacters(in: .whitespaces).split(separator: ".").first ?? "")
            } else if line.hasPrefix("signal:") {
                let token = line.dropFirst("signal:".count).trimmingCharacters(in: .whitespaces).split(separator: " ").first
                rssi = token.flatMap { Int($0) }
            } else if line.hasPrefix("tx bitrate:") {
                let rest = line.dropFirst("tx bitrate:".count).trimmingCharacters(in: .whitespaces)
                txRate = rest.split(separator: " ").first.flatMap { Double($0) }
                if widthMHz == nil {
                    widthMHz = extractMHzWidth(from: rest)
                }
                if mcs == nil {
                    mcs = extractMCSIndex(from: rest)
                }
            } else if line.hasPrefix("rx bitrate:") {
                let rest = line.dropFirst("rx bitrate:".count).trimmingCharacters(in: .whitespaces)
                rxRate = rest.split(separator: " ").first.flatMap { Double($0) }
            }
        }

        let channel: WiFiChannel?
        if let freq = freqMHz, let info = frequencyToChannelAndBand(freq) {
            channel = WiFiChannel(number: info.channel, band: info.band, widthMHz: widthMHz, frequencyMHz: freq)
        } else {
            channel = nil
        }

        return WiFiInterfaceSnapshot(
            interfaceName: interfaceName,
            isPoweredOn: true,
            isAssociated: bssid != nil || ssid != nil || rssi != nil,
            ssid: ssid,
            bssid: bssid,
            interfaceMode: "Station",
            channel: channel,
            rssi: rssi,
            txRateMbps: txRate,
            rxRateMbps: rxRate,
            mcsIndex: mcs
        )
    }

    // MARK: - Linux `nmcli -t -e yes -f IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY dev wifi list`

    public static func parseLinuxNmcliWifiList(_ text: String) -> [WiFiNetworkRecord] {
        var networks: [WiFiNetworkRecord] = []

        for rawLine in text.split(separator: "\n") {
            let line = String(rawLine).trimmingCharacters(in: .newlines)
            if line.isEmpty { continue }
            let fields = splitEscapedColons(line)
            guard fields.count >= 8 else { continue }

            let inUse = fields[0].trimmingCharacters(in: .whitespaces) == "*"
            let ssidRaw = unescapeNmcli(fields[1]).trimmingCharacters(in: .whitespaces)
            let bssidRaw = unescapeNmcli(fields[2]).trimmingCharacters(in: .whitespaces)
            let chan = Int(fields[3].trimmingCharacters(in: .whitespaces))
            let freqMHz = Int(fields[4].split(separator: " ").first.map(String.init) ?? "")
            let signalPct = Int(fields[6].trimmingCharacters(in: .whitespaces))
            let secRaw = unescapeNmcli(fields[7]).trimmingCharacters(in: .whitespaces)

            let rssi: Int? = signalPct.map { Int((Double($0) / 2.0) - 100.0) }
            let channel: WiFiChannel?
            if let chan, chan > 0 {
                let band = WiFiBand.infer(channelNumber: chan, frequencyMHz: freqMHz)
                channel = WiFiChannel(number: chan, band: band, widthMHz: 20, frequencyMHz: freqMHz)
            } else if let freqMHz, let info = frequencyToChannelAndBand(freqMHz) {
                channel = WiFiChannel(number: info.channel, band: info.band, widthMHz: 20, frequencyMHz: freqMHz)
            } else {
                channel = nil
            }

            let security = secRaw.isEmpty || secRaw == "--"
                ? ["Open"]
                : secRaw.split(separator: " ").map(String.init)

            networks.append(WiFiNetworkRecord(
                ssid: ssidRaw.isEmpty ? nil : ssidRaw,
                bssid: bssidRaw.isEmpty ? nil : bssidRaw,
                channel: channel,
                rssi: rssi,
                security: security,
                isCurrentNetwork: inUse
            ))
        }

        return networks
    }

    // MARK: - Linux `iw dev <iface> scan`

    public static func parseLinuxIwScan(_ text: String, currentBSSID: String? = nil) -> [WiFiNetworkRecord] {
        struct Draft {
            var bssid: String?
            var ssid: String?
            var freqMHz: Int?
            var channelNumber: Int?
            var widthMHz: Int?
            var rssi: Int?
            var security: Set<String> = []
            var phyModes: Set<String> = []
            var hasSecurity = false
        }

        var drafts: [Draft] = []
        let normalizedCurrent = currentBSSID?.lowercased()

        for rawLine in text.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("BSS ") {
                let after = line.dropFirst(4)
                let mac = after.prefix { $0 != "(" && $0 != " " }
                drafts.append(Draft(bssid: String(mac)))
                continue
            }
            guard !drafts.isEmpty else { continue }
            let last = drafts.count - 1

            if line.hasPrefix("freq:") {
                drafts[last].freqMHz = Int(line.dropFirst(5).trimmingCharacters(in: .whitespaces).split(separator: ".").first ?? "")
            } else if line.hasPrefix("signal:") {
                let token = line.dropFirst(7).trimmingCharacters(in: .whitespaces).split(separator: " ").first
                drafts[last].rssi = token.flatMap { Double($0) }.map { Int($0.rounded()) }
            } else if line.hasPrefix("SSID:") {
                let name = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { drafts[last].ssid = name }
            } else if line.hasPrefix("* primary channel:") {
                drafts[last].channelNumber = Int(line.dropFirst("* primary channel:".count).trimmingCharacters(in: .whitespaces))
            } else if line.hasPrefix("DS Parameter set: channel ") {
                drafts[last].channelNumber = Int(line.dropFirst("DS Parameter set: channel ".count).trimmingCharacters(in: .whitespaces))
            } else if line.hasPrefix("* channel width:") {
                if let w = extractMHzWidth(from: line) {
                    drafts[last].widthMHz = w
                }
            } else if line.hasPrefix("RSN:") {
                drafts[last].hasSecurity = true
                drafts[last].security.insert("WPA2/WPA3")
            } else if line.hasPrefix("WPA:") {
                drafts[last].hasSecurity = true
                drafts[last].security.insert("WPA")
            } else if line.contains("Authentication suites:") && line.contains("SAE") {
                drafts[last].security.insert("WPA3")
            } else if line.contains("HE capabilities") {
                drafts[last].phyModes.insert("802.11ax")
            } else if line.contains("VHT capabilities") {
                drafts[last].phyModes.insert("802.11ac")
            } else if line.contains("HT capabilities") {
                drafts[last].phyModes.insert("802.11n")
            }
        }

        return drafts.map { d in
            let channel: WiFiChannel?
            if let freq = d.freqMHz, let info = frequencyToChannelAndBand(freq) {
                channel = WiFiChannel(
                    number: d.channelNumber ?? info.channel,
                    band: info.band,
                    widthMHz: d.widthMHz ?? 20,
                    frequencyMHz: freq
                )
            } else if let ch = d.channelNumber {
                channel = WiFiChannel(number: ch, band: WiFiBand.infer(channelNumber: ch), widthMHz: d.widthMHz ?? 20)
            } else {
                channel = nil
            }
            let secList = d.hasSecurity ? Array(d.security).sorted() : ["Open"]
            let isCurrent = normalizedCurrent != nil && d.bssid?.lowercased() == normalizedCurrent
            return WiFiNetworkRecord(
                ssid: d.ssid,
                bssid: d.bssid,
                channel: channel,
                rssi: d.rssi,
                security: secList,
                phyModes: Array(d.phyModes).sorted(),
                isCurrentNetwork: isCurrent
            )
        }
    }

    // MARK: - Private Parsing Helpers

    private static func parseDotTrimmedDouble(_ slice: Substring) -> Double? {
        let s = slice.trimmingCharacters(in: CharacterSet(charactersIn: ". \t"))
        return Double(s)
    }

    private static func splitEscapedColons(_ line: String) -> [String] {
        var fields: [String] = []
        var current = ""
        var escaped = false
        for ch in line {
            if escaped {
                current.append("\\")
                current.append(ch)
                escaped = false
            } else if ch == "\\" {
                escaped = true
            } else if ch == ":" {
                fields.append(current)
                current = ""
            } else {
                current.append(ch)
            }
        }
        if escaped { current.append("\\") }
        fields.append(current)
        return fields
    }

    private static func unescapeNmcli(_ value: String) -> String {
        value.replacingOccurrences(of: "\\:", with: ":")
            .replacingOccurrences(of: "\\\\", with: "\\")
    }

    private static func extractMHzWidth(from text: String) -> Int? {
        for candidate in [320, 160, 80, 40, 20] {
            if text.contains("\(candidate)MHz") || text.contains("\(candidate) MHz") {
                return candidate
            }
        }
        return nil
    }

    private static func extractMCSIndex(from text: String) -> Int? {
        let parts = text.split(separator: " ")
        for (idx, part) in parts.enumerated() where (part == "MCS" || part == "HE-MCS" || part == "VHT-MCS") && idx + 1 < parts.count {
            return Int(parts[idx + 1])
        }
        return nil
    }

    public static func frequencyToChannelAndBand(_ frequencyMHz: Int) -> (channel: Int, band: WiFiBand)? {
        if frequencyMHz == 2484 {
            return (14, .band2_4GHz)
        } else if frequencyMHz >= 2412 && frequencyMHz <= 2472 {
            return ((frequencyMHz - 2407) / 5, .band2_4GHz)
        } else if frequencyMHz >= 5000 && frequencyMHz < 5925 {
            return ((frequencyMHz - 5000) / 5, .band5GHz)
        } else if frequencyMHz == 5935 {
            return (2, .band6GHz)
        } else if frequencyMHz >= 5955 && frequencyMHz <= 7115 {
            return ((frequencyMHz - 5950) / 5, .band6GHz)
        }
        return nil
    }
}

public enum WiFiAnalyzer {
    private static let nonOverlapping2_4: Set<Int> = [1, 6, 11]
    private static let standard5GHzUNII1: [Int] = [36, 40, 44, 48]
    private static let standard5GHzUNII3: [Int] = [149, 153, 157, 161]
    private static let standard5GHzDFS: [Int] = [52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144]

    public static func analyze(
        interfaces: [WiFiInterfaceSnapshot],
        nearbyNetworks: [WiFiNetworkRecord],
        preferredInterfaceName: String? = nil,
        timestamp: Date = Date()
    ) -> WiFiAnalysisReport {
        guard !interfaces.isEmpty else {
            return WiFiAnalysisReport(
                timestamp: timestamp,
                isWiFiSupported: false,
                currentInterface: nil,
                allInterfaces: [],
                nearbyNetworks: [],
                channelUtilization: [],
                healthScore: 0,
                findings: [
                    NetworkDiagnosticFinding(
                        id: "wifi.unsupported",
                        severity: .info,
                        domain: .wifi,
                        title: "No Wi-Fi interface detected",
                        detail: "This host does not expose an active 802.11 wireless interface.",
                        recommendation: "Use `limen net analyze` or `limen nm` to monitor wired and loopback interfaces."
                    ),
                ]
            )
        }

        let current: WiFiInterfaceSnapshot?
        if let preferredInterfaceName {
            current = interfaces.first(where: { $0.interfaceName == preferredInterfaceName }) ?? interfaces.first
        } else {
            current = interfaces.first(where: \.isAssociated) ?? interfaces.first
        }

        // Exclude our own currently associated AP from interference counts when BSSID matches.
        let currentBSSID = current?.bssid?.lowercased()
        let peers = nearbyNetworks.filter { net in
            if net.isCurrentNetwork { return false }
            if let currentBSSID, let bssid = net.bssid?.lowercased(), bssid == currentBSSID {
                return false
            }
            return true
        }

        var utilization: [WiFiChannelUtilization] = []

        // 2.4 GHz analysis across channels 1, 6, 11 plus any occupied channels.
        let has2_4 = peers.contains(where: { $0.channel?.band == .band2_4GHz }) || current?.channel?.band == .band2_4GHz
        var rec2_4: Int?
        if has2_4 {
            var channels2_4 = nonOverlapping2_4
            for net in peers where net.channel?.band == .band2_4GHz {
                if let ch = net.channel?.number, (1...14).contains(ch) {
                    channels2_4.insert(ch)
                }
            }
            if let cur = current?.channel, cur.band == .band2_4GHz {
                channels2_4.insert(cur.number)
            }

            var band2_4Utils = channels2_4.sorted().map { ch in
                computeChannelUtilization(
                    band: .band2_4GHz,
                    candidateChannel: ch,
                    peers: peers.filter { $0.channel?.band == .band2_4GHz },
                    currentChannel: current?.channel,
                    isNonOverlappingStandard: nonOverlapping2_4.contains(ch)
                )
            }

            let best2_4 = band2_4Utils
                .filter { nonOverlapping2_4.contains($0.channelNumber) }
                .min { a, b in
                    if a.congestionScore != b.congestionScore { return a.congestionScore < b.congestionScore }
                    return a.channelNumber < b.channelNumber
                }
            rec2_4 = best2_4?.channelNumber
            if let rec2_4 {
                band2_4Utils = band2_4Utils.map { u in
                    WiFiChannelUtilization(
                        band: u.band,
                        channelNumber: u.channelNumber,
                        coChannelNetworkCount: u.coChannelNetworkCount,
                        overlappingNetworkCount: u.overlappingNetworkCount,
                        strongestRSSI: u.strongestRSSI,
                        congestionScore: u.congestionScore,
                        isCurrentChannel: u.isCurrentChannel,
                        isRecommended: u.channelNumber == rec2_4,
                        isNonOverlappingStandard: u.isNonOverlappingStandard
                    )
                }
            }
            utilization.append(contentsOf: band2_4Utils)
        }

        // 5 GHz analysis (prefer non-DFS UNII-1 & UNII-3 for recommendation).
        let has5 = peers.contains(where: { $0.channel?.band == .band5GHz }) || current?.channel?.band == .band5GHz
        var rec5: Int?
        if has5 {
            var channels5 = Set(standard5GHzUNII1 + standard5GHzUNII3)
            for net in peers where net.channel?.band == .band5GHz {
                if let ch = net.channel?.number, ch > 0 { channels5.insert(ch) }
            }
            if let cur = current?.channel, cur.band == .band5GHz {
                channels5.insert(cur.number)
            }

            var band5Utils = channels5.sorted().map { ch in
                computeChannelUtilization(
                    band: .band5GHz,
                    candidateChannel: ch,
                    peers: peers.filter { $0.channel?.band == .band5GHz },
                    currentChannel: current?.channel,
                    isNonOverlappingStandard: !WiFiBand.isDFSChannel(ch, band: .band5GHz)
                )
            }

            let nonDFSCandidates = band5Utils.filter { !WiFiBand.isDFSChannel($0.channelNumber, band: .band5GHz) }
            let preferredPool = nonDFSCandidates.isEmpty ? band5Utils : nonDFSCandidates
            let best5 = preferredPool.min { a, b in
                if a.congestionScore != b.congestionScore { return a.congestionScore < b.congestionScore }
                return a.channelNumber < b.channelNumber
            }
            rec5 = best5?.channelNumber
            if let rec5 {
                band5Utils = band5Utils.map { u in
                    WiFiChannelUtilization(
                        band: u.band,
                        channelNumber: u.channelNumber,
                        coChannelNetworkCount: u.coChannelNetworkCount,
                        overlappingNetworkCount: u.overlappingNetworkCount,
                        strongestRSSI: u.strongestRSSI,
                        congestionScore: u.congestionScore,
                        isCurrentChannel: u.isCurrentChannel,
                        isRecommended: u.channelNumber == rec5,
                        isNonOverlappingStandard: u.isNonOverlappingStandard
                    )
                }
            }
            utilization.append(contentsOf: band5Utils)
        }

        // 6 GHz analysis (only if present).
        let peers6 = peers.filter { $0.channel?.band == .band6GHz }
        let has6 = !peers6.isEmpty || current?.channel?.band == .band6GHz
        var rec6: Int?
        if has6 {
            var channels6: Set<Int> = [5, 21, 37, 53, 69, 85, 101]
            for net in peers6 {
                if let ch = net.channel?.number, ch > 0 { channels6.insert(ch) }
            }
            if let cur = current?.channel, cur.band == .band6GHz {
                channels6.insert(cur.number)
            }
            var band6Utils = channels6.sorted().map { ch in
                computeChannelUtilization(
                    band: .band6GHz,
                    candidateChannel: ch,
                    peers: peers6,
                    currentChannel: current?.channel,
                    isNonOverlappingStandard: (ch - 5) % 16 == 0
                )
            }
            let best6 = band6Utils.min { a, b in
                if a.congestionScore != b.congestionScore { return a.congestionScore < b.congestionScore }
                return a.channelNumber < b.channelNumber
            }
            rec6 = best6?.channelNumber
            if let rec6 {
                band6Utils = band6Utils.map { u in
                    WiFiChannelUtilization(
                        band: u.band,
                        channelNumber: u.channelNumber,
                        coChannelNetworkCount: u.coChannelNetworkCount,
                        overlappingNetworkCount: u.overlappingNetworkCount,
                        strongestRSSI: u.strongestRSSI,
                        congestionScore: u.congestionScore,
                        isCurrentChannel: u.isCurrentChannel,
                        isRecommended: u.channelNumber == rec6,
                        isNonOverlappingStandard: u.isNonOverlappingStandard
                    )
                }
            }
            utilization.append(contentsOf: band6Utils)
        }

        // Generate actionable RF findings and health score.
        let (findings, score) = evaluateFindingsAndScore(
            current: current,
            nearby: peers,
            utilization: utilization,
            rec2_4: rec2_4,
            rec5: rec5
        )

        return WiFiAnalysisReport(
            timestamp: timestamp,
            isWiFiSupported: true,
            currentInterface: current,
            allInterfaces: interfaces,
            nearbyNetworks: nearbyNetworks.sorted { ($0.rssi ?? -120) > ($1.rssi ?? -120) },
            channelUtilization: utilization,
            recommended2_4GHzChannel: rec2_4,
            recommended5GHzChannel: rec5,
            recommended6GHzChannel: rec6,
            healthScore: score,
            findings: findings
        )
    }

    // MARK: - Overlap & Congestion Math

    private static func computeChannelUtilization(
        band: WiFiBand,
        candidateChannel: Int,
        peers: [WiFiNetworkRecord],
        currentChannel: WiFiChannel?,
        isNonOverlappingStandard: Bool
    ) -> WiFiChannelUtilization {
        var coCount = 0
        var overlapCount = 0
        var strongest: Int?
        var rawScore = 0.0

        for net in peers {
            guard let netCh = net.channel else { continue }
            let weight = signalWeight(rssi: net.rssi)

            if band == .band2_4GHz {
                let candidateCenter = 2407 + 5 * candidateChannel
                let peerCenter = netCh.frequencyMHz ?? (netCh.number == 14 ? 2484 : 2407 + 5 * netCh.number)
                let peerHalf = ((netCh.widthMHz ?? 20) / 2) + 1
                let candHalf = 11 // 20 MHz channel span ±11 MHz

                let low = max(candidateCenter - candHalf, peerCenter - peerHalf)
                let high = min(candidateCenter + candHalf, peerCenter + peerHalf)
                let overlapMHz = max(0, high - low)

                if netCh.number == candidateChannel {
                    coCount += 1
                    overlapCount += 1
                    rawScore += weight * 25.0
                } else if overlapMHz > 0 {
                    overlapCount += 1
                    let fraction = Double(overlapMHz) / 22.0
                    let adjacentPenalty = (abs(netCh.number - candidateChannel) <= 4) ? 1.25 : 1.0
                    rawScore += weight * 25.0 * fraction * adjacentPenalty
                } else {
                    continue
                }
            } else {
                // 5 GHz / 6 GHz bonded block overlap (20 / 40 / 80 / 160 MHz).
                let peerBlock = bondedBlockRange(channel: netCh.number, widthMHz: netCh.widthMHz ?? 20, band: band)
                let candFreq = WiFiBand.frequencyMHz(forChannel: candidateChannel, band: band) ?? 0
                let candLow = candFreq - 10
                let candHigh = candFreq + 10

                let overlap = max(0, min(candHigh, peerBlock.high) - max(candLow, peerBlock.low))
                if netCh.number == candidateChannel {
                    coCount += 1
                    overlapCount += 1
                    rawScore += weight * 22.0
                } else if overlap > 0 {
                    overlapCount += 1
                    let fraction = Double(overlap) / 20.0
                    rawScore += weight * 18.0 * fraction
                } else {
                    continue
                }
            }

            if let r = net.rssi {
                if let cur = strongest {
                    strongest = max(cur, r)
                } else {
                    strongest = r
                }
            }
        }

        let isCurrent = currentChannel?.band == band && currentChannel?.number == candidateChannel
        return WiFiChannelUtilization(
            band: band,
            channelNumber: candidateChannel,
            coChannelNetworkCount: coCount,
            overlappingNetworkCount: overlapCount,
            strongestRSSI: strongest,
            congestionScore: min(100.0, rawScore),
            isCurrentChannel: isCurrent,
            isRecommended: false,
            isNonOverlappingStandard: isNonOverlappingStandard
        )
    }

    private static func signalWeight(rssi: Int?) -> Double {
        guard let rssi, rssi < 0 else { return 0.45 }
        // Stronger nearby APs cause much more airtime contention.
        let clamped = max(-95, min(-30, rssi))
        return 0.2 + (Double(clamped + 95) / 65.0) * 1.1
    }

    private static func bondedBlockRange(channel: Int, widthMHz: Int, band: WiFiBand) -> (low: Int, high: Int) {
        let freq = WiFiBand.frequencyMHz(forChannel: channel, band: band) ?? 0
        guard widthMHz > 20 else {
            return (freq - 10, freq + 10)
        }
        // Standard 5 GHz 40/80/160 MHz channel blocks around primary channel.
        if band == .band5GHz {
            let blocks80: [[Int]] = [
                [36, 40, 44, 48],
                [52, 56, 60, 64],
                [100, 104, 108, 112],
                [116, 120, 124, 128],
                [132, 136, 140, 144],
                [149, 153, 157, 161],
            ]
            if widthMHz >= 80, let block = blocks80.first(where: { $0.contains(channel) }) {
                let firstFreq = WiFiBand.frequencyMHz(forChannel: block.first!, band: band) ?? freq
                let lastFreq = WiFiBand.frequencyMHz(forChannel: block.last!, band: band) ?? freq
                return (firstFreq - 10, lastFreq + 10)
            }
        }
        let half = widthMHz / 2
        return (freq - half, freq + half)
    }

    // MARK: - Findings & Score

    private static func evaluateFindingsAndScore(
        current: WiFiInterfaceSnapshot?,
        nearby: [WiFiNetworkRecord],
        utilization: [WiFiChannelUtilization],
        rec2_4: Int?,
        rec5: Int?
    ) -> ([NetworkDiagnosticFinding], Int) {
        var findings: [NetworkDiagnosticFinding] = []
        var score = 100

        guard let current else {
            return ([], 0)
        }

        if !current.isPoweredOn {
            findings.append(NetworkDiagnosticFinding(
                id: "wifi.powered_off",
                severity: .critical,
                domain: .wifi,
                title: "Wi-Fi radio is turned off",
                detail: "Interface \(current.interfaceName) is powered off.",
                recommendation: "Enable Wi-Fi to restore wireless connectivity."
            ))
            return (findings, 0)
        }

        if !current.isAssociated {
            findings.append(NetworkDiagnosticFinding(
                id: "wifi.disconnected",
                severity: .warning,
                domain: .wifi,
                title: "Wi-Fi interface is not associated",
                detail: "Interface \(current.interfaceName) is powered on but not connected to an access point.",
                recommendation: "Connect to a known network or run `limen wifi scan` to inspect nearby APs."
            ))
            return (findings, 25)
        }

        if current.isSSIDRedacted {
            findings.append(NetworkDiagnosticFinding(
                id: "wifi.ssid_redacted",
                severity: .info,
                domain: .wifi,
                title: "SSID/BSSID redacted by OS privacy policy",
                detail: "macOS hides SSID and BSSID values from binaries without Location Services authorization.",
                recommendation: "Signal, noise, channel, PHY mode, and congestion metrics still work; grant Location Services to the signed app for full network names."
            ))
        }

        if let rssi = current.rssi {
            if rssi < -75 {
                score -= 35
                findings.append(NetworkDiagnosticFinding(
                    id: "wifi.signal_poor",
                    severity: .critical,
                    domain: .wifi,
                    title: "Very weak Wi-Fi signal (\(rssi) dBm)",
                    detail: "RSSI below -75 dBm frequently causes packet loss, stalls, and low MCS rates.",
                    recommendation: "Move closer to the access point, reduce wall obstructions, or add a mesh node."
                ))
            } else if rssi < -67 {
                score -= 18
                findings.append(NetworkDiagnosticFinding(
                    id: "wifi.signal_weak",
                    severity: .warning,
                    domain: .wifi,
                    title: "Weak Wi-Fi signal (\(rssi) dBm)",
                    detail: "Signal is below the -67 dBm threshold recommended for reliable video calls and low jitter.",
                    recommendation: "Reposition closer to the router or switch to a closer access point."
                ))
            } else {
                findings.append(NetworkDiagnosticFinding(
                    id: "wifi.signal_ok",
                    severity: .ok,
                    domain: .wifi,
                    title: "Healthy Wi-Fi signal (\(rssi) dBm, \(current.quality.rawValue))",
                    detail: current.snr.map { "SNR is \($0) dB (noise \(current.noise ?? 0) dBm)." } ?? "Signal level is within healthy bounds."
                ))
            }
        }

        if let snr = current.snr, snr < 15 {
            score -= 22
            findings.append(NetworkDiagnosticFinding(
                id: "wifi.low_snr",
                severity: .critical,
                domain: .wifi,
                title: "Low Signal-to-Noise Ratio (\(snr) dB)",
                detail: "High noise floor (\(current.noise ?? 0) dBm) relative to signal (\(current.rssi ?? 0) dBm) degrades link reliability.",
                recommendation: "Change to a cleaner channel or move away from RF interference sources."
            ))
        } else if let snr = current.snr, snr < 22 {
            score -= 10
            findings.append(NetworkDiagnosticFinding(
                id: "wifi.fair_snr",
                severity: .warning,
                domain: .wifi,
                title: "Moderate Signal-to-Noise Ratio (\(snr) dB)",
                detail: "SNR below 22 dB limits maximum modulation rates.",
                recommendation: "Consider switching to a less congested 5 GHz or 6 GHz channel."
            ))
        }

        if let ch = current.channel {
            if ch.band == .band2_4GHz && !nonOverlapping2_4.contains(ch.number) {
                score -= 15
                let target = rec2_4 ?? 1
                findings.append(NetworkDiagnosticFinding(
                    id: "wifi.non_standard_2_4",
                    severity: .warning,
                    domain: .wifi,
                    title: "Overlapping 2.4 GHz channel (\(ch.number))",
                    detail: "Channel \(ch.number) suffers adjacent-channel interference with standard channels 1, 6, and 11.",
                    recommendation: "Configure your router to use non-overlapping channel \(target) (or move to 5 GHz / 6 GHz)."
                ))
            }

            if let curUtil = utilization.first(where: { $0.band == ch.band && $0.channelNumber == ch.number }) {
                let recChannel = (ch.band == .band2_4GHz) ? rec2_4 : (ch.band == .band5GHz ? rec5 : nil)
                if curUtil.congestionScore >= 60 {
                    score -= 18
                    let recHint = recChannel.flatMap { $0 != ch.number ? "Channel \($0) is cleaner on \(ch.band.rawValue)." : nil }
                    findings.append(NetworkDiagnosticFinding(
                        id: "wifi.channel_congested",
                        severity: .warning,
                        domain: .wifi,
                        title: "High congestion on \(ch.displayString)",
                        detail: "\(curUtil.overlappingNetworkCount) overlapping AP(s) (\(curUtil.coChannelNetworkCount) co-channel), congestion score \(Int(curUtil.congestionScore.rounded()))/100.",
                        recommendation: recHint ?? "Reduce channel width or move clients to a 5 GHz / 6 GHz band."
                    ))
                } else if let recChannel, recChannel != ch.number,
                          let recUtil = utilization.first(where: { $0.band == ch.band && $0.channelNumber == recChannel }),
                          curUtil.congestionScore - recUtil.congestionScore >= 20 {
                    score -= 8
                    findings.append(NetworkDiagnosticFinding(
                        id: "wifi.channel_suboptimal",
                        severity: .info,
                        domain: .wifi,
                        title: "Cleaner channel available on \(ch.band.rawValue)",
                        detail: "Current channel \(ch.number) scores \(Int(curUtil.congestionScore.rounded()))/100 vs channel \(recChannel) at \(Int(recUtil.congestionScore.rounded()))/100.",
                        recommendation: "Switch the access point to channel \(recChannel) to reduce contention."
                    ))
                }
            }

            if ch.band == .band2_4GHz && nearby.contains(where: { $0.channel?.band == .band5GHz || $0.channel?.band == .band6GHz }) {
                score -= 5
                findings.append(NetworkDiagnosticFinding(
                    id: "wifi.prefer_5ghz",
                    severity: .info,
                    domain: .wifi,
                    title: "Connected on 2.4 GHz while 5/6 GHz APs are in range",
                    detail: "2.4 GHz has fewer non-overlapping channels and higher contention than 5 GHz / 6 GHz.",
                    recommendation: "Connect to your router's 5 GHz or 6 GHz band if signal strength permits."
                ))
            }
        }

        if let tx = current.txRateMbps, tx > 0 && tx < 50 {
            score -= 15
            findings.append(NetworkDiagnosticFinding(
                id: "wifi.low_tx_rate",
                severity: .warning,
                domain: .wifi,
                title: "Low PHY transmit rate (\(String(format: "%.0f", tx)) Mbps)",
                detail: "Low link rate caps real-world throughput even on a fast ISP plan.",
                recommendation: "Check signal strength, channel width, and interference on the current channel."
            ))
        }

        if let sec = current.security?.lowercased() {
            if sec == "none" || sec == "open" || sec.contains("wep") {
                score -= 20
                findings.append(NetworkDiagnosticFinding(
                    id: "wifi.weak_security",
                    severity: .critical,
                    domain: .wifi,
                    title: "Insecure Wi-Fi encryption (\(current.security ?? "Open"))",
                    detail: "Open and WEP wireless networks expose traffic to passive eavesdropping.",
                    recommendation: "Switch to WPA2-Personal (AES) or WPA3-Personal."
                ))
            }
        }

        return (findings.sorted { $0.severity > $1.severity }, max(0, min(100, score)))
    }
}
