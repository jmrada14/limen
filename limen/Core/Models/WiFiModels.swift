//
//  WiFiModels.swift
//  limen
//
//  Models for Wi-Fi link inspection, nearby scanning, and RF channel congestion analysis.
//

import Foundation

public enum WiFiBand: String, Sendable, Codable, CaseIterable {
    case band2_4GHz = "2.4 GHz"
    case band5GHz = "5 GHz"
    case band6GHz = "6 GHz"
    case unknown = "Unknown"

    public static func infer(channelNumber: Int, frequencyMHz: Int? = nil) -> WiFiBand {
        if let freq = frequencyMHz {
            if freq >= 2400 && freq < 2500 { return .band2_4GHz }
            if freq >= 4900 && freq < 5925 { return .band5GHz }
            if freq >= 5925 && freq <= 7125 { return .band6GHz }
        }
        if (1...14).contains(channelNumber) {
            return .band2_4GHz
        }
        if (32...177).contains(channelNumber) {
            return .band5GHz
        }
        if (1...233).contains(channelNumber) && frequencyMHz == nil {
            // Note: 6 GHz channels overlap numbers with 2.4/5 GHz unless band/frequency is specified.
            return .unknown
        }
        return .unknown
    }

    public static func frequencyMHz(forChannel channel: Int, band: WiFiBand) -> Int? {
        switch band {
        case .band2_4GHz:
            guard (1...14).contains(channel) else { return nil }
            return channel == 14 ? 2484 : 2407 + 5 * channel
        case .band5GHz:
            guard channel > 0 else { return nil }
            return 5000 + 5 * channel
        case .band6GHz:
            guard (1...233).contains(channel) else { return nil }
            return channel == 2 ? 5935 : 5950 + 5 * channel
        case .unknown:
            return nil
        }
    }

    public static func isDFSChannel(_ channel: Int, band: WiFiBand) -> Bool {
        band == .band5GHz && (52...144).contains(channel)
    }
}

public enum WiFiSignalQuality: String, Sendable, Codable {
    case excellent = "Excellent"
    case good = "Good"
    case fair = "Fair"
    case weak = "Weak"
    case poor = "Poor"
    case disconnected = "Disconnected"

    public static func percentage(rssi: Int?) -> Int {
        guard let rssi, rssi < 0 else { return 0 }
        return min(100, max(0, 2 * (rssi + 100)))
    }

    public static func rating(rssi: Int?, snr: Int? = nil) -> WiFiSignalQuality {
        guard let rssi, rssi < 0 else { return .disconnected }
        if rssi >= -50 { return .excellent }
        if rssi >= -60 {
            if let snr, snr < 20 { return .fair }
            return .good
        }
        if rssi >= -67 {
            if let snr, snr < 15 { return .weak }
            return .fair
        }
        if rssi >= -75 { return .weak }
        return .poor
    }
}

public struct WiFiChannel: Hashable, Sendable, Codable {
    public let number: Int
    public let band: WiFiBand
    public let widthMHz: Int?
    public let frequencyMHz: Int?
    public let isDFS: Bool

    public init(
        number: Int,
        band: WiFiBand,
        widthMHz: Int? = nil,
        frequencyMHz: Int? = nil,
        isDFS: Bool? = nil
    ) {
        self.number = number
        self.band = band
        self.widthMHz = widthMHz
        self.frequencyMHz = frequencyMHz ?? WiFiBand.frequencyMHz(forChannel: number, band: band)
        self.isDFS = isDFS ?? WiFiBand.isDFSChannel(number, band: band)
    }

    public var displayString: String {
        var parts: [String] = []
        if band != .unknown { parts.append(band.rawValue) }
        if let widthMHz { parts.append("\(widthMHz) MHz") }
        if isDFS { parts.append("DFS") }
        if parts.isEmpty {
            return "Ch \(number)"
        }
        return "Ch \(number) (\(parts.joined(separator: ", ")))"
    }
}

public struct WiFiInterfaceSnapshot: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let interfaceName: String
    public let hardwareAddress: String?
    public let isPoweredOn: Bool
    public let isAssociated: Bool
    public let ssid: String?
    public let isSSIDRedacted: Bool
    public let bssid: String?
    public let countryCode: String?
    public let interfaceMode: String?
    public let phyMode: String?
    public let security: String?
    public let channel: WiFiChannel?
    public let rssi: Int?
    public let noise: Int?
    public let snr: Int?
    public let signalQualityPercent: Int
    public let quality: WiFiSignalQuality
    public let txRateMbps: Double?
    public let rxRateMbps: Double?
    public let mcsIndex: Int?
    public let txPowerMw: Int?
    public let txRetries: UInt64?
    public let missedBeacons: UInt64?

    public init(
        interfaceName: String,
        hardwareAddress: String? = nil,
        isPoweredOn: Bool = true,
        isAssociated: Bool = false,
        ssid: String? = nil,
        isSSIDRedacted: Bool = false,
        bssid: String? = nil,
        countryCode: String? = nil,
        interfaceMode: String? = nil,
        phyMode: String? = nil,
        security: String? = nil,
        channel: WiFiChannel? = nil,
        rssi: Int? = nil,
        noise: Int? = nil,
        txRateMbps: Double? = nil,
        rxRateMbps: Double? = nil,
        mcsIndex: Int? = nil,
        txPowerMw: Int? = nil,
        txRetries: UInt64? = nil,
        missedBeacons: UInt64? = nil
    ) {
        self.id = interfaceName
        self.interfaceName = interfaceName
        self.hardwareAddress = hardwareAddress
        self.isPoweredOn = isPoweredOn
        self.isAssociated = isAssociated
        self.ssid = ssid
        self.isSSIDRedacted = isSSIDRedacted
        self.bssid = bssid
        self.countryCode = countryCode
        self.interfaceMode = interfaceMode
        self.phyMode = phyMode
        self.security = security
        self.channel = channel
        self.rssi = rssi
        self.noise = noise
        let computedSNR: Int?
        if let rssi, let noise, rssi < 0, noise < 0 {
            computedSNR = rssi - noise
        } else {
            computedSNR = nil
        }
        self.snr = computedSNR
        self.signalQualityPercent = isAssociated ? WiFiSignalQuality.percentage(rssi: rssi) : 0
        self.quality = isAssociated ? WiFiSignalQuality.rating(rssi: rssi, snr: computedSNR) : .disconnected
        self.txRateMbps = txRateMbps
        self.rxRateMbps = rxRateMbps
        self.mcsIndex = mcsIndex
        self.txPowerMw = txPowerMw
        self.txRetries = txRetries
        self.missedBeacons = missedBeacons
    }

    public var displaySSID: String {
        if let ssid, !ssid.isEmpty {
            return ssid
        }
        if isSSIDRedacted {
            return "<redacted>"
        }
        return isAssociated ? "<hidden/unknown>" : "(not associated)"
    }
}

public struct WiFiNetworkRecord: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let ssid: String?
    public let isSSIDRedacted: Bool
    public let bssid: String?
    public let channel: WiFiChannel?
    public let rssi: Int?
    public let noise: Int?
    public let snr: Int?
    public let signalQualityPercent: Int
    public let quality: WiFiSignalQuality
    public let security: [String]
    public let phyModes: [String]
    public let beaconIntervalMs: Int?
    public let countryCode: String?
    public let isIBSS: Bool
    public let isCurrentNetwork: Bool

    public init(
        id: String? = nil,
        ssid: String? = nil,
        isSSIDRedacted: Bool = false,
        bssid: String? = nil,
        channel: WiFiChannel? = nil,
        rssi: Int? = nil,
        noise: Int? = nil,
        security: [String] = [],
        phyModes: [String] = [],
        beaconIntervalMs: Int? = nil,
        countryCode: String? = nil,
        isIBSS: Bool = false,
        isCurrentNetwork: Bool = false
    ) {
        let fallbackID = "\(bssid ?? ssid ?? "hidden")_\(channel?.band.rawValue ?? "u")_\(channel?.number ?? 0)_\(rssi ?? 0)"
        self.id = id ?? fallbackID
        self.ssid = ssid
        self.isSSIDRedacted = isSSIDRedacted
        self.bssid = bssid
        self.channel = channel
        self.rssi = rssi
        self.noise = noise
        let computedSNR: Int?
        if let rssi, let noise, rssi < 0, noise < 0 {
            computedSNR = rssi - noise
        } else {
            computedSNR = nil
        }
        self.snr = computedSNR
        self.signalQualityPercent = WiFiSignalQuality.percentage(rssi: rssi)
        self.quality = WiFiSignalQuality.rating(rssi: rssi, snr: computedSNR)
        self.security = security
        self.phyModes = phyModes
        self.beaconIntervalMs = beaconIntervalMs
        self.countryCode = countryCode
        self.isIBSS = isIBSS
        self.isCurrentNetwork = isCurrentNetwork
    }

    public var displaySSID: String {
        if let ssid, !ssid.isEmpty { return ssid }
        if isSSIDRedacted { return "<redacted>" }
        return "<hidden>"
    }
}

public struct WiFiChannelUtilization: Identifiable, Hashable, Sendable, Codable {
    public let id: String
    public let band: WiFiBand
    public let channelNumber: Int
    public let coChannelNetworkCount: Int
    public let overlappingNetworkCount: Int
    public let strongestRSSI: Int?
    public let congestionScore: Double
    public let isCurrentChannel: Bool
    public let isRecommended: Bool
    public let isNonOverlappingStandard: Bool

    public init(
        band: WiFiBand,
        channelNumber: Int,
        coChannelNetworkCount: Int,
        overlappingNetworkCount: Int,
        strongestRSSI: Int? = nil,
        congestionScore: Double,
        isCurrentChannel: Bool = false,
        isRecommended: Bool = false,
        isNonOverlappingStandard: Bool = false
    ) {
        self.id = "\(band.rawValue)-\(channelNumber)"
        self.band = band
        self.channelNumber = channelNumber
        self.coChannelNetworkCount = coChannelNetworkCount
        self.overlappingNetworkCount = overlappingNetworkCount
        self.strongestRSSI = strongestRSSI
        self.congestionScore = congestionScore
        self.isCurrentChannel = isCurrentChannel
        self.isRecommended = isRecommended
        self.isNonOverlappingStandard = isNonOverlappingStandard
    }
}

public struct WiFiAnalysisReport: Sendable, Codable {
    public let timestamp: Date
    public let isWiFiSupported: Bool
    public let currentInterface: WiFiInterfaceSnapshot?
    public let allInterfaces: [WiFiInterfaceSnapshot]
    public let nearbyNetworks: [WiFiNetworkRecord]
    public let channelUtilization: [WiFiChannelUtilization]
    public let recommended2_4GHzChannel: Int?
    public let recommended5GHzChannel: Int?
    public let recommended6GHzChannel: Int?
    public let healthScore: Int
    public let findings: [NetworkDiagnosticFinding]

    public init(
        timestamp: Date = Date(),
        isWiFiSupported: Bool,
        currentInterface: WiFiInterfaceSnapshot? = nil,
        allInterfaces: [WiFiInterfaceSnapshot] = [],
        nearbyNetworks: [WiFiNetworkRecord] = [],
        channelUtilization: [WiFiChannelUtilization] = [],
        recommended2_4GHzChannel: Int? = nil,
        recommended5GHzChannel: Int? = nil,
        recommended6GHzChannel: Int? = nil,
        healthScore: Int = 0,
        findings: [NetworkDiagnosticFinding] = []
    ) {
        self.timestamp = timestamp
        self.isWiFiSupported = isWiFiSupported
        self.currentInterface = currentInterface
        self.allInterfaces = allInterfaces
        self.nearbyNetworks = nearbyNetworks
        self.channelUtilization = channelUtilization
        self.recommended2_4GHzChannel = recommended2_4GHzChannel
        self.recommended5GHzChannel = recommended5GHzChannel
        self.recommended6GHzChannel = recommended6GHzChannel
        self.healthScore = healthScore
        self.findings = findings
    }
}
