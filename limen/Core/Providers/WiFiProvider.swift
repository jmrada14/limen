//
//  WiFiProvider.swift
//  limen
//
//  Cross-platform implementation of WiFiProviding:
//  - macOS: CoreWLAN in-process (rawValue enum translation) + 10s-cached system_profiler fallback
//  - Linux: zero-subprocess /sys/class/net + /proc/net/wireless + optional iw / nmcli
//

import Foundation
#if os(macOS) && canImport(CoreWLAN)
import CoreWLAN
#endif

public final class WiFiProvider: WiFiProviding, @unchecked Sendable {
    public typealias InterfacesLoader = @Sendable () -> [WiFiInterfaceSnapshot]
    public typealias NearbyScanner = @Sendable (_ interfaceName: String?) -> [WiFiNetworkRecord]

    private let lock = NSLock()
    private let customInterfacesLoader: InterfacesLoader?
    private let customNearbyScanner: NearbyScanner?

    private var cachedProfiler: (timestamp: Date, interfaces: [WiFiInterfaceSnapshot], nearby: [WiFiNetworkRecord])?
    private let profilerTTL: TimeInterval = 10.0

    public init() {
        self.customInterfacesLoader = nil
        self.customNearbyScanner = nil
    }

    /// Injectable initializer for unit testing without wireless hardware.
    public init(
        interfacesLoader: @escaping InterfacesLoader,
        nearbyScanner: @escaping NearbyScanner
    ) {
        self.customInterfacesLoader = interfacesLoader
        self.customNearbyScanner = nearbyScanner
    }

    // MARK: - WiFiProviding

    public func isWiFiAvailable() async -> Bool {
        let ifaces = await listWiFiInterfaces()
        return !ifaces.isEmpty
    }

    public func currentLink(interfaceName: String? = nil) async -> WiFiInterfaceSnapshot? {
        let ifaces = await listWiFiInterfaces()
        if let interfaceName {
            return ifaces.first(where: { $0.interfaceName == interfaceName })
        }
        return ifaces.first(where: \.isAssociated) ?? ifaces.first
    }

    public func listWiFiInterfaces() async -> [WiFiInterfaceSnapshot] {
        if let loader = customInterfacesLoader {
            return loader()
        }
        return await Task.detached(priority: .userInitiated) {
            self.fetchInterfaces()
        }.value
    }

    public func scanNearbyNetworks(interfaceName: String? = nil) async -> [WiFiNetworkRecord] {
        if let scanner = customNearbyScanner {
            return scanner(interfaceName)
        }
        return await Task.detached(priority: .userInitiated) {
            self.fetchNearbyNetworks(interfaceName: interfaceName)
        }.value
    }

    public func analyzeWiFi(interfaceName: String? = nil, performScan: Bool = true) async -> WiFiAnalysisReport {
        if customInterfacesLoader != nil || customNearbyScanner != nil {
            let ifaces = await listWiFiInterfaces()
            let nearby = performScan ? await scanNearbyNetworks(interfaceName: interfaceName) : []
            return WiFiAnalyzer.analyze(
                interfaces: ifaces,
                nearbyNetworks: nearby,
                preferredInterfaceName: interfaceName
            )
        }

        return await Task.detached(priority: .userInitiated) {
            var ifaces = self.fetchInterfaces()
            var nearby = performScan ? self.fetchNearbyNetworks(interfaceName: interfaceName) : []

            #if os(macOS)
            // Only invoke the slow `system_profiler SPAirPortDataType` fallback when CoreWLAN
            // failed to return nearby networks during a scan or could not provide live RSSI.
            let needsFallbackScan = performScan && nearby.isEmpty
            let needsFallbackRSSI = ifaces.contains(where: { $0.isAssociated && $0.rssi == nil })
            if !ifaces.isEmpty, (needsFallbackScan || needsFallbackRSSI) {
                let prof = self.fetchMacOSProfilerCached(forceRefresh: needsFallbackScan)
                ifaces = self.mergeMacOSProfiler(interfaces: ifaces, profilerInterfaces: prof.interfaces)
                if nearby.isEmpty && !prof.nearby.isEmpty {
                    nearby = prof.nearby
                }
            }
            #endif

            return WiFiAnalyzer.analyze(
                interfaces: ifaces,
                nearbyNetworks: nearby,
                preferredInterfaceName: interfaceName
            )
        }.value
    }

    // MARK: - Locked Cache Helpers (Sync only)

    private func getCachedProfiler() -> (interfaces: [WiFiInterfaceSnapshot], nearby: [WiFiNetworkRecord])? {
        lock.lock()
        defer { lock.unlock() }
        guard let cached = cachedProfiler, Date().timeIntervalSince(cached.timestamp) < profilerTTL else {
            return nil
        }
        return (cached.interfaces, cached.nearby)
    }

    private func storeCachedProfiler(interfaces: [WiFiInterfaceSnapshot], nearby: [WiFiNetworkRecord]) {
        lock.lock()
        cachedProfiler = (Date(), interfaces, nearby)
        lock.unlock()
    }

    // MARK: - Platform Implementations

    #if os(macOS)
    private func fetchInterfaces() -> [WiFiInterfaceSnapshot] {
        #if canImport(CoreWLAN)
        let client = CWWiFiClient.shared()
        let names = (client.interfaceNames() ?? []).sorted()
        var snapshots: [WiFiInterfaceSnapshot] = []
        for name in names {
            guard let iface = client.interface(withName: name) else { continue }
            let rssiRaw = iface.rssiValue()
            let noiseRaw = iface.noiseMeasurement()
            let txRate = iface.transmitRate()
            let txPower = iface.transmitPower()
            let ssid = iface.ssid()
            let bssid = iface.bssid()
            let powerOn = iface.powerOn()
            let isAssociated = iface.serviceActive() || rssiRaw != 0 || txRate > 0 || ssid != nil || bssid != nil
            let isSSIDRedacted = isAssociated && (ssid == nil || ssid?.isEmpty == true)

            let channel: WiFiChannel?
            if let cwCh = iface.wlanChannel() {
                channel = WiFiChannel(
                    number: cwCh.channelNumber,
                    band: Self.channelBand(rawValue: cwCh.channelBand.rawValue),
                    widthMHz: Self.channelWidthMHz(rawValue: cwCh.channelWidth.rawValue)
                )
            } else {
                channel = nil
            }

            let secLabel = Self.securityLabel(rawValue: iface.security().rawValue)
            let phyLabel = Self.phyModeLabel(rawValue: iface.activePHYMode().rawValue)
            let modeLabel = Self.interfaceModeLabel(rawValue: iface.interfaceMode().rawValue)

            snapshots.append(WiFiInterfaceSnapshot(
                interfaceName: name,
                hardwareAddress: iface.hardwareAddress(),
                isPoweredOn: powerOn,
                isAssociated: isAssociated,
                ssid: ssid,
                isSSIDRedacted: isSSIDRedacted,
                bssid: bssid,
                countryCode: iface.countryCode(),
                interfaceMode: modeLabel,
                phyMode: phyLabel == "None" ? nil : phyLabel,
                security: secLabel == "None" && !isAssociated ? nil : secLabel,
                channel: channel,
                rssi: rssiRaw != 0 ? rssiRaw : nil,
                noise: noiseRaw != 0 ? noiseRaw : nil,
                txRateMbps: txRate > 0 ? txRate : nil,
                txPowerMw: txPower > 0 ? txPower : nil
            ))
        }
        return snapshots
        #else
        return fetchMacOSProfilerCached(forceRefresh: false).interfaces
        #endif
    }

    private func fetchNearbyNetworks(interfaceName: String?) -> [WiFiNetworkRecord] {
        #if canImport(CoreWLAN)
        let client = CWWiFiClient.shared()
        let iface: CWInterface?
        if let interfaceName {
            iface = client.interface(withName: interfaceName)
        } else {
            iface = client.interface()
        }
        if let iface {
            let currentBSSID = iface.bssid()?.lowercased()
            let scanned = (try? iface.scanForNetworks(withName: nil)) ?? iface.cachedScanResults() ?? []
            if !scanned.isEmpty {
                return scanned.map { net in
                    let cwCh = net.wlanChannel
                    let channel = cwCh.map {
                        WiFiChannel(
                            number: $0.channelNumber,
                            band: Self.channelBand(rawValue: $0.channelBand.rawValue),
                            widthMHz: Self.channelWidthMHz(rawValue: $0.channelWidth.rawValue)
                        )
                    }
                    let ssid = net.ssid
                    let bssid = net.bssid
                    let sec = Self.supportedSecurityLabels(for: net)
                    let phy = Self.supportedPHYModeLabels(for: net)
                    let isCurrent = currentBSSID != nil && bssid != nil && bssid?.lowercased() == currentBSSID
                    return WiFiNetworkRecord(
                        ssid: ssid,
                        isSSIDRedacted: ssid == nil || ssid?.isEmpty == true,
                        bssid: bssid,
                        channel: channel,
                        rssi: net.rssiValue != 0 ? net.rssiValue : nil,
                        noise: net.noiseMeasurement != 0 ? net.noiseMeasurement : nil,
                        security: sec,
                        phyModes: phy,
                        beaconIntervalMs: net.beaconInterval > 0 ? net.beaconInterval : nil,
                        countryCode: net.countryCode,
                        isIBSS: net.ibss,
                        isCurrentNetwork: isCurrent
                    )
                }.sorted { ($0.rssi ?? -120) > ($1.rssi ?? -120) }
            }
        }
        #endif
        return fetchMacOSProfilerCached(forceRefresh: true).nearby
    }

    private func fetchMacOSProfilerCached(forceRefresh: Bool) -> (interfaces: [WiFiInterfaceSnapshot], nearby: [WiFiNetworkRecord]) {
        if !forceRefresh, let cached = getCachedProfiler() {
            return cached
        }
        guard let result = try? SubprocessRunner.run(
            executable: "/usr/sbin/system_profiler",
            arguments: ["SPAirPortDataType", "-detailLevel", "basic"]
        ), result.exitCode == 0 else {
            return ([], [])
        }
        let parsed = WiFiSystemOutputParser.parseMacOSSystemProfiler(result.output)
        storeCachedProfiler(interfaces: parsed.interfaces, nearby: parsed.nearby)
        return parsed
    }

    private func mergeMacOSProfiler(
        interfaces: [WiFiInterfaceSnapshot],
        profilerInterfaces: [WiFiInterfaceSnapshot]
    ) -> [WiFiInterfaceSnapshot] {
        interfaces.map { core in
            guard let prof = profilerInterfaces.first(where: { $0.interfaceName == core.interfaceName }) else {
                return core
            }
            return WiFiInterfaceSnapshot(
                interfaceName: core.interfaceName,
                hardwareAddress: core.hardwareAddress ?? prof.hardwareAddress,
                isPoweredOn: core.isPoweredOn,
                isAssociated: core.isAssociated || prof.isAssociated,
                ssid: core.ssid ?? prof.ssid,
                isSSIDRedacted: (core.ssid == nil && prof.ssid == nil) && (core.isSSIDRedacted || prof.isSSIDRedacted),
                bssid: core.bssid ?? prof.bssid,
                countryCode: core.countryCode ?? prof.countryCode,
                interfaceMode: core.interfaceMode ?? prof.interfaceMode,
                phyMode: core.phyMode ?? prof.phyMode,
                security: core.security ?? prof.security,
                channel: core.channel ?? prof.channel,
                rssi: core.rssi ?? prof.rssi,
                noise: core.noise ?? prof.noise,
                txRateMbps: core.txRateMbps ?? prof.txRateMbps,
                rxRateMbps: core.rxRateMbps ?? prof.rxRateMbps,
                mcsIndex: core.mcsIndex ?? prof.mcsIndex,
                txPowerMw: core.txPowerMw ?? prof.txPowerMw,
                txRetries: core.txRetries ?? prof.txRetries,
                missedBeacons: core.missedBeacons ?? prof.missedBeacons
            )
        }
    }

    #if canImport(CoreWLAN)
    // Raw-value translation tables ensure compatibility across macOS 13–26 SDKs.
    private static let securityRawLabels: [(Int, String)] = [
        (0, "None"), (1, "WEP"), (2, "WPA Personal"), (3, "WPA Personal Mixed"),
        (4, "WPA2 Personal"), (5, "Personal"), (6, "Dynamic WEP"),
        (7, "WPA Enterprise"), (8, "WPA Enterprise Mixed"), (9, "WPA2 Enterprise"),
        (10, "Enterprise"), (11, "WPA3 Personal"), (12, "WPA3 Enterprise"),
        (13, "WPA3 Transition"), (14, "OWE"), (15, "OWE Transition"),
    ]

    private static let phyModeRawLabels: [(Int, String)] = [
        (0, "None"), (1, "802.11a"), (2, "802.11b"), (3, "802.11g"),
        (4, "802.11n"), (5, "802.11ac"), (6, "802.11ax"), (7, "802.11be"),
    ]

    private static func securityLabel(rawValue: Int) -> String {
        securityRawLabels.first(where: { $0.0 == rawValue })?.1 ?? "Unknown (\(rawValue))"
    }

    private static func phyModeLabel(rawValue: Int) -> String {
        phyModeRawLabels.first(where: { $0.0 == rawValue })?.1 ?? "Unknown (\(rawValue))"
    }

    private static func interfaceModeLabel(rawValue: Int) -> String {
        switch rawValue {
        case 0: return "None"
        case 1: return "Station"
        case 2: return "IBSS"
        case 3: return "Host AP"
        default: return "Unknown (\(rawValue))"
        }
    }

    private static func channelBand(rawValue: Int) -> WiFiBand {
        switch rawValue {
        case 1: return .band2_4GHz
        case 2: return .band5GHz
        case 3: return .band6GHz
        default: return .unknown
        }
    }

    private static func channelWidthMHz(rawValue: Int) -> Int? {
        switch rawValue {
        case 1: return 20
        case 2: return 40
        case 3: return 80
        case 4: return 160
        default: return nil
        }
    }

    private static func supportedSecurityLabels(for network: CWNetwork) -> [String] {
        securityRawLabels.compactMap { raw, label in
            guard raw != 0, let sec = CWSecurity(rawValue: raw) else { return nil }
            return network.supportsSecurity(sec) ? label : nil
        }
    }

    private static func supportedPHYModeLabels(for network: CWNetwork) -> [String] {
        phyModeRawLabels.compactMap { raw, label in
            guard raw != 0, let mode = CWPHYMode(rawValue: raw) else { return nil }
            return network.supportsPHYMode(mode) ? label : nil
        }
    }
    #endif

    #else
    // Linux implementation using /sys/class/net, /proc/net/wireless, and optional iw / nmcli.
    private func fetchInterfaces() -> [WiFiInterfaceSnapshot] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: "/sys/class/net") else {
            return []
        }

        let wirelessNames = names.filter { name in
            fm.fileExists(atPath: "/sys/class/net/\(name)/wireless")
                || fm.fileExists(atPath: "/sys/class/net/\(name)/phy80211")
        }.sorted()

        guard !wirelessNames.isEmpty else {
            return []
        }

        let procStats: [String: LinuxWirelessStat]
        if let raw = try? String(contentsOfFile: "/proc/net/wireless", encoding: .utf8) {
            procStats = WiFiSystemOutputParser.parseLinuxProcWireless(raw)
        } else {
            procStats = [:]
        }

        let iwPath = findExecutable(["/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw"])

        return wirelessNames.map { name in
            let macRaw = try? String(contentsOfFile: "/sys/class/net/\(name)/address", encoding: .utf8)
            let mac = macRaw?.trimmingCharacters(in: .whitespacesAndNewlines)
            let operRaw = try? String(contentsOfFile: "/sys/class/net/\(name)/operstate", encoding: .utf8)
            let operUp = operRaw?.trimmingCharacters(in: .whitespacesAndNewlines) != "down"
            let stat = procStats[name]

            if let iwPath,
               let res = try? SubprocessRunner.run(executable: iwPath, arguments: ["dev", name, "link"]),
               res.exitCode == 0,
               let iwSnap = WiFiSystemOutputParser.parseLinuxIwLink(res.output, interfaceName: name) {
                return WiFiInterfaceSnapshot(
                    interfaceName: name,
                    hardwareAddress: mac,
                    isPoweredOn: operUp || iwSnap.isAssociated,
                    isAssociated: iwSnap.isAssociated,
                    ssid: iwSnap.ssid,
                    bssid: iwSnap.bssid,
                    interfaceMode: iwSnap.interfaceMode,
                    phyMode: iwSnap.phyMode,
                    security: iwSnap.security,
                    channel: iwSnap.channel,
                    rssi: iwSnap.rssi ?? stat?.rssi,
                    noise: stat?.noise,
                    txRateMbps: iwSnap.txRateMbps,
                    rxRateMbps: iwSnap.rxRateMbps,
                    mcsIndex: iwSnap.mcsIndex,
                    missedBeacons: stat?.missedBeacons
                )
            }

            return WiFiInterfaceSnapshot(
                interfaceName: name,
                hardwareAddress: mac,
                isPoweredOn: operUp,
                isAssociated: stat?.rssi != nil,
                rssi: stat?.rssi,
                noise: stat?.noise,
                missedBeacons: stat?.missedBeacons
            )
        }
    }

    private func fetchNearbyNetworks(interfaceName: String?) -> [WiFiNetworkRecord] {
        let ifaces = fetchInterfaces()
        guard !ifaces.isEmpty else { return [] }
        let target = interfaceName.flatMap { name in ifaces.first(where: { $0.interfaceName == name }) } ?? ifaces.first!

        if let nmcli = findExecutable(["/usr/bin/nmcli", "/bin/nmcli"]),
           let res = try? SubprocessRunner.run(
               executable: nmcli,
               arguments: ["-t", "-e", "yes", "-f", "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "dev", "wifi", "list"]
           ),
           res.exitCode == 0 {
            let parsed = WiFiSystemOutputParser.parseLinuxNmcliWifiList(res.output)
            if !parsed.isEmpty {
                return parsed.sorted { ($0.rssi ?? -120) > ($1.rssi ?? -120) }
            }
        }

        if let iwPath = findExecutable(["/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw"]),
           let res = try? SubprocessRunner.run(executable: iwPath, arguments: ["dev", target.interfaceName, "scan"]),
           res.exitCode == 0 {
            let parsed = WiFiSystemOutputParser.parseLinuxIwScan(res.output, currentBSSID: target.bssid)
            return parsed.sorted { ($0.rssi ?? -120) > ($1.rssi ?? -120) }
        }

        return []
    }

    private func findExecutable(_ candidates: [String]) -> String? {
        let fm = FileManager.default
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }
    #endif
}
