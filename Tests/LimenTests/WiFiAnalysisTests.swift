import XCTest
@testable import LimenCore

final class WiFiAnalysisTests: XCTestCase {
    func testParseMacOSSystemProfilerCurrentAndNearby() {
        let sample = """
        Wi-Fi:

          Interfaces:
            en0:
              Card Type: Wi-Fi  (0x14E4, 0x4387)
              MAC Address: aa:bb:cc:dd:ee:ff
              Country Code: US
              Status: Connected
              Current Network Information:
                OfficeWiFi-5G:
                  PHY Mode: 802.11ax
                  Channel: 44 (5GHz, 80MHz)
                  Country Code: US
                  Security: WPA3 Personal
                  Signal / Noise: -54 dBm / -91 dBm
                  Transmit Rate: 864
                  MCS Index: 9
                  BSSID: 10:20:30:40:50:60
              Other Local Wireless Networks:
                Neighbor-2G:
                  PHY Mode: 802.11n
                  Channel: 6 (2GHz, 20MHz)
                  Security: WPA2 Personal
                  Signal / Noise: -62 dBm / -90 dBm
                  BSSID: 11:22:33:44:55:66
                <redacted>:
                  PHY Mode: 802.11ax
                  Channel: 44 (5GHz, 80MHz)
                  Security: WPA3 Personal
                  Signal / Noise: -71 dBm / -92 dBm
        """

        let parsed = WiFiSystemOutputParser.parseMacOSSystemProfiler(sample)
        XCTAssertEqual(parsed.interfaces.count, 1)

        let iface = parsed.interfaces[0]
        XCTAssertEqual(iface.interfaceName, "en0")
        XCTAssertEqual(iface.hardwareAddress, "aa:bb:cc:dd:ee:ff")
        XCTAssertTrue(iface.isAssociated)
        XCTAssertEqual(iface.ssid, "OfficeWiFi-5G")
        XCTAssertFalse(iface.isSSIDRedacted)
        XCTAssertEqual(iface.bssid, "10:20:30:40:50:60")
        XCTAssertEqual(iface.phyMode, "802.11ax")
        XCTAssertEqual(iface.channel?.number, 44)
        XCTAssertEqual(iface.channel?.band, .band5GHz)
        XCTAssertEqual(iface.channel?.widthMHz, 80)
        XCTAssertEqual(iface.rssi, -54)
        XCTAssertEqual(iface.noise, -91)
        XCTAssertEqual(iface.snr, 37)
        XCTAssertEqual(iface.quality, .good)
        XCTAssertEqual(iface.signalQualityPercent, 92)
        XCTAssertEqual(iface.txRateMbps, 864)
        XCTAssertEqual(iface.mcsIndex, 9)

        XCTAssertEqual(parsed.nearby.count, 2)
        XCTAssertEqual(parsed.nearby[0].ssid, "Neighbor-2G")
        XCTAssertEqual(parsed.nearby[0].channel?.band, .band2_4GHz)
        XCTAssertEqual(parsed.nearby[0].channel?.number, 6)
        XCTAssertEqual(parsed.nearby[0].rssi, -62)
        XCTAssertTrue(parsed.nearby[1].isSSIDRedacted)
        XCTAssertEqual(parsed.nearby[1].displaySSID, "<redacted>")
    }

    func testParseMacOSSystemProfilerRedactedCurrentSSID() {
        let sample = """
        Wi-Fi:

          Interfaces:
            en0:
              Status: Connected
              Current Network Information:
                <redacted>:
                  PHY Mode: 802.11ax
                  Channel: 36 (5GHz, 80MHz)
                  Signal / Noise: -60 dBm / -90 dBm
        """

        let parsed = WiFiSystemOutputParser.parseMacOSSystemProfiler(sample)
        XCTAssertEqual(parsed.interfaces.count, 1)
        XCTAssertTrue(parsed.interfaces[0].isAssociated)
        XCTAssertTrue(parsed.interfaces[0].isSSIDRedacted)
        XCTAssertEqual(parsed.interfaces[0].displaySSID, "<redacted>")
        XCTAssertEqual(parsed.interfaces[0].snr, 30)
    }

    func testParseLinuxProcWirelessAndIwAndNmcli() {
        let procWireless = """
        Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
         face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
         wlan0: 0000   62.  -48.  -256.       0      0      0      0      0        4
        """
        let procStats = WiFiSystemOutputParser.parseLinuxProcWireless(procWireless)
        XCTAssertEqual(procStats["wlan0"]?.linkQuality, 62)
        XCTAssertEqual(procStats["wlan0"]?.rssi, -48)
        XCTAssertNil(procStats["wlan0"]?.noise)
        XCTAssertEqual(procStats["wlan0"]?.missedBeacons, 4)

        let iwLink = """
        Connected to de:ad:be:ef:00:01 (on wlan0)
            SSID: LabNet
            freq: 5180
            signal: -58 dBm
            rx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2
            tx bitrate: 780.0 MBit/s VHT-MCS 8 80MHz short GI VHT-NSS 2
        """
        let snap = WiFiSystemOutputParser.parseLinuxIwLink(iwLink, interfaceName: "wlan0")
        XCTAssertEqual(snap?.ssid, "LabNet")
        XCTAssertEqual(snap?.bssid, "de:ad:be:ef:00:01")
        XCTAssertEqual(snap?.channel?.band, .band5GHz)
        XCTAssertEqual(snap?.channel?.number, 36)
        XCTAssertEqual(snap?.channel?.widthMHz, 80)
        XCTAssertEqual(snap?.rssi, -58)
        XCTAssertEqual(snap?.txRateMbps, 780.0)
        XCTAssertEqual(snap?.mcsIndex, 8)

        let nmcli = """
        *:My\\:Home:AA\\:BB\\:CC\\:DD\\:EE\\:FF:6:2437 MHz:130 Mbit/s:80:WPA2
         :CafeOpen:11\\:22\\:33\\:44\\:55\\:66:36:5180 MHz:540 Mbit/s:64:--
        """
        let nets = WiFiSystemOutputParser.parseLinuxNmcliWifiList(nmcli)
        XCTAssertEqual(nets.count, 2)
        XCTAssertTrue(nets[0].isCurrentNetwork)
        XCTAssertEqual(nets[0].ssid, "My:Home")
        XCTAssertEqual(nets[0].bssid, "AA:BB:CC:DD:EE:FF")
        XCTAssertEqual(nets[0].channel?.number, 6)
        XCTAssertEqual(nets[0].rssi, -60)
        XCTAssertEqual(nets[1].security, ["Open"])
        XCTAssertEqual(nets[1].channel?.band, .band5GHz)
        XCTAssertEqual(nets[1].channel?.number, 36)
    }

    func testChannelOverlapRecommendationsAndFindings() {
        let current = WiFiInterfaceSnapshot(
            interfaceName: "en0",
            isPoweredOn: true,
            isAssociated: true,
            ssid: "OldAP",
            bssid: "00:00:00:00:00:01",
            phyMode: "802.11n",
            security: "WEP",
            channel: WiFiChannel(number: 3, band: .band2_4GHz, widthMHz: 20),
            rssi: -78,
            noise: -90,
            txRateMbps: 24
        )

        let nearby: [WiFiNetworkRecord] = [
            WiFiNetworkRecord(ssid: "Busy1", bssid: "00:00:00:00:00:02", channel: WiFiChannel(number: 1, band: .band2_4GHz, widthMHz: 20), rssi: -50),
            WiFiNetworkRecord(ssid: "Busy2", bssid: "00:00:00:00:00:03", channel: WiFiChannel(number: 1, band: .band2_4GHz, widthMHz: 20), rssi: -52),
            WiFiNetworkRecord(ssid: "Mid6", bssid: "00:00:00:00:00:04", channel: WiFiChannel(number: 6, band: .band2_4GHz, widthMHz: 20), rssi: -58),
            WiFiNetworkRecord(ssid: "Fast5", bssid: "00:00:00:00:00:05", channel: WiFiChannel(number: 36, band: .band5GHz, widthMHz: 80), rssi: -60),
            WiFiNetworkRecord(ssid: "Fast5b", bssid: "00:00:00:00:00:06", channel: WiFiChannel(number: 44, band: .band5GHz, widthMHz: 80), rssi: -62),
        ]

        let report = WiFiAnalyzer.analyze(interfaces: [current], nearbyNetworks: nearby)
        XCTAssertTrue(report.isWiFiSupported)
        // Channel 11 should be cleanest among non-overlapping 2.4 GHz (1, 6, 11).
        XCTAssertEqual(report.recommended2_4GHzChannel, 11)
        // UNII-3 (149+) should be cleanest on 5 GHz because 36 and 44 bond across 36..48.
        XCTAssertNotNil(report.recommended5GHzChannel)
        XCTAssertTrue([149, 153, 157, 161].contains(report.recommended5GHzChannel!))

        let ids = Set(report.findings.map(\.id))
        XCTAssertTrue(ids.contains("wifi.signal_poor"))
        XCTAssertTrue(ids.contains("wifi.low_snr"))
        XCTAssertTrue(ids.contains("wifi.non_standard_2_4"))
        XCTAssertTrue(ids.contains("wifi.prefer_5ghz"))
        XCTAssertTrue(ids.contains("wifi.low_tx_rate"))
        XCTAssertTrue(ids.contains("wifi.weak_security"))
        XCTAssertLessThan(report.healthScore, 50)
    }

    func testWiFiProviderMockInjection() async {
        let mockLink = WiFiInterfaceSnapshot(
            interfaceName: "en0",
            isPoweredOn: true,
            isAssociated: true,
            ssid: "MockNet",
            channel: WiFiChannel(number: 149, band: .band5GHz, widthMHz: 80),
            rssi: -49,
            noise: -92
        )
        let provider = WiFiProvider(
            interfacesLoader: { [mockLink] },
            nearbyScanner: { _ in [] }
        )
        let available = await provider.isWiFiAvailable()
        XCTAssertTrue(available)
        let report = await provider.analyzeWiFi(interfaceName: nil, performScan: true)
        XCTAssertEqual(report.currentInterface?.ssid, "MockNet")
        XCTAssertEqual(report.healthScore, 100)
    }
}
