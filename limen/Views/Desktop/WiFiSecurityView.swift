//
//  WiFiSecurityView.swift
//  limen
//
//  Wireless link security, RSSI/SNR signal quality, RF congestion, and nearby AP scanner.
//

import SwiftUI

struct WiFiSecurityView: View {
    @ObservedObject var store: LimenDesktopStore
    @State private var bandFilter: WiFiBand? = nil

    private var currentLink: WiFiInterfaceSnapshot? {
        store.wifiReport?.currentInterface ?? store.wifiReport?.allInterfaces.first
    }

    private var filteredNearby: [WiFiNetworkRecord] {
        let list = store.wifiReport?.nearbyNetworks ?? []
        guard let bandFilter else { return list }
        return list.filter { $0.channel?.band == bandFilter }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Header action bar
                HStack {
                    if let link = currentLink {
                        Label(link.interfaceName, systemImage: "wifi")
                            .font(.headline)
                        StatusPill(
                            text: link.isAssociated ? "CONNECTED" : "DISCONNECTED",
                            color: link.isAssociated ? .green : .secondary
                        )
                    } else {
                        Text("Wi-Fi Security & RF Analysis")
                            .font(.headline)
                    }

                    Spacer()

                    if store.isScanningWiFi {
                        ProgressView()
                            .controlSize(.small)
                    }

                    Button {
                        Task { await store.refreshWiFi(performScan: false) }
                    } label: {
                        Label("Refresh Link", systemImage: "arrow.clockwise")
                    }
                    .controlSize(.small)
                    .disabled(store.isScanningWiFi)

                    Button {
                        Task { await store.refreshWiFi(performScan: true) }
                    } label: {
                        Label(store.isScanningWiFi ? "Scanning…" : "Scan Nearby APs", systemImage: "dot.radiowaves.left.and.right")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.isScanningWiFi)
                }

                if let report = store.wifiReport, let link = currentLink {
                    // KPI Row
                    HStack(spacing: 12) {
                        MetricCard(
                            title: "Wi-Fi Health",
                            value: "\(report.healthScore)/100",
                            subtitle: link.security ?? "Unknown security",
                            systemImage: "shield.checkered",
                            tint: report.healthScore >= 85 ? .green : (report.healthScore >= 60 ? .orange : .red)
                        )
                        MetricCard(
                            title: "Signal (RSSI)",
                            value: link.rssi.map { "\($0) dBm" } ?? "-",
                            subtitle: link.snr.map { "Noise \(link.noise ?? 0) dBm • SNR \($0) dB" } ?? "No signal reading",
                            systemImage: "antenna.radiowaves.left.and.right",
                            tint: .cyan
                        )
                        MetricCard(
                            title: "Channel",
                            value: link.channel.map { "Ch \($0.number)" } ?? "-",
                            subtitle: link.channel.map { ch in
                                if let w = ch.widthMHz {
                                    return "\(ch.band.rawValue) • \(w) MHz"
                                }
                                return ch.band.rawValue
                            } ?? "-",
                            systemImage: "waveform",
                            tint: .indigo
                        )
                        MetricCard(
                            title: "Link Rate",
                            value: link.txRateMbps.map { String(format: "%.0f Mbps", $0) } ?? "-",
                            subtitle: link.phyMode ?? "PHY unknown",
                            systemImage: "speedometer",
                            tint: .blue
                        )
                    }

                    // Security & RF Findings + Channel Recommendations
                    HStack(alignment: .top, spacing: 14) {
                        SectionCard(title: "Security & RF Findings", subtitle: "\(report.findings.count) item(s)") {
                            if report.findings.isEmpty {
                                Text("No issues detected.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                VStack(alignment: .leading, spacing: 8) {
                                    ForEach(Array(report.findings.enumerated()), id: \.offset) { _, f in
                                        HStack(alignment: .top, spacing: 8) {
                                            StatusPill(
                                                text: f.severity.rawValue.uppercased(),
                                                color: f.severity == .critical ? .red : (f.severity == .warning ? .orange : (f.severity == .ok ? .green : .blue))
                                            )
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(f.title).font(.caption).fontWeight(.medium)
                                                Text(f.detail).font(.caption2).foregroundStyle(.secondary)
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        SectionCard(title: "Channel Recommendations", subtitle: "Lowest RF overlap") {
                            let recs: [(String, Int?)] = [
                                ("2.4 GHz", report.recommended2_4GHzChannel),
                                ("5 GHz", report.recommended5GHzChannel),
                                ("6 GHz", report.recommended6GHzChannel),
                            ]
                            let validRecs = recs.compactMap { band, ch in ch.map { (band, $0) } }
                            if validRecs.isEmpty {
                                Text("Run 'Scan Nearby APs' to compute channel congestion and optimal channels.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                VStack(alignment: .leading, spacing: 8) {
                                    ForEach(validRecs, id: \.0) { band, ch in
                                        HStack {
                                            StatusPill(text: band, color: .indigo)
                                            Text("Recommended: Ch \(ch)")
                                                .font(.system(.caption, design: .monospaced))
                                                .fontWeight(.semibold)
                                            Spacer()
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Nearby Networks Table
                    SectionCard(title: "Nearby Access Points", subtitle: "\(filteredNearby.count) visible") {
                        HStack {
                            Picker("Band", selection: $bandFilter) {
                                Text("All Bands").tag(WiFiBand?.none)
                                Text("2.4 GHz").tag(WiFiBand?.some(.band2_4GHz))
                                Text("5 GHz").tag(WiFiBand?.some(.band5GHz))
                                Text("6 GHz").tag(WiFiBand?.some(.band6GHz))
                            }
                            .labelsHidden()
                            .pickerStyle(.segmented)
                            .frame(width: 280)
                            Spacer()
                        }

                        if filteredNearby.isEmpty {
                            Text("Click 'Scan Nearby APs' above to discover surrounding access points and check RF overlap.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 8)
                        } else {
                            Table(filteredNearby) {
                                TableColumn("SSID") { ap in
                                    Text(ap.displaySSID)
                                        .font(.caption)
                                        .fontWeight(ap.isCurrentNetwork ? .semibold : .regular)
                                }
                                TableColumn("Ch") { ap in
                                    Text(ap.channel.map { "\($0.number) (\($0.band.rawValue))" } ?? "-")
                                        .font(.system(.caption, design: .monospaced))
                                }
                                .width(min: 90, ideal: 110)
                                TableColumn("RSSI") { ap in
                                    Text(ap.rssi.map { "\($0) dBm" } ?? "-")
                                        .font(.system(.caption, design: .monospaced))
                                }
                                .width(min: 65, ideal: 75)
                                TableColumn("Security") { ap in
                                    Text(ap.security.isEmpty ? "Open" : ap.security.joined(separator: ", "))
                                        .font(.caption)
                                        .foregroundStyle(ap.security.isEmpty ? .red : .secondary)
                                }
                            }
                            .frame(minHeight: 220)
                        }
                    }
                } else {
                    ContentUnavailableView(
                        "Loading Wi-Fi Telemetry",
                        systemImage: "wifi",
                        description: Text("Click 'Refresh Link' to inspect local Wi-Fi security and signal metrics.")
                    )
                }
            }
            .padding(20)
        }
        .task {
            if store.wifiReport == nil {
                await store.refreshWiFi(performScan: false)
            }
        }
    }
}
