//
//  OverviewView.swift
//  limen
//
//  Minimalistic defensive security posture dashboard.
//

import SwiftUI

struct OverviewView: View {
    @ObservedObject var store: LimenDesktopStore
    @ObservedObject var packetStore: PacketAnalyzerStore

    private var scoreColor: Color {
        switch store.defensiveScore {
        case 85...100: return .green
        case 60..<85: return .orange
        default: return .red
        }
    }

    private var listeningPorts: [DetailedPort] {
        store.detailedPorts.filter { $0.state == .listening }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                // Top KPI row
                HStack(spacing: 12) {
                    MetricCard(
                        title: "Defensive Posture",
                        value: "\(store.defensiveScore)/100",
                        subtitle: store.activeAnomalies.isEmpty ? "No active threats" : "\(store.activeAnomalies.count) active alert(s)",
                        systemImage: "shield.lefthalf.filled",
                        tint: scoreColor
                    )
                    MetricCard(
                        title: "Anomalies",
                        value: "\(store.activeAnomalies.count)",
                        subtitle: "Baseline: \(store.baselineSamples) samples • \(store.anomalyHistory.count) logged",
                        systemImage: "exclamationmark.triangle.fill",
                        tint: store.highOrCriticalAnomalyCount > 0 ? .red : (store.activeAnomalies.isEmpty ? .green : .orange)
                    )
                    MetricCard(
                        title: "Listening Ports",
                        value: "\(store.listeningPortCount)",
                        subtitle: "\(store.externalConnectionCount) active external sockets",
                        systemImage: "lock.open.display",
                        tint: .blue
                    )
                    MetricCard(
                        title: "Live Throughput",
                        value: LimenCore.formatBytesPerSecond((store.networkStats?.bytesInPerSecond ?? 0) + (store.networkStats?.bytesOutPerSecond ?? 0)),
                        subtitle: "↓ \(LimenCore.formatBytesPerSecond(store.networkStats?.bytesInPerSecond ?? 0))  ↑ \(LimenCore.formatBytesPerSecond(store.networkStats?.bytesOutPerSecond ?? 0))",
                        systemImage: "arrow.up.arrow.down",
                        tint: .cyan
                    )
                }

                // Live Throughput Sparkline
                SectionCard(
                    title: "Network Throughput",
                    subtitle: store.networkStats.map {
                        "Total ↓ \(LimenCore.formatBytes($0.totalBytesIn))  •  ↑ \(LimenCore.formatBytes($0.totalBytesOut))"
                    }
                ) {
                    HStack(spacing: 16) {
                        Label("Inbound (RX)", systemImage: "circle.fill")
                            .font(.caption)
                            .foregroundStyle(.cyan)
                        Label("Outbound (TX)", systemImage: "circle.fill")
                            .font(.caption)
                            .foregroundStyle(.indigo)
                        Spacer()
                        Text("\(store.hardwareProfile.cpuBrand) • \(store.hardwareProfile.performanceCores)P+\(store.hardwareProfile.efficiencyCores)E")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if store.trafficHistory.count < 2 {
                        Text("Collecting live throughput samples…")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, minHeight: 110, alignment: .center)
                    } else {
                        TrafficSparklineView(samples: store.trafficHistory)
                    }
                }

                // Split bottom grid: Active Anomalies + Exposed Surface / Quick Actions
                HStack(alignment: .top, spacing: 14) {
                    SectionCard(
                        title: "Active Anomalies",
                        subtitle: store.activeAnomalies.isEmpty ? "All clear" : "\(store.activeAnomalies.count) active"
                    ) {
                        if store.activeAnomalies.isEmpty {
                            HStack(spacing: 10) {
                                Image(systemName: "checkmark.shield.fill")
                                    .font(.title2)
                                    .foregroundStyle(.green)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("No anomalies detected")
                                        .font(.subheadline)
                                        .fontWeight(.medium)
                                    Text("Continuous baseline & stateless checks are active across \(store.processes.count) processes and \(store.connectionRows.count) sockets.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 8)
                            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                        } else {
                            VStack(spacing: 8) {
                                ForEach(store.activeAnomalies.prefix(6)) { anomaly in
                                    Button {
                                        store.selectedSection = .anomalies
                                    } label: {
                                        HStack(alignment: .top, spacing: 10) {
                                            StatusPill(text: anomaly.severity.rawValue.uppercased(), color: anomaly.severity.swiftUIColor)
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(anomaly.title)
                                                    .font(.subheadline)
                                                    .fontWeight(.medium)
                                                Text(anomaly.description)
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(2)
                                            }
                                            Spacer()
                                            Image(systemName: "chevron.right")
                                                .font(.caption2)
                                                .foregroundStyle(.tertiary)
                                                .padding(.top, 3)
                                        }
                                        .padding(8)
                                        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8))
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                }
                                Button("Open Anomaly Center →") {
                                    store.selectedSection = .anomalies
                                }
                                .buttonStyle(.link)
                                .font(.caption)
                                .frame(maxWidth: .infinity, alignment: .trailing)
                            }
                        }
                    }

                    SectionCard(
                        title: "Exposed Surface & Quick Audit",
                        subtitle: "\(listeningPorts.count) listening"
                    ) {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(listeningPorts.prefix(6)) { port in
                                Button {
                                    store.navigateToPort(portNumber: port.number)
                                } label: {
                                    HStack(spacing: 8) {
                                        Text(verbatim: ":\(port.number)")
                                            .font(.system(.caption, design: .monospaced))
                                            .fontWeight(.semibold)
                                            .frame(width: 58, alignment: .leading)
                                        Text(port.proto.rawValue)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .frame(width: 34, alignment: .leading)
                                        Text(port.processName ?? "unknown")
                                            .font(.caption)
                                            .lineLimit(1)
                                        Spacer()
                                        if port.isLANExposed {
                                            StatusPill(text: "LAN", color: .orange)
                                        }
                                        StatusPill(text: port.safetyLevel.label, color: port.safetyLevel.swiftUIColor)
                                    }
                                    .padding(.vertical, 2)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }

                            Divider().padding(.vertical, 4)

                            HStack(spacing: 8) {
                                Button {
                                    store.selectedSection = .network
                                    Task { await store.runNetworkDiagnostics() }
                                } label: {
                                    Label("Run Network Doctor", systemImage: "stethoscope")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)

                                Button {
                                    store.selectedSection = .packets
                                    if packetStore.allPackets.isEmpty {
                                        packetStore.loadSampleSecurityCapture()
                                    }
                                } label: {
                                    Label("Packet Analyzer", systemImage: "waveform.and.magnifyingglass")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
    }
}
