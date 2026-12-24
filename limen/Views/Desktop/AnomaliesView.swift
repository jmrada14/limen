//
//  AnomaliesView.swift
//  limen
//
//  Real-time & historical behavioral anomaly analysis with defensive response actions.
//

import SwiftUI

struct AnomaliesView: View {
    @ObservedObject var store: LimenDesktopStore
    @State private var showHistory = false
    @State private var selectedCategory: AnomalyCategory? = nil
    @State private var minSeverity: AnomalySeverity = .low
    @State private var selectedAnomalyKey: String?
    @State private var actionFeedback: String?

    private var displayedAnomalies: [Anomaly] {
        let base = showHistory ? store.anomalyHistory : store.activeAnomalies
        return base.filter { a in
            if let cat = selectedCategory, a.category != cat { return false }
            return a.severity >= minSeverity
        }
    }

    private var selectedAnomaly: Anomaly? {
        displayedAnomalies.first(where: { $0.stableKey == selectedAnomalyKey }) ?? displayedAnomalies.first
    }

    var body: some View {
        VStack(spacing: 0) {
            // Compact filter toolbar
            HStack(spacing: 12) {
                Picker("Scope", selection: $showHistory) {
                    Text("Active (\(store.activeAnomalies.count))").tag(false)
                    Text("History (\(store.anomalyHistory.count))").tag(true)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 190)

                Picker("Category", selection: $selectedCategory) {
                    Text("All Categories").tag(AnomalyCategory?.none)
                    Text("Process").tag(AnomalyCategory?.some(.process))
                    Text("Network").tag(AnomalyCategory?.some(.network))
                    Text("Port").tag(AnomalyCategory?.some(.port))
                }
                .frame(width: 185)

                Picker("Min Severity", selection: $minSeverity) {
                    ForEach([AnomalySeverity.low, .medium, .high, .critical], id: \.self) { sev in
                        Text(sev.rawValue).tag(sev)
                    }
                }
                .frame(width: 165)

                Spacer()

                Text("Baseline samples: \(store.baselineSamples)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()

                if !store.mutedAnomalyRules.isEmpty {
                    Menu("Muted (\(store.mutedAnomalyRules.count))") {
                        ForEach(Array(store.mutedAnomalyRules).sorted(), id: \.self) { ruleKey in
                            Button("Unmute: \(ruleKey)") {
                                store.unmuteAnomalyRule(ruleKey)
                                actionFeedback = "Unmuted rule \(ruleKey)"
                            }
                        }
                        Divider()
                        Button("Unmute All") {
                            store.clearMutedAnomalyRules()
                            actionFeedback = "Cleared all muted anomaly rules."
                        }
                    }
                    .controlSize(.small)
                }

                if !store.anomalyHistory.isEmpty {
                    Button("Clear History") {
                        store.clearAnomalyHistory()
                    }
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.bar)

            Divider()

            if let actionFeedback {
                HStack {
                    Image(systemName: "info.circle")
                    Text(actionFeedback)
                        .font(.caption)
                    Spacer()
                    Button("Dismiss") { self.actionFeedback = nil }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
                .background(Color.accentColor.opacity(0.1))
            }

            HSplitView {
                // Left list
                Group {
                    if displayedAnomalies.isEmpty {
                        ContentUnavailableView(
                            showHistory ? "No Historical Anomalies" : "No Active Anomalies",
                            systemImage: "checkmark.shield",
                            description: Text("Limen continuously checks stateless thresholds on sample 1 and rolling baseline spikes after 5 samples.")
                        )
                    } else {
                        List(displayedAnomalies, id: \.stableKey, selection: $selectedAnomalyKey) { anomaly in
                            HStack(alignment: .top, spacing: 10) {
                                StatusPill(text: anomaly.severity.rawValue.uppercased(), color: anomaly.severity.swiftUIColor)
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack {
                                        Text(anomaly.title)
                                            .font(.subheadline)
                                            .fontWeight(.medium)
                                        Spacer()
                                        if anomaly.occurrenceCount > 1 {
                                            Text(verbatim: "×\(anomaly.occurrenceCount)")
                                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1)
                                                .background(Color.secondary.opacity(0.15), in: Capsule())
                                                .foregroundStyle(.secondary)
                                        }
                                        Text(anomaly.timestamp.formatted(date: .omitted, time: .standard))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .monospacedDigit()
                                    }
                                    Text(anomaly.description)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(2)
                                    HStack(spacing: 8) {
                                        Text(anomaly.category.rawValue)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                        if let pid = anomaly.relatedPid {
                                            Text(verbatim: "PID \(pid)")
                                                .font(.system(.caption2, design: .monospaced))
                                                .foregroundStyle(.secondary)
                                        }
                                        if let port = anomaly.relatedPort {
                                            Text(verbatim: "Port :\(port)")
                                                .font(.system(.caption2, design: .monospaced))
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                            .tag(anomaly.stableKey)
                        }
                        .listStyle(.inset)
                    }
                }
                .frame(minWidth: 360)

                // Right inspector
                Group {
                    if let anomaly = selectedAnomaly {
                        anomalyInspector(anomaly)
                    } else {
                        ContentUnavailableView(
                            "Select an Anomaly",
                            systemImage: "doc.text.magnifyingglass",
                            description: Text("Inspect metrics, affected processes or ports, and take defensive action.")
                        )
                    }
                }
                .frame(minWidth: 300, maxWidth: 420)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }

    @ViewBuilder
    private func anomalyInspector(_ anomaly: Anomaly) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    StatusPill(text: anomaly.severity.rawValue.uppercased(), color: anomaly.severity.swiftUIColor)
                    StatusPill(text: anomaly.category.rawValue.uppercased(), color: .secondary)
                    Spacer()
                }

                Text(anomaly.title)
                    .font(.title3)
                    .fontWeight(.semibold)

                Text(anomaly.description)
                    .font(.callout)
                    .foregroundStyle(.secondary)

                Divider()

                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 8) {
                    GridRow {
                        Text("First Seen").foregroundStyle(.secondary)
                        Text(anomaly.firstSeen.formatted(date: .abbreviated, time: .standard)).monospacedDigit()
                    }
                    GridRow {
                        Text("Last Seen").foregroundStyle(.secondary)
                        Text(anomaly.timestamp.formatted(date: .abbreviated, time: .standard)).monospacedDigit()
                    }
                    GridRow {
                        Text("Occurrences").foregroundStyle(.secondary)
                        Text(verbatim: "\(anomaly.occurrenceCount)").font(.system(.body, design: .monospaced))
                    }
                    GridRow {
                        Text("Type").foregroundStyle(.secondary)
                        Text(anomaly.type.rawValue).fontWeight(.medium)
                    }
                    if let pid = anomaly.relatedPid {
                        GridRow {
                            Text("PID").foregroundStyle(.secondary)
                            Text("\(pid)").font(.system(.body, design: .monospaced))
                        }
                    }
                    if let port = anomaly.relatedPort {
                        GridRow {
                            Text("Port").foregroundStyle(.secondary)
                            Text(":\(port)").font(.system(.body, design: .monospaced))
                        }
                    }
                    if let addr = anomaly.relatedAddress {
                        GridRow {
                            Text("Address").foregroundStyle(.secondary)
                            Text(addr).font(.system(.body, design: .monospaced))
                        }
                    }
                }
                .font(.caption)

                if anomaly.relatedPid != nil || anomaly.relatedPort != nil {
                    Divider()
                    Text("Inspect")
                        .font(.headline)

                    HStack(spacing: 8) {
                        if let pid = anomaly.relatedPid {
                            Button {
                                store.navigateToProcess(pid: pid)
                            } label: {
                                Label("Inspect Process", systemImage: "cpu")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        if let portNum = anomaly.relatedPort {
                            Button {
                                store.navigateToPort(portNumber: portNum)
                            } label: {
                                Label("Inspect Port", systemImage: "network")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }

                    Divider()
                    Text("Defensive Response")
                        .font(.headline)

                    HStack(spacing: 8) {
                        if let pid = anomaly.relatedPid {
                            Button(role: .destructive) {
                                Task {
                                    actionFeedback = await store.terminateProcess(pid: pid, forceQuit: false, escalate: true)
                                }
                            } label: {
                                Label("Terminate PID \(pid)", systemImage: "xmark.octagon")
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .controlSize(.small)
                        }

                        if let portNum = anomaly.relatedPort,
                           let detailed = store.detailedPorts.first(where: { $0.number == portNum }) {
                            Button(role: .destructive) {
                                Task {
                                    actionFeedback = await store.closePort(detailed)
                                }
                            } label: {
                                Label("Close Port :\(portNum)", systemImage: "lock.slash")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }

                Divider()
                HStack(spacing: 8) {
                    Button {
                        let key = anomaly.ruleMuteKey
                        store.muteAnomaly(anomaly)
                        actionFeedback = "Muted rule \(key)"
                    } label: {
                        Label("Mute Rule", systemImage: "bell.slash")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(18)
        }
    }
}
