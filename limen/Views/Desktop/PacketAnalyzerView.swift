//
//  PacketAnalyzerView.swift
//  limen
//
//  Wireshark-class native packet analysis workbench powered by Apple Silicon parallel
//  dissection, NEON SIMD display filtering, Expert Info, Stream Reassembly, and vDSP stats.
//

import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct PacketAnalyzerView: View {
    @ObservedObject var store: PacketAnalyzerStore
    let desktopStore: LimenDesktopStore?
    @ObservedObject private var captureController: LiveCaptureController
    @ObservedObject private var packetAI: PacketAIAssistant

    init(store: PacketAnalyzerStore, desktopStore: LimenDesktopStore? = nil) {
        self.store = store
        self.desktopStore = desktopStore
        self.captureController = store.captureController
        self.packetAI = store.packetAI
    }

    @State private var subMode: SubMode = .inspector
    @State private var selectedPacketID: Int?
    @State private var selectedStreamID: Int?
    @State private var streamFormat: StreamOutputFormat = .ascii
    @State private var redactSecrets = true

    @State private var highlightedSpan: ByteSpan?
    @State private var selectedTreeItemID: String?
    @State private var cachedHexDump: AttributedString = AttributedString()
    @State private var cachedStreamText: String = ""

    @State private var showFileImporter = false
    @State private var showLiveCaptureBar = false
    @State private var tailNewestDuringLive = true
    @State private var pulseCaptureDot = false
    @State private var exportStatusBanner: String?
    @State private var exportErrorBanner: String?
    @State private var sudoPassword: String = ""
    @FocusState private var isPasswordFieldFocused: Bool

    enum SubMode: String, CaseIterable {
        case inspector = "Inspector"
        case expert = "Expert Info"
        case streams = "Streams"
        case stats = "Statistics"
    }

    private struct HexDumpRenderKey: Equatable {
        let packetID: Int
        let span: ByteSpan?
    }

    private var displayedPackets: [DissectedPacket] {
        if captureController.isCapturing && tailNewestDuringLive {
            return Array(store.filteredPackets.reversed())
        }
        return store.filteredPackets
    }

    private var selectedPacket: DissectedPacket? {
        displayedPackets.first(where: { $0.id == selectedPacketID }) ?? displayedPackets.first
    }

    var body: some View {
        VStack(spacing: 0) {
            topToolbar
            if showLiveCaptureBar || captureController.isCapturing {
                liveCaptureBar
            }
            displayFilterBar
            statusBanners

            Divider()

            HSplitView {
                Group {
                    if store.isLoadingPackets {
                        ProgressView("Dissecting packets across \(store.hardwareProfile.performanceCores) P-cores…")
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if store.allPackets.isEmpty && captureController.isCapturing {
                        VStack(spacing: 12) {
                            ProgressView()
                            Text("Listening on \(captureController.selectedInterface)… waiting for packets")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                            Button("Stop Capture") {
                                captureController.stopCapture()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if store.allPackets.isEmpty {
                        ContentUnavailableView {
                            Label("Packet Analyzer", systemImage: "waveform.and.magnifyingglass")
                        } description: {
                            Text("Open any .pcap or .pcapng capture file, start a live libpcap capture, or load the built-in defensive sample trace for Apple Silicon parallel L2–L7 dissection.")
                        } actions: {
                            HStack(spacing: 10) {
                                Button("Open Capture File…") { showFileImporter = true }
                                    .buttonStyle(.borderedProminent)
                                    .fixedSize()
                                Button("Live Capture…") {
                                    withAnimation(.easeInOut(duration: 0.18)) {
                                        showLiveCaptureBar = true
                                    }
                                    if captureController.availableDevices.isEmpty {
                                        captureController.refreshDevices()
                                    }
                                }
                                .buttonStyle(.bordered)
                                .fixedSize()
                                Button("Load Sample Trace") { store.loadSampleSecurityCapture() }
                                    .buttonStyle(.bordered)
                                    .fixedSize()
                            }
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        switch subMode {
                        case .inspector:
                            inspectorThreePane
                        case .expert:
                            expertInfoView
                        case .streams:
                            streamsView
                        case .stats:
                            statisticsView
                        }
                    }
                }
                .frame(minWidth: 540, maxWidth: .infinity, maxHeight: .infinity)

                if packetAI.isDrawerOpen {
                    PacketAICopilotPane(
                        assistant: packetAI,
                        packetStore: store,
                        desktopStore: desktopStore,
                        selectedPacket: selectedPacket,
                        selectedStreamID: selectedStreamID,
                        onSelectPacket: { frameNumber in
                            subMode = .inspector
                            selectedPacketID = frameNumber
                        },
                        onOpenStream: { streamID in
                            subMode = .streams
                            selectedStreamID = streamID
                        }
                    )
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .onAppear {
            captureController.refreshBPFAccess()
            if captureController.availableDevices.isEmpty {
                captureController.refreshDevices()
            }
        }
        .sheet(isPresented: $captureController.showPasswordSheet) {
            sudoPasswordSheet
        }
        .onChange(of: selectedPacketID) { _, _ in
            highlightedSpan = nil
            selectedTreeItemID = nil
        }
        .onChange(of: captureController.isCapturing) { _, capturing in
            if capturing {
                pulseCaptureDot = false
                withAnimation(.easeInOut(duration: 0.7).repeatForever(autoreverses: true)) {
                    pulseCaptureDot = true
                }
            } else {
                pulseCaptureDot = false
            }
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [
                UTType(filenameExtension: "pcap") ?? .data,
                UTType(filenameExtension: "pcapng") ?? .data,
                .data,
            ],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                let accessed = url.startAccessingSecurityScopedResource()
                store.loadCaptureFile(url: url)
                if accessed {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                        url.stopAccessingSecurityScopedResource()
                    }
                }
            }
        }
    }

    // MARK: - Top Toolbar

    private var topToolbar: some View {
        HStack(spacing: 8) {
            Button {
                showFileImporter = true
            } label: {
                Label("Open PCAP", systemImage: "folder")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .fixedSize()

            Button {
                store.loadSampleSecurityCapture()
            } label: {
                Label("Sample", systemImage: "sparkles")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .fixedSize()

            Button {
                withAnimation(.easeInOut(duration: 0.18)) {
                    showLiveCaptureBar.toggle()
                }
                if showLiveCaptureBar && captureController.availableDevices.isEmpty {
                    captureController.refreshDevices()
                }
            } label: {
                HStack(spacing: 5) {
                    if captureController.isCapturing {
                        Circle()
                            .fill(Color.red)
                            .frame(width: 7, height: 7)
                            .opacity(pulseCaptureDot ? 0.25 : 1.0)
                        Text("Live (\(captureController.capturedCount))")
                    } else {
                        Image(systemName: "record.circle")
                            .foregroundStyle(showLiveCaptureBar ? Color.red : Color.primary)
                        Text("Capture")
                    }
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .fixedSize()

            Menu {
                Button {
                    exportFilteredPCAP()
                } label: {
                    Label("Export Filtered PCAP…", systemImage: "doc.zipper")
                }

                Button {
                    exportFilteredJSON()
                } label: {
                    Label("Export Packets JSON…", systemImage: "curlybraces")
                }
            } label: {
                Label("Export", systemImage: "square.and.arrow.up")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .disabled(store.filteredPackets.isEmpty)

            if let summary = store.packetLoadSummary {
                Text(summary)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }

            Spacer(minLength: 8)

            Picker("", selection: $subMode) {
                ForEach(SubMode.allCases, id: \.self) { m in
                    Text(m.rawValue).tag(m)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .fixedSize()

            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    packetAI.isDrawerOpen.toggle()
                }
            } label: {
                Label("Ask AI", systemImage: "sparkles")
            }
            .buttonStyle(.borderedProminent)
            .tint(packetAI.isDrawerOpen ? .purple : .accentColor)
            .controlSize(.small)
            .fixedSize()
            .help("Toggle on-device Packet AI Copilot sidebar")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    // MARK: - Live Capture Bar

    private var liveCaptureBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 5) {
                Circle()
                    .fill(captureController.isCapturing ? Color.red : Color.secondary.opacity(0.5))
                    .frame(width: 8, height: 8)
                    .opacity(captureController.isCapturing ? (pulseCaptureDot ? 0.25 : 1.0) : 1.0)
                Text("Interface")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Picker("", selection: $captureController.selectedInterface) {
                if captureController.availableDevices.isEmpty {
                    Text(captureController.selectedInterface).tag(captureController.selectedInterface)
                } else {
                    ForEach(captureController.availableDevices) { dev in
                        Text(deviceLabel(dev)).tag(dev.name)
                    }
                }
            }
            .labelsHidden()
            .frame(width: 170)
            .controlSize(.small)
            .disabled(captureController.isCapturing)

            Button {
                captureController.refreshDevices()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.borderless)
            .controlSize(.small)
            .help("Refresh capture interfaces")
            .disabled(captureController.isCapturing)

            TextField("BPF filter (optional), e.g. tcp port 443 or udp port 53", text: $captureController.bpfFilter)
                .textFieldStyle(.roundedBorder)
                .font(.system(.caption, design: .monospaced))
                .disabled(captureController.isCapturing)
                .onSubmit {
                    if !captureController.isCapturing {
                        startLiveCapture()
                    }
                }

            Picker("Max", selection: $captureController.maxPackets) {
                Text("200 pkts").tag(200)
                Text("1,000 pkts").tag(1000)
                Text("5,000 pkts").tag(5000)
                Text("Continuous (10k ring)").tag(0)
            }
            .frame(width: 158)
            .controlSize(.small)
            .disabled(captureController.isCapturing)

            Toggle("Tail", isOn: $tailNewestDuringLive)
                .toggleStyle(.checkbox)
                .controlSize(.small)
                .help("Keep newest captured packets at the top of the table during live capture")

            if captureController.hasDirectBPFAccess {
                Menu {
                    Button("Lock /dev/bpf* (0600)") {
                        captureController.requestRevokeDirectBPFAccess()
                    }
                    .disabled(captureController.isCapturing)
                } label: {
                    StatusPill(text: "BPF DIRECT", color: .green)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("/dev/bpf* is readable by admin group — native zero-password libpcap active")
            } else {
                StatusPill(text: "SUDO", color: .secondary)
                    .help("Live capture will prompt for sudo password (or grant session BPF access in the dialog)")
            }

            if captureController.isCapturing {
                Button {
                    captureController.stopCapture()
                } label: {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(Color.white)
                            .frame(width: 6, height: 6)
                            .opacity(pulseCaptureDot ? 0.3 : 1.0)
                        if captureController.maxPackets == 0 {
                            Text("Stop (\(captureController.totalCapturedPackets))")
                        } else {
                            Text("Stop (\(captureController.totalCapturedPackets)/\(captureController.maxPackets))")
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.small)
                .fixedSize()
            } else {
                Button {
                    startLiveCapture()
                } label: {
                    Label("Start Capture", systemImage: "record.circle.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.small)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
        .background(Color.red.opacity(captureController.isCapturing ? 0.06 : 0.025))
    }

    // MARK: - Display Filter Bar & Banners

    private var displayFilterBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "line.3.horizontal.decrease.circle")
                .foregroundStyle(store.displayFilterError == nil ? Color.secondary : Color.red)

            TextField("Display filter (-Y), e.g. http || dns || tcp.flags.rst == 1 || frame contains \"secret\"", text: $store.displayFilterText)
                .textFieldStyle(.roundedBorder)
                .font(.system(.caption, design: .monospaced))
                .onSubmit { store.applyDisplayFilter() }

            Button("Apply") { store.applyDisplayFilter() }
                .controlSize(.small)

            if !store.displayFilterText.isEmpty {
                Button("Clear") {
                    store.displayFilterText = ""
                    store.applyDisplayFilter()
                }
                .controlSize(.small)
            }

            ForEach(["http", "dns", "arp", "tcp.flags.rst == 1"], id: \.self) { preset in
                Button(preset) {
                    store.displayFilterText = preset
                    store.applyDisplayFilter()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
        .background(Color.primary.opacity(0.02))
    }

    @ViewBuilder
    private var statusBanners: some View {
        if let err = store.displayFilterError {
            HStack {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                Text(err).font(.caption).foregroundStyle(.red)
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 4)
            .background(Color.red.opacity(0.08))
        }

        if let captureErr = captureController.errorMessage {
            HStack(spacing: 8) {
                Image(systemName: captureController.isPermissionError ? "lock.shield.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(captureController.isPermissionError ? .orange : .red)
                Text(captureErr)
                    .font(.caption)
                    .foregroundStyle(.primary)
                Spacer()
                if captureController.isPermissionError {
                    Button("Authenticate with Sudo…") {
                        startLiveCapture()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
                    .fixedSize()

                    Button("Copy CLI Command") {
                        let cmd = "sudo limen pkt capture -i \(captureController.selectedInterface) -w out.pcap"
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(cmd, forType: .string)
                        exportStatusBanner = "Copied command to clipboard: \(cmd)"
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .fixedSize()
                }
                Button {
                    captureController.errorMessage = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.borderless)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 6)
            .background((captureController.isPermissionError ? Color.orange : Color.red).opacity(0.10))
        }

        if let msg = exportStatusBanner {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                Text(msg).font(.caption)
                Spacer()
                Button {
                    exportStatusBanner = nil
                } label: {
                    Image(systemName: "xmark").font(.caption2)
                }
                .buttonStyle(.borderless)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 5)
            .background(Color.green.opacity(0.08))
        }

        if let err = exportErrorBanner {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                Text(err).font(.caption).foregroundStyle(.red)
                Spacer()
                Button {
                    exportErrorBanner = nil
                } label: {
                    Image(systemName: "xmark").font(.caption2)
                }
                .buttonStyle(.borderless)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 5)
            .background(Color.red.opacity(0.08))
        }
    }

    // MARK: - 3-Pane Inspector

    private var inspectorThreePane: some View {
        VSplitView {
            // Top: Packet List
            Table(displayedPackets, selection: $selectedPacketID) {
                TableColumn("#") { p in
                    Text("\(p.number)").font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                }
                .width(min: 44, ideal: 54, max: 70)

                TableColumn("Time") { p in
                    Text(String(format: "%.6f", p.relativeSeconds))
                        .font(.system(.caption, design: .monospaced))
                }
                .width(min: 76, ideal: 90, max: 110)

                TableColumn("Source") { p in
                    Text(p.sourcePort.map { "\(p.source):\($0)" } ?? p.source)
                        .font(.system(.caption, design: .monospaced))
                }
                .width(min: 130, ideal: 165)

                TableColumn("Destination") { p in
                    Text(p.destinationPort.map { "\(p.destination):\($0)" } ?? p.destination)
                        .font(.system(.caption, design: .monospaced))
                }
                .width(min: 130, ideal: 165)

                TableColumn("Process") { p in
                    if let name = p.processName {
                        Text(verbatim: p.pid.map { "\(name) (\($0))" } ?? name)
                            .font(.system(.caption2, design: .monospaced))
                            .lineLimit(1)
                    } else {
                        Text("-")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .width(min: 80, ideal: 115, max: 155)

                TableColumn("Proto") { p in
                    StatusPill(text: p.topProtocol, color: protoColor(p.topProtocol))
                }
                .width(min: 60, ideal: 75, max: 95)

                TableColumn("Len") { p in
                    Text("\(p.wireLength)").font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                }
                .width(min: 46, ideal: 56, max: 70)

                TableColumn("Info") { p in
                    Text(p.info).font(.caption).lineLimit(1)
                }
            }
            .frame(minHeight: 200)

            // Bottom: Protocol Tree + Synchronized Highlighted Hex/ASCII Dump
            if let pkt = selectedPacket {
                HSplitView {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(pkt.layers.enumerated()), id: \.offset) { layerIdx, layer in
                                let layerItemID = "layer-\(layerIdx)"
                                let isLayerSelected = selectedTreeItemID == layerItemID
                                DisclosureGroup {
                                    VStack(alignment: .leading, spacing: 2) {
                                        ForEach(Array(layer.fields.enumerated()), id: \.offset) { fieldIdx, f in
                                            let fieldItemID = "field-\(layerIdx)-\(fieldIdx)"
                                            let isFieldSelected = selectedTreeItemID == fieldItemID
                                            let targetSpan = f.span ?? layer.span
                                            HStack(alignment: .top, spacing: 6) {
                                                Text(f.label + ":")
                                                    .font(.caption2)
                                                    .foregroundStyle(isFieldSelected ? Color.primary : Color.secondary)
                                                Text(f.value)
                                                    .font(.system(.caption2, design: .monospaced))
                                                    .fontWeight(isFieldSelected ? .semibold : .regular)
                                                    .textSelection(.enabled)
                                                Spacer(minLength: 4)
                                                if let fSpan = f.span, isFieldSelected {
                                                    Text("\(fSpan.offset)..\(fSpan.endOffset)")
                                                        .font(.system(size: 9, design: .monospaced))
                                                        .foregroundStyle(Color.accentColor)
                                                }
                                            }
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(
                                                RoundedRectangle(cornerRadius: 4)
                                                    .fill(isFieldSelected ? Color.accentColor.opacity(0.18) : Color.clear)
                                            )
                                            .contentShape(Rectangle())
                                            .onTapGesture {
                                                toggleHighlight(span: targetSpan, itemID: fieldItemID)
                                            }
                                        }
                                    }
                                    .padding(.leading, 8)
                                } label: {
                                    HStack(spacing: 6) {
                                        Text(layer.title)
                                            .font(.caption)
                                            .fontWeight(.semibold)
                                            .foregroundStyle(isLayerSelected ? Color.accentColor : Color.primary)
                                        Spacer()
                                        if layer.span.length > 0 {
                                            Text("\(layer.span.offset)..\(layer.span.endOffset) (\(layer.span.length) B)")
                                                .font(.system(size: 10, design: .monospaced))
                                                .foregroundStyle(isLayerSelected ? Color.accentColor : Color.secondary)
                                        }
                                    }
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 3)
                                    .background(
                                        RoundedRectangle(cornerRadius: 5)
                                            .fill(isLayerSelected ? Color.accentColor.opacity(0.16) : Color.clear)
                                    )
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        toggleHighlight(span: layer.span, itemID: layerItemID)
                                    }
                                }
                            }
                        }
                        .padding(12)
                    }
                    .frame(minWidth: 300)

                    VStack(spacing: 0) {
                        HStack(spacing: 8) {
                            Text("Hex / ASCII (\(pkt.rawBytes.count) B)")
                                .font(.caption2)
                                .fontWeight(.semibold)
                                .foregroundStyle(.secondary)
                            if let span = highlightedSpan, span.length > 0 {
                                StatusPill(
                                    text: "Bytes \(span.offset)..\(span.endOffset) (\(span.length) B)",
                                    color: .accentColor
                                )
                                Button("Clear") {
                                    highlightedSpan = nil
                                    selectedTreeItemID = nil
                                }
                                .buttonStyle(.borderless)
                                .font(.caption2)
                            } else {
                                Text("Click any layer or field to highlight bytes")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                            Spacer()
                            Button {
                                packetAI.ask(
                                    question: "Inspect and explain Frame #\(pkt.number) in detail, including its L4/L7 protocol fields and what this packet is doing.",
                                    packetStore: store,
                                    desktopStore: desktopStore,
                                    selectedPacket: pkt,
                                    selectedStreamID: selectedStreamID
                                )
                            } label: {
                                Label("Explain #\(pkt.number)", systemImage: "sparkles")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                            .help("Ask Packet AI to explain Frame #\(pkt.number)")
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Color.primary.opacity(0.02))

                        Divider()

                        ScrollView {
                            Text(cachedHexDump)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(12)
                        }
                    }
                    .frame(minWidth: 320)
                    .task(id: HexDumpRenderKey(packetID: pkt.id, span: highlightedSpan)) {
                        let data = pkt.rawBytes
                        let span = highlightedSpan
                        cachedHexDump = await Task.detached(priority: .userInitiated) {
                            HighlightedHexDumpBuilder.build(data, highlightedSpan: span, maxBytes: 4096)
                        }.value
                    }
                }
                .frame(minHeight: 180)
            }
        }
    }

    // MARK: - Expert Info

    private var expertInfoView: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let expert = store.expertReport {
                HStack(spacing: 12) {
                    StatusPill(text: "ERRORS: \(expert.errorCount)", color: .red)
                    StatusPill(text: "WARNINGS: \(expert.warnCount)", color: .orange)
                    StatusPill(text: "NOTES: \(expert.noteCount)", color: .blue)
                    StatusPill(text: "RETRANSMITS: \(expert.retransmissionCount)", color: .purple)
                    StatusPill(text: "RST: \(expert.rstCount)", color: .red)
                    StatusPill(text: "ZERO-WIN: \(expert.zeroWindowCount)", color: .orange)
                    Spacer()
                    Text("Click any finding to jump to its frame")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.primary.opacity(0.02))

                Divider()

                List(expert.items) { item in
                    Button {
                        selectedPacketID = item.packetNumber
                        subMode = .inspector
                    } label: {
                        HStack(alignment: .top, spacing: 10) {
                            StatusPill(text: item.severity.rawValue.uppercased(), color: item.severity.swiftUIColor)
                            Text("#\(item.packetNumber)")
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .frame(width: 44, alignment: .leading)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(item.title).font(.caption).fontWeight(.semibold)
                                    Text("• \(item.protocolName)").font(.caption2).foregroundStyle(.secondary)
                                }
                                Text(item.detail).font(.caption2).foregroundStyle(.secondary)
                                Text(item.endpoints).font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary)
                            }
                            Spacer()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                .listStyle(.inset)
            }
        }
    }

    // MARK: - Reassembled Streams

    private var streamsView: some View {
        HSplitView {
            List(store.streams, selection: $selectedStreamID) { s in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        StatusPill(text: s.transport.rawValue, color: .indigo)
                        Text("Stream #\(s.streamId)")
                            .font(.caption)
                            .fontWeight(.semibold)
                        Spacer()
                        Text("\(s.totalPayloadBytes) B")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    Text("\(s.clientEndpoint) ↔ \(s.serverEndpoint)")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .padding(.vertical, 3)
                .tag(s.id)
            }
            .frame(minWidth: 260, maxWidth: 360)

            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    Picker("Format", selection: $streamFormat) {
                        Text("ASCII").tag(StreamOutputFormat.ascii)
                        Text("HTTP").tag(StreamOutputFormat.http)
                        Text("Hex").tag(StreamOutputFormat.hex)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 190)

                    Toggle("Redact sensitive headers", isOn: $redactSecrets)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                    Spacer()
                    if let activeStream = store.streams.first(where: { $0.id == selectedStreamID }) ?? store.streams.first {
                        Button {
                            packetAI.ask(
                                question: "Follow and explain Stream #\(activeStream.streamId) (\(activeStream.clientEndpoint) <-> \(activeStream.serverEndpoint)), summarizing what was exchanged and any anomalies.",
                                packetStore: store,
                                desktopStore: desktopStore,
                                selectedPacket: selectedPacket,
                                selectedStreamID: activeStream.streamId
                            )
                        } label: {
                            Label("Explain Stream #\(activeStream.streamId)", systemImage: "sparkles")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(Color.primary.opacity(0.02))

                Divider()

                if let summary = store.streams.first(where: { $0.id == selectedStreamID }) ?? store.streams.first {
                    ScrollView {
                        Text(cachedStreamText.isEmpty ? "Reassembling stream #\(summary.streamId)…" : cachedStreamText)
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(14)
                    }
                    .task(id: "\(summary.streamId)-\(streamFormat.rawValue)-\(redactSecrets)") {
                        cachedStreamText = await store.renderStreamAsync(
                            streamId: summary.streamId,
                            format: streamFormat,
                            redactSecrets: redactSecrets
                        )
                    }
                } else {
                    ContentUnavailableView("No Reassembled Streams", systemImage: "arrow.left.arrow.right", description: Text("No TCP/UDP payload streams found in this capture."))
                }
            }
        }
    }

    // MARK: - Statistics

    private var statisticsView: some View {
        ScrollView {
            if let stats = store.packetStats {
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 12) {
                        MetricCard(title: "Total Packets", value: "\(stats.totalPackets)", subtitle: String(format: "%.3f s capture", stats.durationSeconds), systemImage: "shippingbox", tint: .blue)
                        MetricCard(title: "Total Volume", value: LimenCore.formatBytes(UInt64(max(0, stats.totalBytes))), subtitle: "Avg \(LimenCore.formatBytesPerSecond(stats.avgBytesPerSecond))", systemImage: "internaldrive", tint: .cyan)
                        MetricCard(title: "Peak Rate (vDSP)", value: LimenCore.formatBytesPerSecond(stats.peakBytesPerSecond), subtitle: "\(stats.ioGraph.count) I/O buckets", systemImage: "bolt.fill", tint: .indigo)
                        MetricCard(title: "L7 Activity", value: "DNS \(stats.dns.queries) / HTTP \(stats.http.requests)", subtitle: "TLS ClientHello: \(stats.tls.clientHellos)", systemImage: "globe", tint: .green)
                    }

                    HStack(alignment: .top, spacing: 14) {
                        SectionCard(title: "Protocol Hierarchy", subtitle: "Packet & byte share") {
                            VStack(alignment: .leading, spacing: 5) {
                                ForEach(Array(stats.protocolHierarchy.enumerated()), id: \.offset) { _, entry in
                                    HStack {
                                        Text(String(repeating: "  ", count: entry.depth) + entry.protocolId.uppercased())
                                            .font(.system(.caption, design: .monospaced))
                                            .fontWeight(entry.depth == 0 ? .semibold : .regular)
                                        Spacer()
                                        Text(String(format: "%d pkts (%.1f%%)", entry.packets, entry.packetPercent))
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }

                        SectionCard(title: "Top Conversations", subtitle: "By total bytes") {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(Array(stats.conversations.prefix(10).enumerated()), id: \.offset) { _, conv in
                                    HStack {
                                        StatusPill(text: conv.transport, color: .indigo)
                                        Text("\(conv.endpointA) ↔ \(conv.endpointB)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .lineLimit(1)
                                        Spacer()
                                        Text("\(conv.totalPackets) pkts • \(LimenCore.formatBytes(UInt64(max(0, conv.totalBytes))))")
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(20)
            }
        }
    }

    // MARK: - Sudo Password Sheet

    private var sudoPasswordSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "lock.shield.fill")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Administrator Password Required")
                        .font(.headline)
                    Text(captureController.passwordSheetPurpose == .revokeBPF
                         ? "Restore /dev/bpf* permissions to root:wheel (0600)"
                         : "Live packet capture on \(captureController.selectedInterface)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Text(captureController.passwordSheetPurpose == .revokeBPF
                 ? "This locks /dev/bpf* back to root-only access so future captures require sudo."
                 : "Live packet capture on \(captureController.selectedInterface) requires /dev/bpf access via sudo. Your password is used once and never stored.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            SecureField("macOS Password", text: $sudoPassword)
                .textFieldStyle(.roundedBorder)
                .focused($isPasswordFieldFocused)
                .disabled(captureController.isAuthenticating)
                .onSubmit {
                    submitSudoPassword()
                }

            if captureController.passwordSheetPurpose == .capture {
                Toggle("Grant BPF capture access until reboot (skip password next time)", isOn: $captureController.grantBPFAccessOnAuth)
                    .toggleStyle(.checkbox)
                    .font(.caption)
                    .disabled(captureController.isAuthenticating)
            }

            if let authErr = captureController.authErrorMessage {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(authErr)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    sudoPassword = ""
                    captureController.cancelPasswordPrompt()
                }
                .keyboardShortcut(.cancelAction)

                Button {
                    submitSudoPassword()
                } label: {
                    HStack(spacing: 6) {
                        if captureController.isAuthenticating {
                            ProgressView()
                                .controlSize(.small)
                        }
                        Text(captureController.isAuthenticating
                             ? "Working…"
                             : (captureController.passwordSheetPurpose == .revokeBPF ? "Lock /dev/bpf*" : "Authenticate & Capture"))
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(sudoPassword.isEmpty || captureController.isAuthenticating)
            }
        }
        .padding(20)
        .frame(width: 390)
        .onAppear {
            isPasswordFieldFocused = true
        }
        .onDisappear {
            sudoPassword = ""
        }
    }

    private func submitSudoPassword() {
        let pw = sudoPassword
        guard !pw.isEmpty, !captureController.isAuthenticating else { return }
        sudoPassword = ""
        captureController.submitSudoPassword(pw, into: store)
    }

    // MARK: - Actions & Helpers

    private func toggleHighlight(span: ByteSpan, itemID: String) {
        if selectedTreeItemID == itemID {
            selectedTreeItemID = nil
            highlightedSpan = nil
        } else {
            selectedTreeItemID = itemID
            highlightedSpan = span.length > 0 ? span : nil
        }
    }

    private func startLiveCapture() {
        exportStatusBanner = nil
        exportErrorBanner = nil
        highlightedSpan = nil
        selectedTreeItemID = nil
        selectedPacketID = nil
        captureController.startCapture(
            interface: captureController.selectedInterface,
            bpfFilter: captureController.bpfFilter,
            maxPackets: captureController.maxPackets,
            into: store
        )
    }

    private func deviceLabel(_ dev: CaptureDeviceInfo) -> String {
        if dev.isLoopback {
            return "\(dev.name) (Loopback)"
        }
        if let desc = dev.description, !desc.isEmpty, desc != dev.name {
            return "\(dev.name) (\(desc))"
        }
        return dev.name
    }

    private func exportFilteredPCAP() {
        exportStatusBanner = nil
        exportErrorBanner = nil

        let panel = NSSavePanel()
        panel.title = "Export Filtered Capture (PCAP)"
        panel.nameFieldStringValue = "limen-filtered-capture.pcap"
        panel.allowedContentTypes = [UTType(filenameExtension: "pcap") ?? .data]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let count = try store.exportFilteredPCAP(to: url)
            exportStatusBanner = "Exported \(count) packet\(count == 1 ? "" : "s") to \(url.lastPathComponent)"
        } catch {
            exportErrorBanner = "PCAP export failed: \(error.localizedDescription)"
        }
    }

    private func exportFilteredJSON() {
        exportStatusBanner = nil
        exportErrorBanner = nil

        let panel = NSSavePanel()
        panel.title = "Export Packets (JSON)"
        panel.nameFieldStringValue = "limen-packets.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let count = try store.exportFilteredJSON(to: url)
            exportStatusBanner = "Exported \(count) packet\(count == 1 ? "" : "s") to \(url.lastPathComponent)"
        } catch {
            exportErrorBanner = "JSON export failed: \(error.localizedDescription)"
        }
    }

    private func protoColor(_ proto: String) -> Color {
        switch proto.uppercased() {
        case "HTTP", "HTTPS", "TLS", "QUIC": return .green
        case "DNS", "MDNS": return .cyan
        case "TCP": return .blue
        case "UDP": return .indigo
        case "ARP": return .orange
        case "ICMP", "ICMPV6": return .purple
        default: return .secondary
        }
    }
}
