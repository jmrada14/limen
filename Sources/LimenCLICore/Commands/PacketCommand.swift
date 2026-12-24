//
//  PacketCommand.swift
//  LimenCLICore
//
//  `limen pkt` (aliases `shark`, `packet`): Wireshark-style packet capture,
//  display filters, field extraction, interactive 3-pane TUI, stream reassembly,
//  statistics/I/O graphs, expert anomaly analysis, and hardware acceleration info.
//

import ArgumentParser
import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct PacketCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "pkt",
        abstract: "Capture, filter, dissect, reassemble, and analyze packets (Wireshark-class native toolkit).",
        discussion: """
        EXAMPLES:
          limen pkt interfaces --json
          sudo limen pkt capture -i en0 -c 200 -f "tcp port 443" -w out.pcap
          limen pkt read out.pcap -Y "dns || tls" --json
          limen pkt read out.pcap -e ip.dst -e tls.handshake.ja3 --header
          limen pkt expert out.pcap --json
          limen pkt follow out.pcap --stream 0 --format ascii

        FILTER TIPS:
          -f <bpf>      Kernel BPF filter (e.g. 'tcp and port 443', 'udp port 53')
          -Y <display>  Wireshark-style filter (e.g. 'http || dns || tcp.flags.rst == 1')
          -e <field>    Repeatable field extraction (see `limen capabilities --json`)

        AGENT NOTES:
          Always pass `-c <N>` or `--duration <sec>` with `pkt capture`.
          Use `pkt read` / `pkt expert` / `pkt stats` / `pkt follow` instead of `pkt tui`.
        """,
        subcommands: [
            PacketInterfacesCommand.self,
            PacketCaptureCommand.self,
            PacketReadCommand.self,
            PacketTUICommand.self,
            PacketFollowCommand.self,
            PacketStatsCommand.self,
            PacketExpertCommand.self,
        ],
        defaultSubcommand: PacketInterfacesCommand.self,
        aliases: ["shark", "packet"]
    )

    public init() {}
}

// MARK: - `limen pkt interfaces`

public struct PacketInterfacesCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "interfaces",
        abstract: "List capture-capable interfaces and hardware acceleration profile.",
        aliases: ["devs"]
    )

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let hw = PacketParallelEngine.hardwareProfile
        let devices: [CaptureDeviceInfo]
        do {
            devices = try await LimenCore.shared.packets.listCaptureDevices()
        } catch let err as PacketCaptureError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        }

        if json {
            struct Payload: Encodable {
                let libpcapVersion: String?
                let hardware: HardwareAccelerationProfile
                let devices: [CaptureDeviceInfo]
            }
            try JSONOutput.printJSON(Payload(
                libpcapVersion: LibpcapBridge.versionString,
                hardware: hw,
                devices: devices
            ))
            return
        }

        if let ver = LibpcapBridge.versionString {
            print(style.bold(style.cyan("LIMEN PKT INTERFACES")) + style.dim("  •  \(ver)"))
        } else {
            print(style.bold(style.cyan("LIMEN PKT INTERFACES")))
        }
        let bufMB = hw.recommendedPcapBufferBytes / (1024 * 1024)
        let coreDesc = hw.efficiencyCores > 0
            ? "\(hw.performanceCores)P+\(hw.efficiencyCores)E cores"
            : "\(hw.performanceCores) core(s)"
        let accelTag = hw.isAppleSilicon ? "Apple Silicon + Accelerate/vDSP" : "SIMD16 + multi-core"
        print(style.dim("Engine: \(hw.cpuBrand) [\(hw.architecture)]  •  \(coreDesc)  •  cache \(hw.cacheLineBytes)B  •  buffer \(bufMB) MiB  •  \(accelTag)"))
        print(style.dim(String(repeating: "─", count: 78)))

        let columns = [
            TableColumn("NAME", minWidth: 10),
            TableColumn("STATE", minWidth: 5),
            TableColumn("CAPTURE", minWidth: 7),
            TableColumn("IPv4", maxWidth: 20),
            TableColumn("DESCRIPTION", maxWidth: 34),
        ]
        let rows: [[String]] = devices.map { d in
            let stateText = d.isUp ? style.green("UP") : style.dim("DOWN")
            let capText = d.canCaptureLive ? style.green("ready") : style.yellow("priv")
            let ipv4Text = d.ipv4Addresses.joined(separator: ", ")
            let descText = d.description ?? (d.isLoopback ? "Loopback" : "-")
            return [style.bold(d.name), stateText, capText, ipv4Text, descText]
        }
        print(TableFormatter.render(columns: columns, rows: rows, style: style))

        if !devices.isEmpty && !devices[0].canCaptureLive {
            print("")
            #if os(macOS)
            print(style.dim("Tip: Live capture requires /dev/bpf* read access (run with sudo or install Wireshark's ChmodBPF)."))
            #else
            print(style.dim("Tip: Live capture requires root or CAP_NET_RAW (e.g. `sudo limen pkt capture -i <iface>`). Offline `limen pkt read <file>` needs no elevated privileges."))
            #endif
        }
    }
}

// MARK: - `limen pkt capture`

public struct PacketCaptureCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "capture",
        abstract: "Capture and dissect live packets with BPF/display filters, field extraction, PID attribution, and ring-buffer PCAP export.",
        aliases: ["cap"]
    )

    @Option(name: .shortAndLong, help: "Interface to capture on (defaults to first active non-loopback interface).")
    var interface: String?

    @Option(name: .shortAndLong, help: "BPF capture filter expression (e.g. 'tcp and port 443').")
    var filter: String?

    @Option(name: [.customShort("Y"), .long], help: "Wireshark-style display filter expression (e.g. 'tls || dns').")
    var displayFilter: String?

    @Option(name: [.customShort("e"), .long], parsing: .singleValue, help: "Extract specific field(s) per packet (repeatable, tshark-style).")
    var field: [String] = []

    @Option(name: .long, help: "Field separator for -e output (default: tab).")
    var separator: String = "\t"

    @Flag(name: .long, help: "Print header row for -e field extraction.")
    var header: Bool = false

    @Option(name: .shortAndLong, help: "Stop after capturing this many packets (0 = until Ctrl-C).")
    var count: Int = 0

    @Option(name: .long, help: "Stop after this many seconds.")
    var duration: Double?

    @Option(name: .shortAndLong, help: "Snapshot length per packet in bytes.")
    var snaplen: Int32 = 65535

    @Option(name: [.customShort("B"), .long], help: "Kernel capture ring buffer size in MiB.")
    var bufferSizeMB: Int?

    @Flag(name: .long, help: "Disable promiscuous mode.")
    var noPromisc: Bool = false

    @Option(name: .long, help: "Only emit packets attributed to this PID.")
    var pid: Int32?

    @Option(name: .long, help: "Only emit packets attributed to processes matching this name substring.")
    var process: String?

    @Option(name: .shortAndLong, help: "Write captured packets to a classic PCAP file (or ring-buffer stem).")
    var write: String?

    @Option(name: .long, help: "Rotate PCAP output files at this size in MiB.")
    var ringSizeMB: Double?

    @Option(name: .long, help: "Maximum number of rotated ring-buffer files to keep (0 = unlimited).")
    var ringFiles: Int = 0

    @Flag(name: .customShort("V"), help: "Print expanded L2-L7 protocol tree for each packet.")
    var verbose: Bool = false

    @Flag(name: .customShort("x"), help: "Print hex/ASCII dump for each packet.")
    var hex: Bool = false

    @Flag(name: .long, help: "Emit newline-delimited JSON objects (one per packet).")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let writeURL = write.map { URL(fileURLWithPath: $0) }
        let showVerbose = verbose
        let showHex = hex
        let jsonMode = json
        let extractedFields = field
        let fieldSep = separator

        if !jsonMode {
            let targetDesc = interface ?? "auto"
            let filterDesc = filter.map { "  •  bpf '\($0)'" } ?? ""
            let dispDesc = displayFilter.map { "  •  display '\($0)'" } ?? ""
            fputs("Capturing on \(targetDesc)\(filterDesc)\(dispDesc) (Ctrl-C to stop)...\n", stderr)
            fflush(stderr)
            if !extractedFields.isEmpty && header {
                print(extractedFields.joined(separator: fieldSep))
                fflush(stdout)
            }
        }

        let summary: LiveCaptureSummary
        do {
            summary = try await LimenCore.shared.packets.captureLive(
                interface: interface,
                bpfFilter: filter,
                displayFilter: displayFilter,
                count: max(0, count),
                durationSeconds: duration,
                snaplen: snaplen,
                promiscuous: !noPromisc,
                bufferSizeMB: bufferSizeMB,
                pidFilter: pid,
                processFilter: process,
                writeTo: writeURL,
                ringFileSizeMB: ringSizeMB,
                ringMaxFiles: max(0, ringFiles)
            ) { packet in
                if jsonMode {
                    PacketOutputFormatter.printPacketJSONLine(packet)
                } else if !extractedFields.isEmpty {
                    let row = PacketFieldExtractor.extractRow(fields: extractedFields, from: packet)
                    print(row.joined(separator: fieldSep))
                } else {
                    PacketOutputFormatter.printPacket(packet, verbose: showVerbose, hex: showHex, style: style)
                }
                fflush(stdout)
            }
        } catch let err as PacketCaptureError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        } catch let err as DisplayFilterError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        }

        if !jsonMode {
            fputs(
                "\nCaptured \(summary.packetsCaptured) packet(s) on \(summary.interface) [\(summary.linkTypeName)] in " +
                String(format: "%.2fs", summary.durationSeconds) +
                "  •  recv=\(summary.packetsReceivedByFilter) drop=\(summary.packetsDroppedByKernel) ifdrop=\(summary.packetsDroppedByInterface)\n",
                stderr
            )
            if let out = summary.outputFile {
                fputs("Saved capture to \(out)\n", stderr)
            }
            fflush(stderr)
        }
    }
}

// MARK: - `limen pkt read`

public struct PacketReadCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "read",
        abstract: "Read, filter, dissect, extract fields from, or inspect a PCAP/PCAPNG file.",
        aliases: ["inspect"]
    )

    @Argument(help: "Path to a .pcap or .pcapng file.")
    var file: String

    @Option(name: .shortAndLong, help: "Offline BPF filter expression (e.g. 'udp port 53').")
    var filter: String?

    @Option(name: [.customShort("Y"), .long], help: "Wireshark-style display filter (e.g. 'tls || (dns && !dns.qry.name contains \"ads\")').")
    var displayFilter: String?

    @Option(name: .long, help: "Filter by top or layer protocol name (e.g. dns, tls, http, quic, ssh, dhcp, ntp, arp, tcp, udp).")
    var proto: String?

    @Option(name: [.customShort("e"), .long], parsing: .singleValue, help: "Extract specific field(s) per packet (repeatable, tshark-style).")
    var field: [String] = []

    @Option(name: .long, help: "Field separator for -e output (default: tab).")
    var separator: String = "\t"

    @Flag(name: .long, help: "Print header row for -e field extraction.")
    var header: Bool = false

    @Option(name: .shortAndLong, help: "Maximum number of matching packets to display (0 = all).")
    var count: Int = 0

    @Option(name: .long, help: "Skip the first N matching packets.")
    var offset: Int = 0

    @Option(name: .shortAndLong, help: "Write filtered matching packets to a new PCAP file.")
    var write: String?

    @Flag(name: .customShort("V"), help: "Print expanded L2-L7 protocol tree for each packet.")
    var verbose: Bool = false

    @Flag(name: .customShort("x"), help: "Print hex/ASCII dump for each packet.")
    var hex: Bool = false

    @Flag(name: .long, help: "Open results in the interactive 3-pane packet inspector TUI.")
    var tui: Bool = false

    @Flag(name: .long, help: "Output JSON array.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let url = URL(fileURLWithPath: file)
        let writeURL = write.map { URL(fileURLWithPath: $0) }

        if tui && !TerminalController.isInteractiveTTY {
            fputs("Error: Interactive TUI requires a TTY terminal.\n", stderr)
            throw ExitCode.failure
        }

        let packets: [DissectedPacket]
        do {
            packets = try LimenCore.shared.packets.readCaptureFile(
                url: url,
                bpfFilter: filter,
                displayFilter: displayFilter,
                protocolFilter: proto,
                offset: max(0, offset),
                limit: max(0, count),
                writeFilteredTo: writeURL
            )
        } catch let err as PacketCaptureError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        } catch let err as DisplayFilterError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        }

        if tui {
            let state = PacketInspectorState(packets: packets)
            let inspector = PacketInspectorTUI(sourceLabel: url.lastPathComponent, style: style)
            try inspector.runOffline(initialState: state)
            return
        }

        if json {
            try JSONOutput.printJSON(packets)
            return
        }

        if !field.isEmpty {
            let output = PacketFieldExtractor.formatRows(
                packets: packets,
                fields: field,
                separator: separator,
                includeHeader: header
            )
            if !output.isEmpty {
                print(output)
            }
            if let writeURL {
                fputs("\nWrote \(packets.count) filtered packet(s) to \(writeURL.path).\n", stderr)
            }
            return
        }

        if packets.isEmpty {
            print(style.dim("No matching packets found."))
            return
        }

        if verbose || hex {
            for pkt in packets {
                PacketOutputFormatter.printPacket(pkt, verbose: verbose, hex: hex, style: style)
            }
        } else {
            let columns = [
                TableColumn("NO.", alignment: .right, minWidth: 4),
                TableColumn("TIME", alignment: .right, minWidth: 9),
                TableColumn("SOURCE", maxWidth: 20),
                TableColumn("DEST", maxWidth: 20),
                TableColumn("PROTO", minWidth: 6),
                TableColumn("LEN", alignment: .right, minWidth: 5),
                TableColumn("INFO", maxWidth: 56),
            ]
            let rows = packets.map { pkt -> [String] in
                let num = String(pkt.number)
                let rel = String(format: "%.6f", pkt.relativeSeconds)
                let p = PacketOutputFormatter.colorProtocol(pkt.topProtocol, style: style)
                let len = String(pkt.wireLength)
                return [num, rel, pkt.source, pkt.destination, p, len, pkt.info]
            }
            print(TableFormatter.render(columns: columns, rows: rows, style: style))
        }

        if let writeURL {
            print(style.dim("\nWrote \(packets.count) filtered packet(s) to \(writeURL.path)."))
        }
    }
}

// MARK: - `limen pkt tui`

public struct PacketTUICommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "tui",
        abstract: "Interactive 3-pane Wireshark-style terminal inspector (offline file or live capture).",
        aliases: ["ui"]
    )

    @Argument(help: "Optional path to a .pcap or .pcapng file (omit for live capture).")
    var file: String?

    @Option(name: .shortAndLong, help: "Interface for live capture.")
    var interface: String?

    @Option(name: .shortAndLong, help: "BPF capture filter expression.")
    var filter: String?

    @Option(name: [.customShort("Y"), .long], help: "Initial display filter expression.")
    var displayFilter: String?

    @Option(name: [.customShort("B"), .long], help: "Kernel capture ring buffer size in MiB (live mode).")
    var bufferSizeMB: Int?

    public init() {}

    public func run() async throws {
        guard TerminalController.isInteractiveTTY else {
            fputs("Error: Interactive TUI requires a TTY terminal.\n", stderr)
            throw ExitCode.failure
        }

        let style = ANSIStyle.standard
        if let displayFilter, !displayFilter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            do {
                _ = try DisplayFilter.compile(displayFilter)
            } catch let err as DisplayFilterError {
                fputs("Error: \(err.localizedDescription)\n", stderr)
                throw ExitCode.failure
            }
        }

        if let file {
            let url = URL(fileURLWithPath: file)
            let packets: [DissectedPacket]
            do {
                packets = try LimenCore.shared.packets.readCaptureFile(
                    url: url,
                    bpfFilter: filter
                )
            } catch let err as PacketCaptureError {
                fputs("Error: \(err.localizedDescription)\n", stderr)
                throw ExitCode.failure
            }
            let state = PacketInspectorState(packets: packets, initialFilter: displayFilter)
            let inspector = PacketInspectorTUI(sourceLabel: url.lastPathComponent, style: style)
            try inspector.runOffline(initialState: state)
            return
        }

        // Live capture TUI mode
        let resolvedInterface: String
        do {
            if let interface, !interface.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                resolvedInterface = interface.trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                let devs = try await LimenCore.shared.packets.listCaptureDevices()
                guard let picked = devs.first(where: { $0.isUp && !$0.isLoopback && $0.name != "any" }) ?? devs.first else {
                    throw PacketCaptureError.captureFailed("No capture interfaces found.")
                }
                resolvedInterface = picked.name
            }

            let bufBytes = bufferSizeMB.map { Int32(max(1, $0) * 1024 * 1024) }
            let session = try LibpcapBridge.openLive(
                interface: resolvedInterface,
                snaplen: 65535,
                promiscuous: true,
                timeoutMs: 80,
                bpfFilter: filter,
                bufferSizeBytes: bufBytes
            )
            let state = PacketInspectorState(packets: [], initialFilter: displayFilter)
            let inspector = PacketInspectorTUI(sourceLabel: "\(resolvedInterface) [live]", style: style)
            try await inspector.runLive(session: session, initialState: state)
        } catch let err as PacketCaptureError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        }
    }
}

// MARK: - `limen pkt follow`

public struct PacketFollowCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "follow",
        abstract: "Reassemble TCP/UDP/HTTP conversations with chunked decoding and secret header redaction.",
        aliases: ["stream"]
    )

    @Argument(help: "Path to a .pcap or .pcapng file.")
    var file: String

    @Option(name: .long, help: "Stream ID to follow (default: 0).")
    var stream: Int = 0

    @Flag(name: .long, help: "List discovered TCP/UDP streams instead of following one.")
    var list: Bool = false

    @Flag(name: .long, help: "Restrict to UDP streams.")
    var udp: Bool = false

    @Option(name: .long, help: "Output format: ascii, hex, or http.")
    var format: String = "ascii"

    @Flag(name: .long, help: "Do not redact sensitive HTTP headers (Authorization, Cookie, API keys).")
    var noRedact: Bool = false

    @Option(name: [.customShort("Y"), .long], help: "Pre-filter packets with a display filter.")
    var displayFilter: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let url = URL(fileURLWithPath: file)
        let transportFilter: StreamTransport? = udp ? .udp : nil

        guard let outFormat = StreamOutputFormat(rawValue: format.lowercased()) else {
            fputs("Error: Invalid format '\(format)'. Expected one of: ascii, hex, http.\n", stderr)
            throw ExitCode.failure
        }

        let packets: [DissectedPacket]
        do {
            packets = try LimenCore.shared.packets.readCaptureFile(
                url: url,
                displayFilter: displayFilter
            )
        } catch let err as PacketCaptureError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        } catch let err as DisplayFilterError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        }

        if list {
            let summaries = StreamReassembler.listStreams(packets: packets, transport: transportFilter)
            if json {
                try JSONOutput.printJSON(summaries)
                return
            }
            if summaries.isEmpty {
                print(style.dim("No TCP/UDP streams found."))
                return
            }
            print(style.bold(style.cyan("STREAMS")) + style.dim("  •  \(summaries.count) stream(s) in \(url.lastPathComponent)"))
            let columns = [
                TableColumn("ID", alignment: .right, minWidth: 3),
                TableColumn("L4", minWidth: 4),
                TableColumn("APP", minWidth: 6),
                TableColumn("CLIENT", maxWidth: 22),
                TableColumn("SERVER", maxWidth: 22),
                TableColumn("PKTS", alignment: .right, minWidth: 5),
                TableColumn("BYTES", alignment: .right, minWidth: 7),
                TableColumn("HOST/SNI", maxWidth: 28),
            ]
            let rows = summaries.map { s in
                [
                    String(s.streamId),
                    s.transport.rawValue,
                    PacketOutputFormatter.colorProtocol(s.applicationProtocol, style: style),
                    s.clientEndpoint,
                    s.serverEndpoint,
                    String(s.packetCount),
                    String(s.totalPayloadBytes),
                    s.serverName ?? "-",
                ]
            }
            print(TableFormatter.render(columns: columns, rows: rows, style: style))
            return
        }

        guard let reassembled = StreamReassembler.followStream(
            packets: packets,
            streamId: stream,
            transport: transportFilter
        ) else {
            fputs("Error: Stream #\(stream) not found in '\(url.path)'. Run `limen pkt follow \(file) --list` to list available streams.\n", stderr)
            throw ExitCode.failure
        }

        if json {
            try JSONOutput.printJSON(reassembled)
            return
        }

        print(StreamReassembler.renderStream(reassembled, format: outFormat, redactSecrets: !noRedact))
    }
}

// MARK: - `limen pkt stats`

public struct PacketStatsCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "stats",
        abstract: "Protocol hierarchy, conversations, endpoints, I/O graph sparklines, and DNS/TLS/HTTP summaries.",
        aliases: ["stat"]
    )

    @Argument(help: "Path to a .pcap or .pcapng file.")
    var file: String

    @Option(name: .long, help: "Section to show: all, hierarchy, conversations, endpoints, io, dns, tls, http.")
    var mode: String = "all"

    @Option(name: .long, help: "I/O graph bucket width in seconds.")
    var interval: Double?

    @Option(name: .long, help: "Maximum rows per section (conversations/endpoints).")
    var limit: Int = 20

    @Option(name: [.customShort("Y"), .long], help: "Pre-filter packets with a display filter.")
    var displayFilter: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let normalizedMode = mode.lowercased()
        let validModes: Set<String> = ["all", "hierarchy", "conversations", "endpoints", "io", "dns", "tls", "http"]
        guard validModes.contains(normalizedMode) else {
            fputs("Error: Invalid mode '\(mode)'. Expected one of: all, hierarchy, conversations, endpoints, io, dns, tls, http.\n", stderr)
            throw ExitCode.failure
        }

        let url = URL(fileURLWithPath: file)
        let packets: [DissectedPacket]
        do {
            packets = try LimenCore.shared.packets.readCaptureFile(
                url: url,
                displayFilter: displayFilter
            )
        } catch let err as PacketCaptureError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        } catch let err as DisplayFilterError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        }

        let report = PacketStatisticsEngine.analyze(
            packets: packets,
            ioBucketSeconds: interval,
            topLimit: max(1, limit)
        )

        if json {
            try JSONOutput.printJSON(report)
            return
        }

        print(style.bold(style.cyan("LIMEN PKT STATS")) + style.dim("  •  \(url.lastPathComponent)"))
        print(
            "Packets: \(style.bold("\(report.totalPackets)"))  •  " +
            "Bytes: \(style.bold("\(report.totalBytes)"))  •  " +
            "Duration: \(String(format: "%.3fs", report.durationSeconds))  •  " +
            "Avg: \(String(format: "%.1f B/s", report.avgBytesPerSecond))  •  " +
            "Peak: \(String(format: "%.1f B/s", report.peakBytesPerSecond))"
        )
        #if os(macOS) && canImport(Accelerate)
        if report.ioGraph.count >= 16 {
            print(style.dim("I/O statistics accelerated with Accelerate/vDSP."))
        }
        #endif

        let showAll = (normalizedMode == "all")

        if showAll || normalizedMode == "hierarchy" {
            print("\n" + style.bold("PROTOCOL HIERARCHY"))
            let cols = [
                TableColumn("PROTOCOL", minWidth: 20),
                TableColumn("PACKETS", alignment: .right, minWidth: 8),
                TableColumn("PKT%", alignment: .right, minWidth: 7),
                TableColumn("BYTES", alignment: .right, minWidth: 9),
                TableColumn("BYTE%", alignment: .right, minWidth: 7),
            ]
            let rows = report.protocolHierarchy.map { e in
                let indent = String(repeating: "  ", count: e.depth)
                return [
                    indent + PacketOutputFormatter.colorProtocol(e.protocolId, style: style),
                    String(e.packets),
                    String(format: "%.1f%%", e.packetPercent),
                    String(e.bytes),
                    String(format: "%.1f%%", e.bytePercent),
                ]
            }
            print(TableFormatter.render(columns: cols, rows: rows, style: style))
        }

        if showAll || normalizedMode == "io" {
            print("\n" + style.bold("I/O GRAPH"))
            if report.ioGraph.isEmpty {
                print(style.dim("  No traffic buckets."))
            } else {
                let rates = report.ioGraph.map(\.bytesPerSecond)
                let width = min(60, max(20, rates.count))
                let spark = SparklineFormatter.render(rates, width: width, minPeak: 1)
                print("  Throughput: \(style.cyan(spark))  peak=\(String(format: "%.1f B/s", report.peakBytesPerSecond))")
                let bucketCols = [
                    TableColumn("BUCKET", alignment: .right, minWidth: 6),
                    TableColumn("WINDOW (s)", minWidth: 15),
                    TableColumn("PACKETS", alignment: .right, minWidth: 8),
                    TableColumn("BYTES", alignment: .right, minWidth: 9),
                    TableColumn("BYTES/S", alignment: .right, minWidth: 10),
                ]
                let bucketRows = report.ioGraph.prefix(max(1, limit)).map { b in
                    [
                        String(b.bucketIndex),
                        String(format: "%.2f–%.2f", b.startSeconds, b.endSeconds),
                        String(b.packets),
                        String(b.bytes),
                        String(format: "%.1f", b.bytesPerSecond),
                    ]
                }
                print(TableFormatter.render(columns: bucketCols, rows: bucketRows, style: style))
            }
        }

        if showAll || normalizedMode == "conversations" {
            print("\n" + style.bold("CONVERSATIONS"))
            if report.conversations.isEmpty {
                print(style.dim("  No conversations found."))
            } else {
                let cols = [
                    TableColumn("L4", minWidth: 4),
                    TableColumn("ENDPOINT A", maxWidth: 22),
                    TableColumn("ENDPOINT B", maxWidth: 22),
                    TableColumn("PKTS", alignment: .right, minWidth: 6),
                    TableColumn("BYTES", alignment: .right, minWidth: 8),
                    TableColumn("BIT/S", alignment: .right, minWidth: 10),
                ]
                let rows = report.conversations.map { c in
                    [
                        c.transport,
                        c.endpointA,
                        c.endpointB,
                        String(c.totalPackets),
                        String(c.totalBytes),
                        String(format: "%.0f", c.bitsPerSecond),
                    ]
                }
                print(TableFormatter.render(columns: cols, rows: rows, style: style))
            }
        }

        if showAll || normalizedMode == "endpoints" {
            print("\n" + style.bold("ENDPOINTS"))
            if report.endpoints.isEmpty {
                print(style.dim("  No endpoints found."))
            } else {
                let cols = [
                    TableColumn("ADDRESS", maxWidth: 24),
                    TableColumn("TX PKT", alignment: .right, minWidth: 7),
                    TableColumn("RX PKT", alignment: .right, minWidth: 7),
                    TableColumn("BYTES", alignment: .right, minWidth: 9),
                    TableColumn("PEERS", alignment: .right, minWidth: 6),
                    TableColumn("PROTOCOLS", maxWidth: 24),
                ]
                let rows = report.endpoints.map { ep in
                    [
                        ep.address,
                        String(ep.txPackets),
                        String(ep.rxPackets),
                        String(ep.totalBytes),
                        String(ep.peerCount),
                        ep.protocols.joined(separator: ", "),
                    ]
                }
                print(TableFormatter.render(columns: cols, rows: rows, style: style))
            }
        }

        if showAll || normalizedMode == "dns" {
            let d = report.dns
            print("\n" + style.bold("DNS SUMMARY"))
            let rttText = d.avgResponseTimeMs.map { String(format: "%.1f ms avg / %.1f ms max", $0, d.maxResponseTimeMs ?? $0) } ?? "-"
            print("  Queries: \(d.queries)  •  Responses: \(d.responses)  •  RTT: \(rttText)")
            if !d.rcodeCounts.isEmpty {
                print("  Rcodes: \(d.rcodeCounts.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", "))")
            }
            if !d.qtypeCounts.isEmpty {
                print("  Qtypes: \(d.qtypeCounts.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", "))")
            }
            if !d.topDomains.isEmpty {
                print("  Top domains: \(d.topDomains.joined(separator: ", "))")
            }
        }

        if showAll || normalizedMode == "tls" {
            let t = report.tls
            print("\n" + style.bold("TLS SUMMARY"))
            print("  ClientHellos: \(t.clientHellos)  •  ServerHellos: \(t.serverHellos)")
            if !t.versionCounts.isEmpty {
                print("  Versions: \(t.versionCounts.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", "))")
            }
            if !t.topSNI.isEmpty {
                print("  Top SNI: \(t.topSNI.joined(separator: ", "))")
            }
            if !t.alpnCounts.isEmpty {
                print("  ALPN: \(t.alpnCounts.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", "))")
            }
        }

        if showAll || normalizedMode == "http" {
            let h = report.http
            print("\n" + style.bold("HTTP SUMMARY"))
            print("  Requests: \(h.requests)  •  Responses: \(h.responses)")
            if !h.methodCounts.isEmpty {
                print("  Methods: \(h.methodCounts.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", "))")
            }
            if !h.statusCounts.isEmpty {
                print("  Statuses: \(h.statusCounts.sorted(by: { $0.key < $1.key }).map { "\($0.key)=\($0.value)" }.joined(separator: ", "))")
            }
            if !h.topHosts.isEmpty {
                print("  Top Hosts: \(h.topHosts.joined(separator: ", "))")
            }
        }
    }
}

// MARK: - `limen pkt expert`

public struct PacketExpertCommand: AsyncParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "expert",
        abstract: "Detect TCP retransmissions, dup ACKs, zero-window stalls, RSTs, DNS/HTTP/TLS issues, and ARP conflicts.",
        aliases: ["analyze", "diag"]
    )

    @Argument(help: "Path to a .pcap or .pcapng file.")
    var file: String

    @Option(name: .long, help: "Minimum severity to show: chat, note, warn, error.")
    var minSeverity: String = "chat"

    @Flag(name: .long, help: "Group findings by anomaly type instead of chronological list.")
    var grouped: Bool = false

    @Option(name: .long, help: "Maximum items to display.")
    var limit: Int = 100

    @Option(name: [.customShort("Y"), .long], help: "Pre-filter packets with a display filter.")
    var displayFilter: String?

    @Flag(name: .long, help: "Output JSON.")
    var json: Bool = false

    public init() {}

    public func run() async throws {
        let style = ANSIStyle.standard
        let minSev: ExpertSeverity
        switch minSeverity.lowercased() {
        case "chat": minSev = .chat
        case "note": minSev = .note
        case "warn", "warning": minSev = .warn
        case "error", "err": minSev = .error
        default:
            fputs("Error: Invalid min-severity '\(minSeverity)'. Expected one of: chat, note, warn, error.\n", stderr)
            throw ExitCode.failure
        }

        let url = URL(fileURLWithPath: file)
        let packets: [DissectedPacket]
        do {
            packets = try LimenCore.shared.packets.readCaptureFile(
                url: url,
                displayFilter: displayFilter
            )
        } catch let err as PacketCaptureError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        } catch let err as DisplayFilterError {
            fputs("Error: \(err.localizedDescription)\n", stderr)
            throw ExitCode.failure
        }

        let report = PacketExpertAnalyzer.analyze(packets: packets)
        let filteredItems = report.items.filter { $0.severity >= minSev }
        let filteredGroups = report.groups.filter { $0.severity >= minSev }

        if json {
            struct FilteredReport: Encodable {
                let totalPackets: Int
                let errorCount: Int
                let warnCount: Int
                let noteCount: Int
                let chatCount: Int
                let retransmissionCount: Int
                let duplicateAckCount: Int
                let zeroWindowCount: Int
                let rstCount: Int
                let avgHandshakeRTTMs: Double?
                let groups: [ExpertSummaryGroup]
                let items: [ExpertInfoItem]
            }
            try JSONOutput.printJSON(FilteredReport(
                totalPackets: report.totalPackets,
                errorCount: report.errorCount,
                warnCount: report.warnCount,
                noteCount: report.noteCount,
                chatCount: report.chatCount,
                retransmissionCount: report.retransmissionCount,
                duplicateAckCount: report.duplicateAckCount,
                zeroWindowCount: report.zeroWindowCount,
                rstCount: report.rstCount,
                avgHandshakeRTTMs: report.avgHandshakeRTTMs,
                groups: filteredGroups,
                items: Array(filteredItems.prefix(max(1, limit)))
            ))
            return
        }

        print(style.bold(style.cyan("LIMEN PKT EXPERT")) + style.dim("  •  \(url.lastPathComponent)"))
        let rttText = report.avgHandshakeRTTMs.map { String(format: "%.1f ms", $0) } ?? "-"
        print(
            "Errors: \(style.red("\(report.errorCount)"))  •  " +
            "Warns: \(style.yellow("\(report.warnCount)"))  •  " +
            "Notes: \(style.cyan("\(report.noteCount)"))  •  " +
            "Chat: \(style.dim("\(report.chatCount)"))"
        )
        print(
            style.dim(
                "TCP: retrans=\(report.retransmissionCount)  dupACK=\(report.duplicateAckCount)  " +
                "zeroWin=\(report.zeroWindowCount)  rst=\(report.rstCount)  avgHandshakeRTT=\(rttText)"
            )
        )
        print(style.dim(String(repeating: "─", count: 78)))

        if grouped {
            if filteredGroups.isEmpty {
                print(style.dim("No expert findings at severity >= \(minSev.rawValue)."))
                return
            }
            let cols = [
                TableColumn("SEV", minWidth: 5),
                TableColumn("GROUP", minWidth: 8),
                TableColumn("PROTO", minWidth: 6),
                TableColumn("COUNT", alignment: .right, minWidth: 5),
                TableColumn("FINDING", maxWidth: 34),
                TableColumn("SAMPLES", maxWidth: 20),
            ]
            let rows = filteredGroups.prefix(max(1, limit)).map { g in
                [
                    PacketOutputFormatter.colorSeverity(g.severity, style: style),
                    g.group.rawValue,
                    PacketOutputFormatter.colorProtocol(g.protocolName, style: style),
                    String(g.count),
                    g.title,
                    g.samplePackets.map { "#\($0)" }.joined(separator: ","),
                ]
            }
            print(TableFormatter.render(columns: cols, rows: rows, style: style))
            return
        }

        if filteredItems.isEmpty {
            print(style.dim("No expert findings at severity >= \(minSev.rawValue)."))
            return
        }

        let cols = [
            TableColumn("SEV", minWidth: 5),
            TableColumn("FRAME", alignment: .right, minWidth: 5),
            TableColumn("PROTO", minWidth: 6),
            TableColumn("FINDING", maxWidth: 28),
            TableColumn("DETAIL", maxWidth: 42),
        ]
        let rows = filteredItems.prefix(max(1, limit)).map { item in
            [
                PacketOutputFormatter.colorSeverity(item.severity, style: style),
                "#\(item.packetNumber)",
                PacketOutputFormatter.colorProtocol(item.protocolName, style: style),
                item.title,
                item.detail,
            ]
        }
        print(TableFormatter.render(columns: cols, rows: rows, style: style))
    }
}

// MARK: - Formatting Helpers

enum PacketOutputFormatter {
    static func colorProtocol(_ proto: String, style: ANSIStyle) -> String {
        switch proto.uppercased() {
        case "TLS", "QUIC": return style.green(proto)
        case "HTTP", "WEBSOCKET": return style.cyan(proto)
        case "DNS", "MDNS", "DHCP", "NTP": return style.blue(proto)
        case "ARP", "SSH": return style.yellow(proto)
        case "ICMP", "ICMPV6": return style.magenta(proto)
        default: return proto
        }
    }

    static func colorSeverity(_ severity: ExpertSeverity, style: ANSIStyle) -> String {
        switch severity {
        case .error: return style.red("ERROR")
        case .warn: return style.yellow("WARN ")
        case .note: return style.cyan("NOTE ")
        case .chat: return style.dim("CHAT ")
        }
    }

    static func printPacket(_ pkt: DissectedPacket, verbose: Bool, hex: Bool, style: ANSIStyle) {
        let procTag: String
        if let name = pkt.processName, let pid = pkt.pid {
            procTag = "  [\(name):\(pid)]"
        } else if let name = pkt.processName {
            procTag = "  [\(name)]"
        } else {
            procTag = ""
        }

        let num = ANSIStyle.padLeft("\(pkt.number)", to: 4)
        let rel = ANSIStyle.padLeft(String(format: "%.6f", pkt.relativeSeconds), to: 10)
        let protoStr = colorProtocol(ANSIStyle.padRight(pkt.topProtocol, to: 6), style: style)
        let src = ANSIStyle.padRight(ANSIStyle.truncate(pkt.source, to: 18), to: 18)
        let dst = ANSIStyle.padRight(ANSIStyle.truncate(pkt.destination, to: 18), to: 18)
        let len = ANSIStyle.padLeft("\(pkt.wireLength)", to: 5)
        print("\(num) \(rel)  \(src) → \(dst)  \(protoStr) \(len)  \(pkt.info)\(style.dim(procTag))")

        if verbose {
            for layer in pkt.layers {
                print("  " + style.bold("▸ \(layer.title)"))
                for field in layer.fields {
                    print("      \(style.dim(field.label)): \(field.value)")
                }
            }
        }
        if hex {
            let dump = HexDumpFormatter.format(pkt.rawBytes)
            for line in dump.split(separator: "\n") {
                print("  " + style.dim(String(line)))
            }
        }
        if verbose || hex {
            print("")
        }
    }

    static func printPacketJSONLine(_ pkt: DissectedPacket) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(pkt), let line = String(data: data, encoding: .utf8) {
            print(line)
        }
    }
}
