//
//  PacketInspectorTUI.swift
//  LimenCLICore
//
//  Interactive 3-pane Wireshark-style terminal UI (`limen pkt tui`):
//  Packet List + expandable Protocol Dissection Tree + synchronized Hex/ASCII view
//  highlighting the exact ByteSpan of the selected field or layer.
//

import Foundation
import LimenCore

public final class PacketInspectorTUI {
    private let terminal: TerminalController
    private let style: ANSIStyle
    private let sourceLabel: String

    public init(
        sourceLabel: String,
        terminal: TerminalController = TerminalController(),
        style: ANSIStyle = .standard
    ) {
        self.sourceLabel = sourceLabel
        self.terminal = terminal
        self.style = style
    }

    public func runOffline(initialState: PacketInspectorState) throws {
        var state = initialState
        try terminal.enterRawModeAndAlternateScreen()
        defer { terminal.restore() }

        var lastSize: TerminalSize?
        var lastFrame: String?

        while true {
            let size = TerminalController.windowSize()
            let layout = computeLayout(rows: size.rows)
            state.clampAll(packetRows: layout.packetRows, treeRowsCount: layout.treeRows, hexRows: layout.hexRows)

            let resized = (lastSize != size)
            let frame = renderFrame(state: state, size: size, layout: layout, clearAll: resized)
            if frame != lastFrame || resized {
                terminal.writeRaw(frame)
                lastFrame = frame
                lastSize = size
            }

            guard let key = terminal.readKey(timeoutMs: 200) else { continue }
            if key == .resize { continue }

            let action = state.handleKey(key, packetRows: layout.packetRows, treeRowsCount: layout.treeRows, hexRows: layout.hexRows)
            if action == .quit {
                return
            }
        }
    }

    public func runLive(
        session: LivePcapSession,
        initialState: PacketInspectorState
    ) async throws {
        var state = initialState
        let attributor = PacketProcessAttributor()
        await attributor.refreshIfNeeded()

        try terminal.enterRawModeAndAlternateScreen()
        defer {
            terminal.restore()
            session.close()
        }

        var lastSize: TerminalSize?
        var lastFrame: String?
        var firstTime: Date?
        var seq = 0

        while true {
            if !state.isPaused {
                for _ in 0..<20 {
                    guard let readRes = try? session.nextPacket() else { break }
                    switch readRes {
                    case .timeout:
                        await attributor.refreshIfNeeded()
                        break
                    case .eof:
                        state.isPaused = true
                    case .packet(let ts, let bytes, let wireLen):
                        if firstTime == nil { firstTime = ts }
                        seq += 1
                        let rel = ts.timeIntervalSince(firstTime ?? ts)
                        let raw = RawCapturedPacket(
                            number: seq,
                            timestamp: ts,
                            relativeSeconds: max(0, rel),
                            linkType: session.linkType,
                            capturedLength: bytes.count,
                            wireLength: wireLen,
                            bytes: bytes
                        )
                        var dissected = PacketDissector.dissect(raw)
                        if let owner = attributor.lookup(for: dissected) {
                            let enriched = RawCapturedPacket(
                                number: seq, timestamp: ts, relativeSeconds: max(0, rel),
                                linkType: session.linkType, capturedLength: bytes.count, wireLength: wireLen,
                                bytes: bytes, pid: owner.pid, processName: owner.processName
                            )
                            dissected = PacketDissector.dissect(enriched)
                        }
                        state.appendLivePacket(dissected)
                        continue
                    }
                    break
                }
            }

            let size = TerminalController.windowSize()
            let layout = computeLayout(rows: size.rows)
            state.clampAll(packetRows: layout.packetRows, treeRowsCount: layout.treeRows, hexRows: layout.hexRows)

            let resized = (lastSize != size)
            let frame = renderFrame(state: state, size: size, layout: layout, clearAll: resized)
            if frame != lastFrame || resized {
                terminal.writeRaw(frame)
                lastFrame = frame
                lastSize = size
            }

            if let key = terminal.readKey(timeoutMs: 80) {
                if key == .resize { continue }
                let action = state.handleKey(key, packetRows: layout.packetRows, treeRowsCount: layout.treeRows, hexRows: layout.hexRows)
                if action == .quit {
                    return
                }
            }
        }
    }

    public struct PaneLayout: Sendable {
        public let packetRows: Int
        public let treeRows: Int
        public let hexRows: Int
    }

    public func computeLayout(rows: Int) -> PaneLayout {
        // Reserve: header (1), filter (1), 3 pane titles (3), packet header (1), status (1), controls (1) = 8 lines.
        let body = max(9, rows - 8)
        let packetRows = max(3, Int((Double(body) * 0.40).rounded()))
        let treeRows = max(3, Int((Double(body) * 0.35).rounded()))
        let hexRows = max(3, body - packetRows - treeRows)
        return PaneLayout(packetRows: packetRows, treeRows: treeRows, hexRows: hexRows)
    }

    public func renderFrame(
        state: PacketInspectorState,
        size: TerminalSize,
        layout: PaneLayout? = nil,
        clearAll: Bool = false
    ) -> String {
        let cols = size.columns
        let l = layout ?? computeLayout(rows: size.rows)
        var lines: [String] = []
        lines.reserveCapacity(size.rows + 2)

        // 1. Header bar
        let hw = PacketParallelEngine.hardwareProfile
        let hwBadge = hw.isAppleSilicon ? "Apple Silicon (\(hw.performanceCores)P)" : hw.architecture
        let rightBadge = state.isPaused ? style.bgYellow(" PAUSED ") : style.bgGreen(" \(state.visiblePackets.count)/\(state.allPackets.count) pkts ")
        let leftTitle = "\(style.bold(style.cyan("LIMEN PKT")))  •  \(sourceLabel)  •  \(style.dim(hwBadge))"
        let gap = max(1, cols - ANSIStyle.visibleLength(leftTitle) - ANSIStyle.visibleLength(rightBadge))
        let headerLine = ANSIStyle.visibleLength(leftTitle) + gap + ANSIStyle.visibleLength(rightBadge) > cols
            ? ANSIStyle.truncate(leftTitle, to: max(1, cols - ANSIStyle.visibleLength(rightBadge) - 1)) + " " + rightBadge
            : leftTitle + String(repeating: " ", count: gap) + rightBadge
        lines.append(headerLine)

        // 2. Display Filter bar
        let filterPrefix = state.isEditingFilter ? style.cyan("Display Filter / ") : style.dim("Display Filter [/]: ")
        let filterBody = state.isEditingFilter ? (state.filterInputBuffer + style.inverse(" ")) : (state.filterText.isEmpty ? style.dim("e.g. tls || (dns && !dns.qry.name contains \"ads\")") : state.filterText)
        let filterStatus: String
        if state.filterError != nil {
            filterStatus = style.bgRed(" ERR ")
        } else if !state.filterText.isEmpty {
            filterStatus = style.green(" [OK]")
        } else {
            filterStatus = ""
        }
        let maxFilterCols = max(1, cols - ANSIStyle.visibleLength(filterStatus))
        lines.append(clipLine(filterPrefix + filterBody, to: maxFilterCols) + filterStatus)

        // Overlay rendering (replaces the 3 panes cleanly)
        switch state.overlay {
        case .followStream(let content):
            let totalBody = l.packetRows + l.treeRows + l.hexRows + 4
            lines.append(clipLine(style.bold(style.cyan("── Follow Stream (↑↓/jk/PgUp/PgDn scroll • Esc/q/s close) " + String(repeating: "─", count: max(0, cols)))), to: cols))
            let allLines = content.components(separatedBy: "\n")
            let start = min(max(0, state.overlayScroll), max(0, allLines.count - 1))
            let shown = allLines.dropFirst(start).prefix(totalBody - 1)
            for sLine in shown {
                lines.append(clipLine(sLine, to: cols))
            }
            for _ in shown.count..<(totalBody - 1) {
                lines.append("")
            }

        case .expertList(let items, let cursor, let scroll):
            let totalBody = l.packetRows + l.treeRows + l.hexRows + 4
            lines.append(clipLine(style.bold(style.yellow("── Expert Information (\(items.count) items • Enter jump • Esc/q/e close) " + String(repeating: "─", count: max(0, cols)))), to: cols))
            let bodyRows = max(1, totalBody - 1)
            if items.isEmpty {
                lines.append(style.dim("  No anomalies or protocol warnings detected."))
                for _ in 1..<bodyRows { lines.append("") }
            } else {
                let end = min(items.count, scroll + bodyRows)
                for idx in scroll..<end {
                    let it = items[idx]
                    let sevTag: String
                    switch it.severity {
                    case .error: sevTag = style.red("ERROR")
                    case .warn: sevTag = style.yellow("WARN ")
                    case .note: sevTag = style.cyan("NOTE ")
                    case .chat: sevTag = style.dim("CHAT ")
                    }
                    let line = "[\(sevTag)] #\(ANSIStyle.padLeft("\(it.packetNumber)", to: 4))  \(ANSIStyle.padRight(it.protocolName, to: 6))  \(it.title) — \(it.detail)"
                    let clipped = clipLine(line, to: cols)
                    lines.append(idx == cursor ? style.bgBlue(ANSIStyle.padRight(clipped, to: cols)) : clipped)
                }
                for _ in (end - scroll)..<bodyRows { lines.append("") }
            }

        case .none:
            // Pane 1: Packet List
            lines.append(paneHeader("1 Packet List", active: state.activePane == .packetList, cols: cols))
            let pktHeader = clipLine(style.bold("  NO.      TIME  SOURCE             DEST               PROTO    LEN  INFO"), to: cols)
            lines.append(pktHeader)
            if state.visiblePackets.isEmpty {
                lines.append(style.dim("  No packets match the current display filter."))
                for _ in 1..<l.packetRows { lines.append("") }
            } else {
                let end = min(state.visiblePackets.count, state.packetScroll + l.packetRows)
                for idx in state.packetScroll..<end {
                    let pkt = state.visiblePackets[idx]
                    let num = ANSIStyle.padLeft("\(pkt.number)", to: 4)
                    let rel = ANSIStyle.padLeft(String(format: "%.5f", pkt.relativeSeconds), to: 9)
                    let src = ANSIStyle.padRight(ANSIStyle.truncate(pkt.source, to: 18), to: 18)
                    let dst = ANSIStyle.padRight(ANSIStyle.truncate(pkt.destination, to: 18), to: 18)
                    let proto = ANSIStyle.padRight(PacketOutputFormatter.colorProtocol(pkt.topProtocol, style: style), to: 6)
                    let len = ANSIStyle.padLeft("\(pkt.wireLength)", to: 5)
                    let infoText = pkt.processName.map { "[\($0)] \(pkt.info)" } ?? pkt.info
                    let row = " \(num) \(rel)  \(src) \(dst) \(proto) \(len)  \(infoText)"
                    let clipped = clipLine(row, to: cols)
                    lines.append(idx == state.packetCursor ? style.bgBlue(ANSIStyle.padRight(clipped, to: cols)) : clipped)
                }
                for _ in (end - state.packetScroll)..<l.packetRows { lines.append("") }
            }

            // Pane 2: Expandable Protocol Dissection Tree
            lines.append(paneHeader("2 Protocol Tree (Enter/Space/←→ expand)", active: state.activePane == .protocolTree, cols: cols))
            let tRows = state.treeRows
            if tRows.isEmpty {
                lines.append(style.dim("  No packet selected."))
                for _ in 1..<l.treeRows { lines.append("") }
            } else {
                let end = min(tRows.count, state.treeScroll + l.treeRows)
                for idx in state.treeScroll..<end {
                    let row = tRows[idx]
                    let text: String
                    if row.isLayerHeader {
                        let arrow = row.isExpanded ? "▾" : "▸"
                        text = " \(arrow) " + style.bold(row.title)
                    } else {
                        text = "     " + row.title
                    }
                    let clipped = clipLine(text, to: cols)
                    lines.append(idx == state.treeCursor && state.activePane == .protocolTree
                        ? style.bgBlue(ANSIStyle.padRight(clipped, to: cols))
                        : (idx == state.treeCursor ? style.inverse(ANSIStyle.padRight(clipped, to: cols)) : clipped))
                }
                for _ in (end - state.treeScroll)..<l.treeRows { lines.append("") }
            }

            // Pane 3: Synchronized Hex / ASCII Byte View
            let spanDesc = state.highlightedSpan.map { "highlight offset 0x\(String($0.offset, radix: 16)) len \($0.length)" } ?? "no highlight"
            lines.append(paneHeader("3 Hex / ASCII (\(spanDesc))", active: state.activePane == .hexBytes, cols: cols))
            if let pkt = state.selectedPacket, !pkt.rawBytes.isEmpty {
                let data = pkt.rawBytes
                let totalLines = (data.count + 15) / 16
                let endLine = min(totalLines, state.hexScrollLine + l.hexRows)
                let hi = state.highlightedSpan
                for lineIdx in state.hexScrollLine..<endLine {
                    let off = lineIdx * 16
                    lines.append(clipLine(renderHexLine(data: data, offset: off, highlight: hi), to: cols))
                }
                for _ in (endLine - state.hexScrollLine)..<l.hexRows { lines.append("") }
            } else {
                lines.append(style.dim("  (empty frame)"))
                for _ in 1..<l.hexRows { lines.append("") }
            }
        }

        // Status & Controls footer
        lines.append(clipLine(state.statusMessage.map { style.yellow($0) } ?? "", to: cols))
        let controls = "Tab/1-3 Pane • ↑↓/jk Move • ←→/Space Expand • / Filter • s Follow Stream • e Expert • q Quit"
        lines.append(clipLine(style.dim(controls), to: cols))

        let prefix = clearAll ? "\u{1B}[H\u{1B}[2J" : "\u{1B}[H"
        return prefix + lines.map { $0 + "\u{1B}[K" }.joined(separator: "\r\n") + "\u{1B}[J"
    }

    private func paneHeader(_ title: String, active: Bool, cols: Int) -> String {
        let raw = "─ \(title) " + String(repeating: "─", count: max(0, cols - ANSIStyle.visibleLength(title) - 4))
        let clipped = ANSIStyle.truncate(raw, to: cols)
        return active ? style.bold(style.cyan(clipped)) : style.dim(clipped)
    }

    private func renderHexLine(data: Data, offset: Int, highlight: ByteSpan?) -> String {
        let offHex = String(offset, radix: 16)
        var out = String(repeating: "0", count: max(0, 4 - offHex.count)) + offHex + "  "
        var ascii = ""
        let hiStart = highlight?.offset ?? -1
        let hiEnd = highlight?.endOffset ?? -1

        for i in 0..<16 {
            if i == 8 { out.append(" ") }
            let idx = offset + i
            if idx < data.count {
                let b = data[data.startIndex + idx]
                let hex = String(b, radix: 16)
                let pair = hex.count == 1 ? "0\(hex)" : hex
                let ch = (b >= 0x20 && b <= 0x7E) ? String(Character(UnicodeScalar(b))) : "."
                if idx >= hiStart && idx < hiEnd {
                    out.append(style.bgYellow(pair))
                    out.append(" ")
                    ascii.append(style.bgYellow(ch))
                } else {
                    out.append(pair)
                    out.append(" ")
                    ascii.append(ch)
                }
            } else {
                out.append("   ")
            }
        }
        return out + " " + ascii
    }

    private func clipLine(_ text: String, to cols: Int) -> String {
        if ANSIStyle.visibleLength(text) <= cols { return text }
        if !text.contains("\u{1B}[") {
            return ANSIStyle.truncate(text, to: cols)
        }
        // Safe ANSI-preserving column truncation.
        var used = 0
        var out = ""
        var escapeState = 0
        let target = max(0, cols - 1)
        var sawANSI = false
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if escapeState == 0 {
                if v == 0x1B {
                    escapeState = 1
                    sawANSI = true
                    out.unicodeScalars.append(scalar)
                } else {
                    let w = ANSIStyle.scalarDisplayWidth(scalar)
                    if w > 0 && used + w > target {
                        out.append("…")
                        break
                    }
                    out.unicodeScalars.append(scalar)
                    used += w
                }
            } else {
                out.unicodeScalars.append(scalar)
                if escapeState == 1 {
                    if v == 0x5B { escapeState = 2 }
                    else if v == 0x5D { escapeState = 3 }
                    else { escapeState = 0 }
                } else if escapeState == 2 {
                    if v >= 0x40 && v <= 0x7E { escapeState = 0 }
                } else if escapeState == 3 {
                    if v == 0x07 { escapeState = 0 }
                    else if v == 0x1B { escapeState = 4 }
                } else if escapeState == 4 {
                    escapeState = (v == 0x5C) ? 0 : 3
                }
            }
        }
        if sawANSI && style.enabled {
            out.append("\u{1B}[0m")
        }
        return out
    }
}
