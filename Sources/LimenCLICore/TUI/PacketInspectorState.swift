//
//  PacketInspectorState.swift
//  LimenCLICore
//
//  Pure, unit-testable state machine for the interactive 3-pane Wireshark TUI
//  (`limen pkt tui`): Packet List, expandable Protocol Tree, synchronized Hex/ASCII view,
//  live Display Filter bar, Follow Stream overlay, and Expert Info overlay.
//

import Foundation
import LimenCore

public enum PacketInspectorPane: Int, CaseIterable, Sendable {
    case packetList = 0
    case protocolTree = 1
    case hexBytes = 2

    public var title: String {
        switch self {
        case .packetList: return "Packet List"
        case .protocolTree: return "Protocol Tree"
        case .hexBytes: return "Hex / ASCII"
        }
    }

    public var next: PacketInspectorPane {
        let all = Self.allCases
        return all[(rawValue + 1) % all.count]
    }
}

public enum PacketInspectorOverlay: Equatable, Sendable {
    case none
    case followStream(String)
    case expertList([ExpertInfoItem], cursor: Int, scroll: Int)
}

public struct ProtocolTreeRow: Sendable, Equatable {
    public let title: String
    public let isLayerHeader: Bool
    public let isExpanded: Bool
    public let protocolId: String
    public let span: ByteSpan?
}

public enum PacketInspectorAction: Equatable, Sendable {
    case none
    case quit
    case togglePause
}

public struct PacketInspectorState: Sendable {
    public var allPackets: [DissectedPacket]
    public var visiblePackets: [DissectedPacket]
    public var activePane: PacketInspectorPane
    public var packetCursor: Int
    public var packetScroll: Int
    public var treeCursor: Int
    public var treeScroll: Int
    public var hexScrollLine: Int
    public var expandedLayers: Set<String>
    public var filterText: String
    public var filterInputBuffer: String
    public var filterError: String?
    public var isEditingFilter: Bool
    public var isPaused: Bool
    public var overlay: PacketInspectorOverlay
    public var overlayScroll: Int
    public var statusMessage: String?

    private var compiledFilter: DisplayFilter?

    public init(
        packets: [DissectedPacket] = [],
        initialFilter: String? = nil,
        defaultExpandedLayers: Set<String> = ["frame", "eth", "ip", "ipv6", "tcp", "udp", "dns", "tls", "http", "quic", "dhcp", "ntp", "ssh", "websocket", "arp", "icmp", "icmpv6", "pktap"]
    ) {
        self.allPackets = packets
        self.visiblePackets = packets
        self.activePane = .packetList
        self.packetCursor = 0
        self.packetScroll = 0
        self.treeCursor = 0
        self.treeScroll = 0
        self.hexScrollLine = 0
        self.expandedLayers = defaultExpandedLayers
        self.filterText = ""
        self.filterInputBuffer = ""
        self.filterError = nil
        self.isEditingFilter = false
        self.isPaused = false
        self.overlay = .none
        self.overlayScroll = 0
        self.statusMessage = nil
        self.compiledFilter = nil

        if let initialFilter, !initialFilter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            applyFilter(initialFilter)
        }
    }

    public var selectedPacket: DissectedPacket? {
        guard packetCursor >= 0 && packetCursor < visiblePackets.count else { return nil }
        return visiblePackets[packetCursor]
    }

    public var treeRows: [ProtocolTreeRow] {
        guard let pkt = selectedPacket else { return [] }
        var rows: [ProtocolTreeRow] = []
        for layer in pkt.layers {
            let expanded = expandedLayers.contains(layer.protocolId)
            rows.append(ProtocolTreeRow(
                title: layer.title,
                isLayerHeader: true,
                isExpanded: expanded,
                protocolId: layer.protocolId,
                span: layer.span
            ))
            if expanded {
                for field in layer.fields {
                    rows.append(ProtocolTreeRow(
                        title: "\(field.label): \(field.value)",
                        isLayerHeader: false,
                        isExpanded: false,
                        protocolId: layer.protocolId,
                        span: field.span ?? layer.span
                    ))
                }
            }
        }
        return rows
    }

    public var highlightedSpan: ByteSpan? {
        let rows = treeRows
        guard treeCursor >= 0 && treeCursor < rows.count else { return nil }
        return rows[treeCursor].span
    }

    public mutating func appendLivePacket(_ packet: DissectedPacket, maxRetained: Int = 5000) {
        allPackets.append(packet)
        if allPackets.count > maxRetained {
            allPackets.removeFirst(allPackets.count - maxRetained)
        }
        if let compiledFilter {
            if compiledFilter.matches(packet) {
                visiblePackets.append(packet)
            }
        } else {
            visiblePackets.append(packet)
        }
        if visiblePackets.count > maxRetained {
            let trim = visiblePackets.count - maxRetained
            visiblePackets.removeFirst(trim)
            packetCursor = max(0, packetCursor - trim)
            packetScroll = max(0, packetScroll - trim)
        }
    }

    public mutating func applyFilter(_ expression: String) {
        let trimmed = expression.trimmingCharacters(in: .whitespacesAndNewlines)
        filterInputBuffer = trimmed
        if trimmed.isEmpty {
            filterText = ""
            filterError = nil
            compiledFilter = nil
            visiblePackets = allPackets
            packetCursor = 0
            packetScroll = 0
            treeCursor = 0
            treeScroll = 0
            hexScrollLine = 0
            statusMessage = "Display filter cleared."
            return
        }

        do {
            let compiled = try DisplayFilter.compile(trimmed)
            compiledFilter = compiled
            filterText = trimmed
            filterError = nil
            visiblePackets = allPackets.filter { compiled.matches($0) }
            packetCursor = 0
            packetScroll = 0
            treeCursor = 0
            treeScroll = 0
            hexScrollLine = 0
            statusMessage = "Filter matched \(visiblePackets.count)/\(allPackets.count) packet(s)."
        } catch {
            filterError = error.localizedDescription
            statusMessage = error.localizedDescription
        }
    }

    public mutating func clampAll(packetRows: Int, treeRowsCount: Int, hexRows: Int) {
        if visiblePackets.isEmpty {
            packetCursor = 0
            packetScroll = 0
        } else {
            packetCursor = max(0, min(packetCursor, visiblePackets.count - 1))
            let pr = max(1, packetRows)
            if packetCursor < packetScroll { packetScroll = packetCursor }
            else if packetCursor >= packetScroll + pr { packetScroll = packetCursor - pr + 1 }
            packetScroll = max(0, min(packetScroll, max(0, visiblePackets.count - pr)))
        }

        let trTotal = treeRows.count
        if trTotal == 0 {
            treeCursor = 0
            treeScroll = 0
        } else {
            treeCursor = max(0, min(treeCursor, trTotal - 1))
            let tr = max(1, treeRowsCount)
            if treeCursor < treeScroll { treeScroll = treeCursor }
            else if treeCursor >= treeScroll + tr { treeScroll = treeCursor - tr + 1 }
            treeScroll = max(0, min(treeScroll, max(0, trTotal - tr)))
        }

        if let pkt = selectedPacket {
            let totalHexLines = max(1, (pkt.rawBytes.count + 15) / 16)
            let hr = max(1, hexRows)
            hexScrollLine = max(0, min(hexScrollLine, max(0, totalHexLines - hr)))
        } else {
            hexScrollLine = 0
        }
    }

    public mutating func syncHexToHighlightedSpan(hexRows: Int) {
        guard let span = highlightedSpan, let pkt = selectedPacket else { return }
        let line = span.offset / 16
        let hr = max(1, hexRows)
        if line < hexScrollLine {
            hexScrollLine = line
        } else if line >= hexScrollLine + hr {
            hexScrollLine = max(0, line - hr + 1)
        }
        let totalHexLines = max(1, (pkt.rawBytes.count + 15) / 16)
        hexScrollLine = max(0, min(hexScrollLine, max(0, totalHexLines - hr)))
    }

    public mutating func handleKey(_ key: KeyEvent, packetRows: Int, treeRowsCount: Int, hexRows: Int) -> PacketInspectorAction {
        if isEditingFilter {
            switch key {
            case .enter:
                isEditingFilter = false
                applyFilter(filterInputBuffer)
            case .escape:
                isEditingFilter = false
                filterInputBuffer = filterText
                filterError = nil
            case .backspace:
                if !filterInputBuffer.isEmpty { filterInputBuffer.removeLast() }
            case .ctrlC:
                isEditingFilter = false
                filterInputBuffer = filterText
            case .char(let ch) where !ch.isNewline:
                filterInputBuffer.append(ch)
            default:
                break
            }
            clampAll(packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
            return .none
        }

        // Overlay interaction mode
        switch overlay {
        case .followStream:
            switch key {
            case .escape, .char("q"), .char("Q"), .char("s"), .char("S"):
                overlay = .none
                overlayScroll = 0
            case .up, .char("k"):
                overlayScroll = max(0, overlayScroll - 1)
            case .down, .char("j"):
                overlayScroll += 1
            case .pageUp:
                overlayScroll = max(0, overlayScroll - 12)
            case .pageDown:
                overlayScroll += 12
            default:
                break
            }
            return .none

        case .expertList(let items, var cursor, var scroll):
            switch key {
            case .escape, .char("q"), .char("Q"), .char("e"), .char("E"):
                overlay = .none
            case .up, .char("k"):
                cursor = max(0, cursor - 1)
                if cursor < scroll { scroll = cursor }
                overlay = .expertList(items, cursor: cursor, scroll: scroll)
            case .down, .char("j"):
                cursor = min(max(0, items.count - 1), cursor + 1)
                if cursor >= scroll + 16 { scroll = cursor - 15 }
                overlay = .expertList(items, cursor: cursor, scroll: scroll)
            case .enter:
                if cursor >= 0 && cursor < items.count {
                    let targetNum = items[cursor].packetNumber
                    overlay = .none
                    if let idx = visiblePackets.firstIndex(where: { $0.number == targetNum }) {
                        packetCursor = idx
                        treeCursor = 0
                        treeScroll = 0
                        hexScrollLine = 0
                        statusMessage = "Jumped to frame #\(targetNum)."
                    } else {
                        statusMessage = "Frame #\(targetNum) is hidden by active display filter."
                    }
                    clampAll(packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
                }
            default:
                break
            }
            return .none

        case .none:
            break
        }

        // Standard 3-pane navigation
        switch key {
        case .ctrlC, .ctrlD, .char("q"), .char("Q"):
            return .quit
        case .escape:
            if !filterText.isEmpty {
                applyFilter("")
                return .none
            }
            return .quit
        case .tab:
            activePane = activePane.next
            statusMessage = "Pane: \(activePane.title)"
        case .char("1"):
            activePane = .packetList
        case .char("2"):
            activePane = .protocolTree
        case .char("3"):
            activePane = .hexBytes
        case .char("/"), .ctrlF:
            isEditingFilter = true
            filterInputBuffer = filterText
            filterError = nil
        case .char("s"), .char("S"):
            if let pkt = selectedPacket, let info = StreamReassembler.streamID(for: pkt, in: allPackets),
               let stream = StreamReassembler.followStream(packets: allPackets, streamId: info.id, transport: info.transport) {
                let text = StreamReassembler.renderStream(stream, format: stream.summary.applicationProtocol == "HTTP" ? .http : .ascii)
                overlay = .followStream(text)
                overlayScroll = 0
            } else {
                statusMessage = "Selected packet has no TCP/UDP stream payload."
            }
        case .char("e"), .char("E"):
            let report = PacketExpertAnalyzer.analyze(packets: visiblePackets)
            overlay = .expertList(report.items, cursor: 0, scroll: 0)
        case .space:
            if activePane == .protocolTree {
                toggleSelectedTreeLayer()
            } else {
                isPaused.toggle()
                statusMessage = isPaused ? "Live capture paused." : "Live capture resumed."
                return .togglePause
            }
        case .enter:
            if activePane == .protocolTree {
                toggleSelectedTreeLayer()
            } else if activePane == .packetList {
                activePane = .protocolTree
            }
        case .right, .char("l"):
            if activePane == .protocolTree {
                setSelectedTreeLayer(expanded: true)
            }
        case .left, .char("h"):
            if activePane == .protocolTree {
                setSelectedTreeLayer(expanded: false)
            }
        case .up, .char("k"):
            moveActivePane(by: -1, packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
        case .down, .char("j"):
            moveActivePane(by: 1, packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
        case .pageUp:
            moveActivePane(by: -max(2, packetRows - 1), packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
        case .pageDown:
            moveActivePane(by: max(2, packetRows - 1), packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
        case .home:
            switch activePane {
            case .packetList: packetCursor = 0; treeCursor = 0; treeScroll = 0; hexScrollLine = 0
            case .protocolTree: treeCursor = 0
            case .hexBytes: hexScrollLine = 0
            }
        case .end:
            switch activePane {
            case .packetList: packetCursor = max(0, visiblePackets.count - 1); treeCursor = 0; treeScroll = 0; hexScrollLine = 0
            case .protocolTree: treeCursor = max(0, treeRows.count - 1)
            case .hexBytes:
                if let pkt = selectedPacket { hexScrollLine = max(0, ((pkt.rawBytes.count + 15) / 16) - hexRows) }
            }
        default:
            break
        }

        clampAll(packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
        if activePane == .protocolTree || activePane == .packetList {
            syncHexToHighlightedSpan(hexRows: hexRows)
        }
        return .none
    }

    private mutating func moveActivePane(by delta: Int, packetRows: Int, treeRowsCount: Int, hexRows: Int) {
        switch activePane {
        case .packetList:
            packetCursor += delta
            treeCursor = 0
            treeScroll = 0
            hexScrollLine = 0
        case .protocolTree:
            treeCursor += delta
        case .hexBytes:
            hexScrollLine = max(0, hexScrollLine + delta)
        }
        clampAll(packetRows: packetRows, treeRowsCount: treeRowsCount, hexRows: hexRows)
    }

    private mutating func toggleSelectedTreeLayer() {
        let rows = treeRows
        guard treeCursor >= 0 && treeCursor < rows.count else { return }
        let row = rows[treeCursor]
        if expandedLayers.contains(row.protocolId) {
            expandedLayers.remove(row.protocolId)
        } else {
            expandedLayers.insert(row.protocolId)
        }
    }

    private mutating func setSelectedTreeLayer(expanded: Bool) {
        let rows = treeRows
        guard treeCursor >= 0 && treeCursor < rows.count else { return }
        let row = rows[treeCursor]
        if expanded { expandedLayers.insert(row.protocolId) }
        else { expandedLayers.remove(row.protocolId) }
    }
}
