//
//  TableFormatter.swift
//  LimenCLICore
//
//  Aligned CLI table and process-tree renderers respecting ANSI codes and widths.
//

import Foundation
import LimenCore

public enum TableAlignment: Sendable {
    case left
    case right
}

public struct TableColumn: Sendable {
    public let title: String
    public let alignment: TableAlignment
    public let minWidth: Int
    public let maxWidth: Int?

    public init(_ title: String, alignment: TableAlignment = .left, minWidth: Int = 0, maxWidth: Int? = nil) {
        self.title = title
        self.alignment = alignment
        self.minWidth = minWidth
        self.maxWidth = maxWidth
    }
}

public enum TableFormatter {
    public static func render(
        columns: [TableColumn],
        rows: [[String]],
        style: ANSIStyle = .standard,
        columnSpacing: Int = 2
    ) -> String {
        guard !columns.isEmpty else { return "" }

        var widths = columns.map { max(ANSIStyle.visibleLength($0.title), $0.minWidth) }
        for row in rows {
            for (idx, cell) in row.enumerated() where idx < widths.count {
                let len = ANSIStyle.visibleLength(cell)
                if let maxW = columns[idx].maxWidth {
                    widths[idx] = max(widths[idx], min(len, maxW))
                } else {
                    widths[idx] = max(widths[idx], len)
                }
            }
        }

        let spacer = String(repeating: " ", count: columnSpacing)
        var lines: [String] = []
        lines.reserveCapacity(rows.count + 2)

        let headerCells = columns.enumerated().map { idx, col -> String in
            let padded = align(col.title, to: widths[idx], alignment: col.alignment)
            return style.bold(padded)
        }
        lines.append(headerCells.joined(separator: spacer))

        let totalWidth = widths.reduce(0, +) + max(0, widths.count - 1) * columnSpacing
        lines.append(style.dim(String(repeating: "─", count: totalWidth)))

        for row in rows {
            let formatted = columns.enumerated().map { idx, col -> String in
                var cell = idx < row.count ? row[idx] : ""
                if let maxW = col.maxWidth, ANSIStyle.visibleLength(cell) > maxW, !cell.contains("\u{1B}[") {
                    cell = ANSIStyle.truncate(cell, to: maxW)
                }
                return align(cell, to: widths[idx], alignment: col.alignment)
            }
            lines.append(formatted.joined(separator: spacer))
        }

        return lines.joined(separator: "\n")
    }

    public static func renderProcessTree(
        nodes: [ProcessTreeNode],
        style: ANSIStyle = .standard
    ) -> String {
        var lines: [String] = []

        func walk(node: ProcessTreeNode, prefix: String, isLast: Bool, isRoot: Bool) {
            let connector = isRoot ? "" : (isLast ? "└─ " : "├─ ")
            let proc = node.process
            let badge = style.processSafetyLabel(proc.safetyLevel)
            let meta = style.dim("PID \(proc.id) • \(proc.user) • \(LimenCore.formatPercent(proc.cpuUsage)) CPU • \(LimenCore.formatBytes(proc.memoryBytes))")
            lines.append("\(prefix)\(connector)[\(badge)] \(style.bold(proc.name))  \(meta)")

            let childPrefix = isRoot ? prefix : prefix + (isLast ? "   " : "│  ")
            for (index, child) in node.children.enumerated() {
                walk(
                    node: child,
                    prefix: childPrefix,
                    isLast: index == node.children.count - 1,
                    isRoot: false
                )
            }
        }

        let sortedRoots = nodes.sorted { $0.process.id < $1.process.id }
        for (idx, root) in sortedRoots.enumerated() {
            walk(node: root, prefix: "", isLast: idx == sortedRoots.count - 1, isRoot: true)
        }
        return lines.joined(separator: "\n")
    }

    private static func align(_ text: String, to width: Int, alignment: TableAlignment) -> String {
        switch alignment {
        case .left: return ANSIStyle.padRight(text, to: width)
        case .right: return ANSIStyle.padLeft(text, to: width)
        }
    }
}
