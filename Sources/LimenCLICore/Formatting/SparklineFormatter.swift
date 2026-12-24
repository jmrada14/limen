//
//  SparklineFormatter.swift
//  LimenCLICore
//
//  Unicode sparkline and signal/congestion bar helpers for CLI and live TUI views.
//

import Foundation
import LimenCore

public enum SparklineFormatter {
    private static let blocks: [Character] = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"]

    /// Render a fixed-width sparkline using Unicode block characters (`▁`..`█`).
    /// Leading slots without samples are padded with `·`.
    public static func render(_ values: [Double], width: Int, minPeak: Double = 1024) -> String {
        guard width > 0 else { return "" }
        let slice = values.suffix(width)
        let peak = max(minPeak, slice.max() ?? 0)
        let padCount = max(0, width - slice.count)

        var out = String(repeating: "·", count: padCount)
        out.reserveCapacity(width)

        for value in slice {
            let clamped = max(0, value)
            let ratio = peak > 0 ? min(1.0, clamped / peak) : 0
            let index = min(blocks.count - 1, max(0, Int((ratio * Double(blocks.count - 1)).rounded())))
            out.append(blocks[index])
        }
        return out
    }

    /// Render a Wi-Fi signal bar colored by percentage thresholds.
    public static func signalBar(percent: Int, width: Int = 12, style: ANSIStyle = .standard) -> String {
        let clamped = max(0, min(100, percent))
        let w = max(1, width)
        let filled = Int((Double(clamped) / 100.0 * Double(w)).rounded())
        let empty = max(0, w - filled)
        let bar = String(repeating: "█", count: filled) + String(repeating: "░", count: empty)

        if clamped >= 70 {
            return style.green(bar)
        } else if clamped >= 40 {
            return style.yellow(bar)
        } else {
            return style.red(bar)
        }
    }

    /// Render a channel congestion bar (`0...100`) where lower scores are greener.
    public static func congestionBar(score: Double, width: Int = 12, style: ANSIStyle = .standard) -> String {
        let clamped = max(0, min(100, score))
        let w = max(1, width)
        let filled = Int((clamped / 100.0 * Double(w)).rounded())
        let empty = max(0, w - filled)
        let bar = String(repeating: "█", count: filled) + String(repeating: "░", count: empty)

        if clamped < 30 {
            return style.green(bar)
        } else if clamped < 65 {
            return style.yellow(bar)
        } else {
            return style.red(bar)
        }
    }

    /// Render a colored diagnostic severity label.
    public static func diagnosticSeverityLabel(_ severity: DiagnosticSeverity, style: ANSIStyle) -> String {
        switch severity {
        case .critical: return style.red("CRITICAL")
        case .warning: return style.yellow("WARNING ")
        case .ok: return style.green("OK      ")
        case .info: return style.cyan("INFO    ")
        }
    }

    /// Format optional millisecond value concisely.
    public static func formatMs(_ value: Double?) -> String {
        guard let value else { return "-" }
        return String(format: "%.1f ms", value)
    }
}
