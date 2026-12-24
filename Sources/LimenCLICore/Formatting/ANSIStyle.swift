//
//  ANSIStyle.swift
//  LimenCLICore
//
//  ANSI color helpers with TTY/NO_COLOR detection and ANSI-aware width utilities.
//

import Foundation
import LimenCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct ANSIStyle: Sendable {
    public let enabled: Bool

    public static let standard = ANSIStyle(
        enabled: isatty(STDOUT_FILENO) != 0 && ProcessInfo.processInfo.environment["NO_COLOR"] == nil
    )

    public init(enabled: Bool) {
        self.enabled = enabled
    }

    private func wrap(_ code: String, _ text: String) -> String {
        guard enabled else { return text }
        return "\u{1B}[\(code)m\(text)\u{1B}[0m"
    }

    public func bold(_ text: String) -> String { wrap("1", text) }
    public func dim(_ text: String) -> String { wrap("2", text) }
    public func red(_ text: String) -> String { wrap("31", text) }
    public func green(_ text: String) -> String { wrap("32", text) }
    public func yellow(_ text: String) -> String { wrap("33", text) }
    public func blue(_ text: String) -> String { wrap("34", text) }
    public func magenta(_ text: String) -> String { wrap("35", text) }
    public func cyan(_ text: String) -> String { wrap("36", text) }
    public func orange(_ text: String) -> String { wrap("38;5;208", text) }
    public func inverse(_ text: String) -> String { wrap("7", text) }
    public func bgBlue(_ text: String) -> String { wrap("48;5;24;97", text) }
    public func bgRed(_ text: String) -> String { wrap("41;97", text) }
    public func bgGreen(_ text: String) -> String { wrap("42;30", text) }
    public func bgYellow(_ text: String) -> String { wrap("43;30", text) }

    public func safetyLabel(_ level: PortSafetyLevel) -> String {
        switch level {
        case .critical: return red("CRIT")
        case .system: return orange("SYS ")
        case .important: return yellow("IMP ")
        case .normal: return green("NORM")
        case .ephemeral: return dim("EPH ")
        }
    }

    public func processSafetyLabel(_ level: ProcessSafetyLevel) -> String {
        switch level {
        case .critical: return red("CRIT")
        case .system: return orange("SYS ")
        case .important: return yellow("IMP ")
        case .normal: return green("NORM")
        case .background: return dim("BG  ")
        }
    }

    public func severityLabel(_ severity: AnomalySeverity) -> String {
        switch severity {
        case .critical: return red("CRITICAL")
        case .high: return orange("HIGH")
        case .medium: return yellow("MEDIUM")
        case .low: return cyan("LOW")
        }
    }

    public func stateLabel(_ state: NetworkConnection.ConnectionState) -> String {
        switch state {
        case .established: return green(state.rawValue)
        case .listen: return cyan(state.rawValue)
        case .timeWait, .closeWait, .finWait1, .finWait2: return yellow(state.rawValue)
        case .closed: return red(state.rawValue)
        default: return dim(state.rawValue)
        }
    }

    // MARK: - ANSI-Aware Width & Padding

    /// Compute the printable column count of a string, ignoring ANSI CSI escape sequences.
    public static func visibleLength(_ text: String) -> Int {
        var count = 0
        var escapeState = 0  // 0 = normal, 1 = saw ESC, 2 = inside CSI
        for scalar in text.unicodeScalars {
            if escapeState == 1 {
                escapeState = (scalar.value == 0x5B) ? 2 : 0
                continue
            }
            if escapeState == 2 {
                if scalar.value >= 0x40 && scalar.value <= 0x7E {
                    escapeState = 0
                }
                continue
            }
            if scalar.value == 0x1B {
                escapeState = 1
                continue
            }
            // Treat common wide emoji (e.g. lock icon) conservatively as 2 cells.
            if scalar.value >= 0x1F300 && scalar.value <= 0x1FAFF {
                count += 2
            } else {
                count += 1
            }
        }
        return count
    }

    public static func padRight(_ text: String, to width: Int) -> String {
        let vis = visibleLength(text)
        if vis >= width { return text }
        return text + String(repeating: " ", count: width - vis)
    }

    public static func padLeft(_ text: String, to width: Int) -> String {
        let vis = visibleLength(text)
        if vis >= width { return text }
        return String(repeating: " ", count: width - vis) + text
    }

    public static func truncate(_ text: String, to maxWidth: Int) -> String {
        guard maxWidth > 0 else { return "" }
        if text.count <= maxWidth { return text }
        if maxWidth <= 1 { return "…" }
        return String(text.prefix(maxWidth - 1)) + "…"
    }
}
