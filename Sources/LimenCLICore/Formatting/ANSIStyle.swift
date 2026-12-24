//
//  ANSIStyle.swift
//  LimenCLICore
//
//  ANSI color helpers with TTY/NO_COLOR detection and locale-independent
//  Unicode display-width & CSI/OSC-aware truncation utilities.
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

    // MARK: - Unicode Display Width & ANSI-Aware Padding

    /// Locale-independent terminal display width for a Unicode scalar (0, 1, or 2 cells).
    public static func scalarDisplayWidth(_ scalar: Unicode.Scalar) -> Int {
        let v = scalar.value

        // C0/C1 control characters and zero-width formatters/selectors/combining marks.
        if v < 0x20 || (v >= 0x7F && v < 0xA0) { return 0 }
        switch v {
        case 0x0300...0x036F,   // Combining Diacritical Marks
             0x1AB0...0x1AFF,   // Combining Diacritical Marks Extended
             0x1DC0...0x1DFF,   // Combining Diacritical Marks Supplement
             0x200B...0x200F,   // Zero-width space/joiners/direction marks
             0x202A...0x202E,   // Directional formatting
             0x2060...0x206F,   // Word joiner / invisible operators
             0x20D0...0x20FF,   // Combining Diacritical Marks for Symbols
             0xFE00...0xFE0F,   // Variation Selectors
             0xFE20...0xFE2F,   // Combining Half Marks
             0xFEFF,            // BOM / ZWNBSP
             0xE0100...0xE01EF: // Variation Selectors Supplement
            return 0
        default:
            break
        }

        // East Asian Wide / Fullwidth and pictographic emoji blocks.
        switch v {
        case 0x1100...0x115F,   // Hangul Jamo init. consonants
             0x2329...0x232A,
             0x2E80...0x303E,   // CJK Radicals / Kangxi / Symbols
             0x3040...0xA4CF,   // Hiragana, Katakana, Bopomofo, CJK Unified, Yi
             0xAC00...0xD7A3,   // Hangul Syllables
             0xF900...0xFAFF,   // CJK Compatibility Ideographs
             0xFE10...0xFE19,   // Vertical forms
             0xFE30...0xFE6F,   // CJK Compatibility Forms
             0xFF01...0xFF60,   // Fullwidth ASCII/punctuation
             0xFFE0...0xFFE6,   // Fullwidth symbols
             0x1F1E6...0x1F1FF, // Regional indicator flags
             0x1F300...0x1FAFF, // Misc Symbols/Pictographs/Emoji (incl. 🔒 U+1F512)
             0x20000...0x3FFFD: // CJK Extension B+
            return 2
        default:
            return 1
        }
    }

    /// Compute printable column width ignoring ANSI CSI (`ESC [ ... @-~`) and
    /// OSC (`ESC ] ... BEL` / `ESC \`) escape sequences.
    public static func visibleLength(_ text: String) -> Int {
        var count = 0
        var escapeState = 0  // 0 = normal, 1 = ESC, 2 = CSI, 3 = OSC, 4 = OSC saw ESC
        for scalar in text.unicodeScalars {
            let v = scalar.value
            switch escapeState {
            case 1:
                if v == 0x5B { escapeState = 2 }       // '[' -> CSI
                else if v == 0x5D { escapeState = 3 }  // ']' -> OSC
                else { escapeState = 0 }
            case 2:
                if v >= 0x40 && v <= 0x7E { escapeState = 0 }
            case 3:
                if v == 0x07 { escapeState = 0 }       // BEL
                else if v == 0x1B { escapeState = 4 }  // possible ST
            case 4:
                escapeState = (v == 0x5C) ? 0 : 3      // '\' ends OSC
            default:
                if v == 0x1B {
                    escapeState = 1
                } else {
                    count += scalarDisplayWidth(scalar)
                }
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

    /// Truncate a plain string to at most `maxWidth` terminal display columns.
    public static func truncate(_ text: String, to maxWidth: Int) -> String {
        guard maxWidth > 0 else { return "" }
        if visibleLength(text) <= maxWidth { return text }
        if maxWidth == 1 { return "…" }

        let target = maxWidth - 1
        var used = 0
        var out = ""
        out.reserveCapacity(min(text.count, maxWidth))

        for scalar in text.unicodeScalars {
            let w = scalarDisplayWidth(scalar)
            if w > 0 && used + w > target {
                break
            }
            if w == 0 && out.isEmpty {
                continue
            }
            out.unicodeScalars.append(scalar)
            used += w
        }
        return out + "…"
    }
}
