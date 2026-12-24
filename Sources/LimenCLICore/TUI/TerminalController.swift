//
//  TerminalController.swift
//  LimenCLICore
//
//  Cross-platform POSIX raw-mode terminal controller, alternate screen buffer,
//  window size detection, and escape-sequence key event parser.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum KeyEvent: Equatable, Sendable {
    case up
    case down
    case pageUp
    case pageDown
    case home
    case end
    case space
    case enter
    case escape
    case backspace
    case tab
    case ctrlA
    case ctrlC
    case ctrlD
    case ctrlF
    case char(Character)
}

public struct TerminalSize: Equatable, Sendable {
    public let columns: Int
    public let rows: Int

    public init(columns: Int, rows: Int) {
        self.columns = max(columns, 40)
        self.rows = max(rows, 12)
    }
}

public final class TerminalController {
    private var originalTermios: termios?
    private var isInAlternateScreen = false
    private var isCursorHidden = false

    public init() {}

    public static var isInteractiveTTY: Bool {
        isatty(STDIN_FILENO) != 0 && isatty(STDOUT_FILENO) != 0
    }

    public static func windowSize() -> TerminalSize {
        var ws = winsize()
        #if os(Linux)
        let req = UInt(TIOCGWINSZ)
        #else
        let req = TIOCGWINSZ
        #endif
        if ioctl(STDOUT_FILENO, req, &ws) == 0, ws.ws_col > 0, ws.ws_row > 0 {
            return TerminalSize(columns: Int(ws.ws_col), rows: Int(ws.ws_row))
        }
        let envCols = ProcessInfo.processInfo.environment["COLUMNS"].flatMap(Int.init) ?? 100
        let envRows = ProcessInfo.processInfo.environment["LINES"].flatMap(Int.init) ?? 28
        return TerminalSize(columns: envCols, rows: envRows)
    }

    public func enterRawModeAndAlternateScreen() throws {
        var raw = termios()
        guard tcgetattr(STDIN_FILENO, &raw) == 0 else {
            throw NSError(domain: "LimenTerminal", code: Int(errno), userInfo: [
                NSLocalizedDescriptionKey: "Failed to read terminal attributes."
            ])
        }
        originalTermios = raw

        raw.c_lflag &= ~tcflag_t(ECHO | ICANON | ISIG)
        raw.c_iflag &= ~tcflag_t(IXON | ICRNL)
        // Preserve OPOST so newlines render cleanly without manual \r\n everywhere,
        // while we also explicitly write \r\n for full compatibility.
        withUnsafeMutableBytes(of: &raw.c_cc) { buf in
            buf[Int(VMIN)] = 1
            buf[Int(VTIME)] = 0
        }

        guard tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0 else {
            originalTermios = nil
            throw NSError(domain: "LimenTerminal", code: Int(errno), userInfo: [
                NSLocalizedDescriptionKey: "Failed to enable raw terminal mode."
            ])
        }

        writeRaw("\u{1B}[?1049h\u{1B}[?25l\u{1B}[2J\u{1B}[H")
        isInAlternateScreen = true
        isCursorHidden = true
    }

    public func restore() {
        if isCursorHidden {
            writeRaw("\u{1B}[?25h")
            isCursorHidden = false
        }
        if isInAlternateScreen {
            writeRaw("\u{1B}[?1049l")
            isInAlternateScreen = false
        }
        if var original = originalTermios {
            _ = tcsetattr(STDIN_FILENO, TCSAFLUSH, &original)
            originalTermios = nil
        }
    }

    public func writeRaw(_ text: String) {
        let bytes = Array(text.utf8)
        bytes.withUnsafeBufferPointer { ptr in
            guard let base = ptr.baseAddress else { return }
            var written = 0
            while written < ptr.count {
                let n = write(STDOUT_FILENO, base.advanced(by: written), ptr.count - written)
                if n <= 0 {
                    if errno == EINTR { continue }
                    break
                }
                written += n
            }
        }
    }

    public func readKey(timeoutMs: Int32 = -1) -> KeyEvent? {
        guard let first = readByte(timeoutMs: timeoutMs) else { return nil }

        switch first {
        case 0x01: return .ctrlA
        case 0x03: return .ctrlC
        case 0x04: return .ctrlD
        case 0x06: return .ctrlF
        case 0x09: return .tab
        case 0x0D, 0x0A: return .enter
        case 0x20: return .space
        case 0x7F, 0x08: return .backspace
        case 0x1B:
            return parseEscapeSequence()
        default:
            if first < 0x80 {
                return .char(Character(UnicodeScalar(first)))
            }
            // Collect remaining UTF-8 continuation bytes if present.
            var bytes: [UInt8] = [first]
            let expected: Int
            if first & 0xE0 == 0xC0 { expected = 2 }
            else if first & 0xF0 == 0xE0 { expected = 3 }
            else if first & 0xF8 == 0xF0 { expected = 4 }
            else { return nil }

            for _ in 1..<expected {
                if let next = readByte(timeoutMs: 20) {
                    bytes.append(next)
                }
            }
            let str = String(decoding: bytes, as: UTF8.self)
            return str.first.map { .char($0) }
        }
    }

    private func parseEscapeSequence() -> KeyEvent {
        guard let second = readByte(timeoutMs: 35) else {
            return .escape
        }
        guard second == 0x5B || second == 0x4F else {
            return .escape
        }
        guard let third = readByte(timeoutMs: 35) else {
            return .escape
        }

        switch third {
        case 0x41: return .up       // ESC [ A
        case 0x42: return .down     // ESC [ B
        case 0x48: return .home     // ESC [ H
        case 0x46: return .end      // ESC [ F
        case 0x31, 0x34, 0x35, 0x36:
            // Extended CSI sequence ending in '~' (e.g. PageUp ESC [ 5 ~).
            let fourth = readByte(timeoutMs: 35)
            if fourth == 0x7E {
                switch third {
                case 0x31: return .home
                case 0x34: return .end
                case 0x35: return .pageUp
                case 0x36: return .pageDown
                default: break
                }
            }
            return .escape
        default:
            return .escape
        }
    }

    private func readByte(timeoutMs: Int32) -> UInt8? {
        var pfd = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
        while true {
            let ready = poll(&pfd, 1, timeoutMs)
            if ready < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if ready == 0 {
                return nil
            }
            var byte: UInt8 = 0
            let n = read(STDIN_FILENO, &byte, 1)
            if n == 1 {
                return byte
            }
            if n < 0 && errno == EINTR { continue }
            return nil
        }
    }

    deinit {
        restore()
    }
}
