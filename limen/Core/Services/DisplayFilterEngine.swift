//
//  DisplayFilterEngine.swift
//  limen
//
//  Wireshark-compatible display filter DSL compiler/evaluator (`-Y`) with SIMD16
//  raw frame search and tshark-style field extraction (`-T fields -e ...`).
//

import Foundation

public enum DisplayFilterError: Error, LocalizedError, Sendable {
    case syntaxError(String)

    public var errorDescription: String? {
        switch self {
        case .syntaxError(let message):
            return "Display filter syntax error: \(message)"
        }
    }
}

public enum PacketFieldExtractor {
    public static func values(for fieldKey: String, in packet: DissectedPacket) -> [String] {
        valuesNormalized(forLowerKey: fieldKey.lowercased(), in: packet)
    }

    /// Fast path for pre-lowercased field keys (used by compiled DisplayFilter ASTs).
    static func valuesNormalized(forLowerKey key: String, in packet: DissectedPacket) -> [String] {
        switch key {
        case "ip.addr", "ipv6.addr", "addr":
            return [packet.source, packet.destination]
        case "ip.src", "ipv6.src", "src":
            return [packet.source]
        case "ip.dst", "ipv6.dst", "dst":
            return [packet.destination]
        case "tcp.port":
            guard packet.layers.contains(where: { $0.protocolId == "tcp" }) else { return [] }
            return [packet.sourcePort, packet.destinationPort].compactMap { $0.map(String.init) }
        case "udp.port":
            guard packet.layers.contains(where: { $0.protocolId == "udp" }) else { return [] }
            return [packet.sourcePort, packet.destinationPort].compactMap { $0.map(String.init) }
        case "port":
            return [packet.sourcePort, packet.destinationPort].compactMap { $0.map(String.init) }
        case "frame.number":
            return [String(packet.number)]
        case "frame.len":
            return [String(packet.wireLength)]
        case "frame.cap_len":
            return [String(packet.capturedLength)]
        case "frame.time_relative":
            return [String(format: "%.6f", packet.relativeSeconds)]
        case "frame.protocols":
            return [packet.layers.map(\.protocolId).joined(separator: ":")]
        case "proto", "protocol":
            return [packet.topProtocol]
        case "info":
            return [packet.info]
        case "proc.name", "process":
            return packet.processName.map { [$0] } ?? []
        case "proc.pid", "pid":
            return packet.pid.map { [String($0)] } ?? []
        case "sni":
            return lookupLayerField("tls.handshake.extensions_server_name", in: packet)
        default:
            return lookupLayerField(key, in: packet)
        }
    }

    private static func lookupLayerField(_ key: String, in packet: DissectedPacket) -> [String] {
        var found: [String] = []
        for layer in packet.layers {
            for field in layer.fields where field.key == key {
                found.append(field.value)
            }
        }
        return found
    }

    public static func extractRow(fields: [String], from packet: DissectedPacket) -> [String] {
        fields.map { key in
            values(for: key, in: packet).joined(separator: ",")
        }
    }

    public static func formatRows(
        packets: [DissectedPacket],
        fields: [String],
        separator: String = "\t",
        includeHeader: Bool = false
    ) -> String {
        var lines: [String] = []
        lines.reserveCapacity(packets.count + (includeHeader ? 1 : 0))
        if includeHeader {
            lines.append(fields.joined(separator: separator))
        }
        for pkt in packets {
            lines.append(extractRow(fields: fields, from: pkt).joined(separator: separator))
        }
        return lines.joined(separator: "\n")
    }
}

// Thread-safe immutable wrapper around NSRegularExpression for Sendable AST nodes.
private final class RegexBox: @unchecked Sendable {
    let regex: NSRegularExpression
    init(_ pattern: String) throws {
        self.regex = try NSRegularExpression(pattern: pattern, options: [.caseInsensitive])
    }

    func matches(_ text: String) -> Bool {
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.firstMatch(in: text, options: [], range: range) != nil
    }
}

private enum FilterOp: Sendable {
    case eq
    case ne
    case lt
    case le
    case gt
    case ge
    case contains
    case matches(RegexBox)
}

private enum SetMember: Sendable {
    case exact(String) // pre-lowercased
    case range(Double, Double)
}

private indirect enum FilterNode: Sendable {
    case or(FilterNode, FilterNode)
    case and(FilterNode, FilterNode)
    case not(FilterNode)
    case bare(String) // pre-lowercased
    case rawContains(needle: [UInt8])
    case compare(field: String, op: FilterOp, targetLower: String, targetNumber: Double?)
    case inSet(field: String, members: [SetMember])
}

public struct DisplayFilter: Sendable {
    public let source: String
    private let root: FilterNode

    private init(source: String, root: FilterNode) {
        self.source = source
        self.root = root
    }

    public static func compile(_ expression: String) throws -> DisplayFilter {
        let trimmed = expression.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw DisplayFilterError.syntaxError("Empty display filter expression.")
        }
        let tokens = try tokenize(trimmed)
        var parser = Parser(tokens: tokens)
        let node = try parser.parseOr()
        if !parser.isAtEnd {
            throw DisplayFilterError.syntaxError("Unexpected token '\(parser.current.raw)' at position \(parser.current.pos).")
        }
        return DisplayFilter(source: trimmed, root: node)
    }

    public func matches(_ packet: DissectedPacket) -> Bool {
        eval(root, packet: packet)
    }

    private func eval(_ node: FilterNode, packet: DissectedPacket) -> Bool {
        switch node {
        case .or(let lhs, let rhs):
            return eval(lhs, packet: packet) || eval(rhs, packet: packet)
        case .and(let lhs, let rhs):
            return eval(lhs, packet: packet) && eval(rhs, packet: packet)
        case .not(let inner):
            return !eval(inner, packet: packet)
        case .bare(let low):
            if packet.topProtocol.lowercased() == low { return true }
            if packet.layers.contains(where: { $0.protocolId == low }) { return true }
            let vals = PacketFieldExtractor.valuesNormalized(forLowerKey: low, in: packet)
            return vals.contains { v in
                let lv = v.trimmingCharacters(in: .whitespaces).lowercased()
                return !lv.isEmpty && lv != "0" && lv != "false"
            }
        case .rawContains(let needle):
            return PacketParallelEngine.simdContains(haystack: packet.rawBytes, needle: needle, caseInsensitiveASCII: true)
        case .compare(let field, let op, let targetLower, let targetNumber):
            let vals = PacketFieldExtractor.valuesNormalized(forLowerKey: field, in: packet)
            guard !vals.isEmpty else {
                if case .ne = op { return true }
                return false
            }
            if case .ne = op {
                return vals.allSatisfy { !compareSingle($0, op: .eq, targetLower: targetLower, targetNumber: targetNumber) }
            }
            return vals.contains { compareSingle($0, op: op, targetLower: targetLower, targetNumber: targetNumber) }
        case .inSet(let field, let members):
            let vals = PacketFieldExtractor.valuesNormalized(forLowerKey: field, in: packet)
            guard !vals.isEmpty else { return false }
            for val in vals {
                let lowVal = val.lowercased()
                let numVal = Double(val)
                for member in members {
                    switch member {
                    case .exact(let s):
                        if lowVal == s { return true }
                    case .range(let lo, let hi):
                        if let n = numVal, n >= lo && n <= hi { return true }
                    }
                }
            }
            return false
        }
    }

    private func compareSingle(_ actual: String, op: FilterOp, targetLower: String, targetNumber: Double?) -> Bool {
        switch op {
        case .eq:
            if actual == targetLower || actual.lowercased() == targetLower { return true }
            if let b = targetNumber, let a = Self.parseNumber(actual) { return a == b }
            return false
        case .ne:
            return !compareSingle(actual, op: .eq, targetLower: targetLower, targetNumber: targetNumber)
        case .lt:
            if let b = targetNumber, let a = Self.parseNumber(actual) { return a < b }
            return actual.lowercased() < targetLower
        case .le:
            if let b = targetNumber, let a = Self.parseNumber(actual) { return a <= b }
            return actual.lowercased() <= targetLower
        case .gt:
            if let b = targetNumber, let a = Self.parseNumber(actual) { return a > b }
            return actual.lowercased() > targetLower
        case .ge:
            if let b = targetNumber, let a = Self.parseNumber(actual) { return a >= b }
            return actual.lowercased() >= targetLower
        case .contains:
            return actual.lowercased().contains(targetLower)
        case .matches(let regex):
            return regex.matches(actual)
        }
    }

    fileprivate static func parseNumber(_ s: String) -> Double? {
        let trimmed = s.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X"),
           let hex = UInt64(trimmed.dropFirst(2), radix: 16) {
            return Double(hex)
        }
        return Double(trimmed)
    }

    // MARK: - Lexer

    private enum TokenKind: Equatable {
        case lParen, rParen, lBrace, rBrace, comma
        case or, and, not
        case eq, ne, lt, le, gt, ge, contains, matches, inKw
        case word(String)
        case string(String)
        case eof
    }

    private struct Token {
        let kind: TokenKind
        let raw: String
        let pos: Int
    }

    private static func tokenize(_ input: String) throws -> [Token] {
        var tokens: [Token] = []
        let chars = Array(input)
        var i = 0

        while i < chars.count {
            let ch = chars[i]
            if ch.isWhitespace { i += 1; continue }
            let start = i

            if ch == "(" { tokens.append(Token(kind: .lParen, raw: "(", pos: start)); i += 1; continue }
            if ch == ")" { tokens.append(Token(kind: .rParen, raw: ")", pos: start)); i += 1; continue }
            if ch == "{" { tokens.append(Token(kind: .lBrace, raw: "{", pos: start)); i += 1; continue }
            if ch == "}" { tokens.append(Token(kind: .rBrace, raw: "}", pos: start)); i += 1; continue }
            if ch == "," { tokens.append(Token(kind: .comma, raw: ",", pos: start)); i += 1; continue }

            if i + 1 < chars.count {
                let two = String([ch, chars[i + 1]])
                switch two {
                case "||": tokens.append(Token(kind: .or, raw: two, pos: start)); i += 2; continue
                case "&&": tokens.append(Token(kind: .and, raw: two, pos: start)); i += 2; continue
                case "==": tokens.append(Token(kind: .eq, raw: two, pos: start)); i += 2; continue
                case "!=": tokens.append(Token(kind: .ne, raw: two, pos: start)); i += 2; continue
                case "<=": tokens.append(Token(kind: .le, raw: two, pos: start)); i += 2; continue
                case ">=": tokens.append(Token(kind: .ge, raw: two, pos: start)); i += 2; continue
                case "~=": tokens.append(Token(kind: .matches, raw: two, pos: start)); i += 2; continue
                default: break
                }
            }

            if ch == "!" { tokens.append(Token(kind: .not, raw: "!", pos: start)); i += 1; continue }
            if ch == "<" { tokens.append(Token(kind: .lt, raw: "<", pos: start)); i += 1; continue }
            if ch == ">" { tokens.append(Token(kind: .gt, raw: ">", pos: start)); i += 1; continue }

            if ch == "\"" || ch == "'" {
                let quote = ch
                i += 1
                var value = ""
                var closed = false
                while i < chars.count {
                    let c = chars[i]
                    if c == "\\" && i + 1 < chars.count {
                        value.append(chars[i + 1])
                        i += 2
                        continue
                    }
                    if c == quote {
                        i += 1
                        closed = true
                        break
                    }
                    value.append(c)
                    i += 1
                }
                guard closed else {
                    throw DisplayFilterError.syntaxError("Unterminated string literal at position \(start).")
                }
                tokens.append(Token(kind: .string(value), raw: value, pos: start))
                continue
            }

            // Bare word (identifiers, IPv4/IPv6, numbers, ranges like 80..90)
            var word = ""
            while i < chars.count {
                let c = chars[i]
                if c.isWhitespace || "(){},!<>=\"'".contains(c) { break }
                if (c == "|" || c == "&" || c == "=" || c == "~"), i + 1 < chars.count,
                   ["||", "&&", "==", "!=", "~="].contains(String([c, chars[i + 1]])) {
                    break
                }
                word.append(c)
                i += 1
            }

            guard !word.isEmpty else {
                throw DisplayFilterError.syntaxError("Unexpected character '\(ch)' at position \(start).")
            }

            switch word.lowercased() {
            case "or": tokens.append(Token(kind: .or, raw: word, pos: start))
            case "and": tokens.append(Token(kind: .and, raw: word, pos: start))
            case "not": tokens.append(Token(kind: .not, raw: word, pos: start))
            case "eq": tokens.append(Token(kind: .eq, raw: word, pos: start))
            case "ne": tokens.append(Token(kind: .ne, raw: word, pos: start))
            case "lt": tokens.append(Token(kind: .lt, raw: word, pos: start))
            case "le": tokens.append(Token(kind: .le, raw: word, pos: start))
            case "gt": tokens.append(Token(kind: .gt, raw: word, pos: start))
            case "ge": tokens.append(Token(kind: .ge, raw: word, pos: start))
            case "contains": tokens.append(Token(kind: .contains, raw: word, pos: start))
            case "matches": tokens.append(Token(kind: .matches, raw: word, pos: start))
            case "in": tokens.append(Token(kind: .inKw, raw: word, pos: start))
            default: tokens.append(Token(kind: .word(word), raw: word, pos: start))
            }
        }

        tokens.append(Token(kind: .eof, raw: "<end>", pos: chars.count))
        return tokens
    }

    // MARK: - Recursive Descent Parser

    private struct Parser {
        let tokens: [Token]
        var index = 0

        var current: Token { tokens[min(index, tokens.count - 1)] }
        var isAtEnd: Bool {
            if case .eof = current.kind { return true }
            return false
        }

        mutating func advance() -> Token {
            let tok = current
            if index < tokens.count - 1 { index += 1 }
            return tok
        }

        mutating func parseOr() throws -> FilterNode {
            var node = try parseAnd()
            while case .or = current.kind {
                _ = advance()
                let rhs = try parseAnd()
                node = .or(node, rhs)
            }
            return node
        }

        mutating func parseAnd() throws -> FilterNode {
            var node = try parseUnary()
            while case .and = current.kind {
                _ = advance()
                let rhs = try parseUnary()
                node = .and(node, rhs)
            }
            return node
        }

        mutating func parseUnary() throws -> FilterNode {
            if case .not = current.kind {
                _ = advance()
                return .not(try parseUnary())
            }
            if case .lParen = current.kind {
                _ = advance()
                let inner = try parseOr()
                guard case .rParen = current.kind else {
                    throw DisplayFilterError.syntaxError("Expected ')' at position \(current.pos).")
                }
                _ = advance()
                return inner
            }
            return try parseComparison()
        }

        mutating func parseComparison() throws -> FilterNode {
            let tok = advance()
            guard case .word(let field) = tok.kind else {
                throw DisplayFilterError.syntaxError("Expected field or protocol name near '\(tok.raw)' at position \(tok.pos).")
            }

            let lowField = field.lowercased()

            switch current.kind {
            case .eq, .ne, .lt, .le, .gt, .ge, .contains, .matches:
                let opTok = advance()
                let valTok = advance()
                let value: String
                switch valTok.kind {
                case .word(let w): value = w
                case .string(let s): value = s
                default:
                    throw DisplayFilterError.syntaxError("Expected value after '\(opTok.raw)' at position \(valTok.pos).")
                }

                if case .contains = opTok.kind, (lowField == "frame" || lowField == "raw") {
                    return .rawContains(needle: Array(value.utf8))
                }

                let op: FilterOp
                switch opTok.kind {
                case .eq: op = .eq
                case .ne: op = .ne
                case .lt: op = .lt
                case .le: op = .le
                case .gt: op = .gt
                case .ge: op = .ge
                case .contains: op = .contains
                case .matches:
                    do {
                        op = .matches(try RegexBox(value))
                    } catch {
                        throw DisplayFilterError.syntaxError("Invalid regex '\(value)': \(error.localizedDescription)")
                    }
                default:
                    throw DisplayFilterError.syntaxError("Unexpected operator '\(opTok.raw)'.")
                }
                return .compare(
                    field: lowField,
                    op: op,
                    targetLower: value.lowercased(),
                    targetNumber: DisplayFilter.parseNumber(value)
                )

            case .inKw:
                _ = advance()
                guard case .lBrace = current.kind else {
                    throw DisplayFilterError.syntaxError("Expected '{' after 'in' at position \(current.pos).")
                }
                _ = advance()
                var members: [SetMember] = []
                while true {
                    let itemTok = advance()
                    let rawItem: String
                    switch itemTok.kind {
                    case .word(let w): rawItem = w
                    case .string(let s): rawItem = s
                    default:
                        throw DisplayFilterError.syntaxError("Expected set value near '\(itemTok.raw)' at position \(itemTok.pos).")
                    }
                    if let dots = rawItem.range(of: "..") {
                        let loStr = String(rawItem[..<dots.lowerBound])
                        let hiStr = String(rawItem[dots.upperBound...])
                        guard let lo = Double(loStr), let hi = Double(hiStr) else {
                            throw DisplayFilterError.syntaxError("Invalid range '\(rawItem)' in set.")
                        }
                        members.append(.range(min(lo, hi), max(lo, hi)))
                    } else {
                        members.append(.exact(rawItem.lowercased()))
                    }
                    if case .comma = current.kind {
                        _ = advance()
                        continue
                    }
                    if case .rBrace = current.kind {
                        _ = advance()
                        break
                    }
                    throw DisplayFilterError.syntaxError("Expected ',' or '}' in set near '\(current.raw)'.")
                }
                return .inSet(field: lowField, members: members)

            default:
                return .bare(lowField)
            }
        }
    }
}
