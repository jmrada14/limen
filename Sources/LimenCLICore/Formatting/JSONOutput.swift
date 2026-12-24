//
//  JSONOutput.swift
//  LimenCLICore
//
//  Deterministic JSON output helper for scripting and AI agents across all CLI subcommands.
//  Set `LIMEN_JSON_COMPACT=1` or pass `compact: true` for token-efficient single-line JSON.
//

import Foundation

public enum JSONOutput {
    public static func encode<T: Encodable>(_ value: T, compact: Bool = false) throws -> String {
        let useCompact = compact || ProcessInfo.processInfo.environment["LIMEN_JSON_COMPACT"] == "1"
        let encoder = JSONEncoder()
        encoder.outputFormatting = useCompact ? [.sortedKeys] : [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(value)
        return String(decoding: data, as: UTF8.self)
    }

    public static func printJSON<T: Encodable>(_ value: T, compact: Bool = false) throws {
        print(try encode(value, compact: compact))
    }
}
