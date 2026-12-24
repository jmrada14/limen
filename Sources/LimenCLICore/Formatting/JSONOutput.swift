//
//  JSONOutput.swift
//  LimenCLICore
//
//  Deterministic JSON output helper for scripting across all CLI subcommands.
//

import Foundation

public enum JSONOutput {
    public static func encode<T: Encodable>(_ value: T) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(value)
        return String(decoding: data, as: UTF8.self)
    }

    public static func printJSON<T: Encodable>(_ value: T) throws {
        print(try encode(value))
    }
}
