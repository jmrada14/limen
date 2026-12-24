//
//  SubprocessRunner.swift
//  limen
//
//  Deadlock-free subprocess runner that drains stdout before waiting for exit.
//

import Foundation

public struct SubprocessResult: Sendable {
    public let output: String
    public let exitCode: Int32

    public init(output: String, exitCode: Int32) {
        self.output = output
        self.exitCode = exitCode
    }
}

public enum SubprocessRunner {
    /// Run an executable synchronously, draining stdout before waitUntilExit
    /// to avoid pipe-buffer deadlocks on large outputs (>64KB).
    public static func run(executable: String, arguments: [String]) throws -> SubprocessResult {
        let process = Foundation.Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        var env = ProcessInfo.processInfo.environment
        env["LC_ALL"] = "C"
        process.environment = env

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice

        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        let output = String(decoding: data, as: UTF8.self)
        return SubprocessResult(output: output, exitCode: process.terminationStatus)
    }
}
