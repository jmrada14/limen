//
//  CompletionsCommand.swift
//  LimenCLICore
//
//  `limen completions <zsh|bash|fish>`: prints shell completion scripts generated
//  by swift-argument-parser.
//

import ArgumentParser

public enum ShellChoice: String, ExpressibleByArgument, CaseIterable {
    case zsh
    case bash
    case fish

    var completionShell: CompletionShell {
        switch self {
        case .zsh: return .zsh
        case .bash: return .bash
        case .fish: return .fish
        }
    }
}

public struct CompletionsCommand: ParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "completions",
        abstract: "Generate shell completion scripts for zsh, bash, or fish."
    )

    @Argument(help: "Target shell (zsh, bash, or fish).")
    var shell: ShellChoice

    public init() {}

    public func run() throws {
        print(LimenRootCommand.completionScript(for: shell.completionShell))
    }
}
