//
//  Main.swift
//  LimenCLI
//
//  Thin executable entry point delegating to LimenCLICore.LimenRootCommand.
//

import LimenCLICore

@main
struct LimenMain {
    static func main() async {
        await LimenRootCommand.main()
    }
}
