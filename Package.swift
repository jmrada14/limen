// swift-tools-version: 5.10

import PackageDescription

let package = Package(
    name: "limen",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "LimenCore",
            targets: ["LimenCore"]
        ),
        .executable(
            name: "limen",
            targets: ["LimenCLI"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
    ],
    targets: [
        .target(
            name: "LimenCore",
            path: "limen/Core"
        ),
        .target(
            name: "LimenCLICore",
            dependencies: [
                "LimenCore",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ],
            path: "Sources/LimenCLICore"
        ),
        .executableTarget(
            name: "LimenCLI",
            dependencies: [
                "LimenCLICore",
            ],
            path: "Sources/LimenCLI"
        ),
        .testTarget(
            name: "LimenTests",
            dependencies: [
                "LimenCore",
                "LimenCLICore",
            ],
            path: "Tests/LimenTests"
        ),
    ]
)
