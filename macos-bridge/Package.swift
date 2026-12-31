// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "SentryBridge",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
        .visionOS(.v1)
    ],
    products: [
        .library(name: "SentryCore", targets: ["SentryCore"]),
        .executable(name: "SentryBridge", targets: ["SentryBridgeApp"])
    ],
    targets: [
        .target(
            name: "SentryCore",
            path: "Sources/SentryCore"
        ),
        .executableTarget(
            name: "SentryBridgeApp",
            dependencies: ["SentryCore"],
            path: "Sources/SentryBridgeApp"
        ),
        .testTarget(
            name: "SentryCoreTests",
            dependencies: ["SentryCore"],
            path: "Tests/SentryCoreTests"
        )
    ]
)
