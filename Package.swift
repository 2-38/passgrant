// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PassgrantKit",
    platforms: [
        .iOS(.v16),
        .macOS(.v13)
    ],
    products: [
        .library(
            name: "PassgrantKit",
            targets: ["PassgrantKit"]
        )
    ],
    targets: [
        .target(
            name: "PassgrantKit",
            path: "sdks/swift/Sources/PassgrantKit"
        ),
        .testTarget(
            name: "PassgrantKitTests",
            dependencies: ["PassgrantKit"],
            path: "sdks/swift/Tests/PassgrantKitTests"
        )
    ]
)
