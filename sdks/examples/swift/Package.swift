// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PushExample",
    platforms: [.iOS(.v16), .macOS(.v13)],
    dependencies: [.package(name: "passgrant", path: "../../..")],
    targets: [
        .executableTarget(
            name: "PushExample",
            dependencies: [.product(name: "PassgrantKit", package: "passgrant")]
        )
    ]
)
