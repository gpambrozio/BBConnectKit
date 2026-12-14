// swift-tools-version: 6.1
import PackageDescription

// bb Connect pairing, sessions and Keychain storage, and bb 0.52.0's device
// sign-in for directly reached servers. Foundation, Security and CryptoKit
// only: no dependencies. The runnable example is its own package in Examples/.
let package = Package(
    name: "BBConnectKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BBConnectKit", targets: ["BBConnectKit"]),
    ],
    targets: [
        .target(name: "BBConnectKit"),
        .testTarget(name: "BBConnectKitTests", dependencies: ["BBConnectKit"]),
    ]
)
