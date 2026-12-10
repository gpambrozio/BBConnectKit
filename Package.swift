// swift-tools-version: 6.1
import PackageDescription

// bb Connect pairing, sessions and Keychain storage, and bb 0.52.0's device
// sign-in for directly reached servers, shared by bb shell (iOS) and, later,
// bb-menubar (macOS). Foundation, Security and CryptoKit only.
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
