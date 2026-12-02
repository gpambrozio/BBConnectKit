// swift-tools-version: 6.1
import PackageDescription

// bb Connect pairing, sessions and Keychain storage, shared by bb shell (iOS)
// and, later, bb-menubar (macOS). Foundation and Security only.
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
