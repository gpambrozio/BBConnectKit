// swift-tools-version: 6.1
import PackageDescription

// A runnable walkthrough of BBConnectKit. It never talks to getbb.app or to
// a real bb: `StandInBB` answers on loopback and in process. See README.md.
let package = Package(
    name: "BBConnectKitExamples",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "bbconnect-demo", targets: ["BBConnectDemo"]),
    ],
    dependencies: [
        // The kit, from this checkout. In your own package:
        // .package(url: "https://github.com/gpambrozio/BBConnectKit", exact: "0.3.0")
        .package(name: "BBConnectKit", path: ".."),
    ],
    targets: [
        .target(
            name: "StandInBB",
            dependencies: [.product(name: "BBConnectKit", package: "BBConnectKit")]
        ),
        .executableTarget(
            name: "BBConnectDemo",
            dependencies: [
                "StandInBB",
                .product(name: "BBConnectKit", package: "BBConnectKit"),
            ]
        ),
    ]
)
