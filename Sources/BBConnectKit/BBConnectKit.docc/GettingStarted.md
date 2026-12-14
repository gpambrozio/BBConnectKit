# Getting started

Add the package, pick the way your app reaches bb, and make a first request.

## Overview

BBConnectKit needs iOS 17 or macOS 14, and Swift 6.1 tools (Xcode 16.3) or
later. It has no dependencies of its own.

### Add the package

In a `Package.swift`, pin a release exactly. The kit follows bb's undocumented
endpoints, so a new version can change behaviour your app should test before
taking:

```swift
dependencies: [
    .package(url: "https://github.com/gpambrozio/BBConnectKit", exact: "0.3.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "BBConnectKit", package: "BBConnectKit"),
    ]),
]
```

In an Xcode project: **File → Add Package Dependencies…**, enter
`https://github.com/gpambrozio/BBConnectKit`, choose the dependency rule
**Exact Version**, and add the `BBConnectKit` library to your app target.

### Choose how the app reaches bb

| | Through bb Connect | Directly, with device sign-in |
| --- | --- | --- |
| The server's address | `https://<handle>.getbb.app`, through bb's relay | The bb's own origin, such as `http://studio.local:38886` |
| The person gives your app | A *machine code* (text, QR payload or link) | A *pairing code* |
| What your app keeps | A ``Pairing`` | A ``DeviceAccess`` |
| Needs | A bb Connect account on the server | bb 0.52.0 or later |
| Article | <doc:PairingWithBBConnect> | <doc:DirectHostDeviceSignIn> |

An app can offer both: the stores, the errors and the transport are shared.

### Pair through bb Connect and make a request

```swift
import BBConnectKit

let store = KeychainPairingStore(service: "com.example.myapp.pairings")

// 1. Redeem what the person pasted or scanned.
let code = try ConnectPairing.parseInput(pasted)
let pairing = try await ConnectPairing.redeem(code: code, deviceName: "Ana's iPhone")
try store.save(pairing)

// 2. Ask the paired bb something, through the relay.
if let request = pairing.relayRequest(path: "/api/v1/threads") {
    let (data, response) = try await URLSessionHTTPClient.shared.send(request)
}
```

### Sign in to a direct host and make a request

```swift
import BBConnectKit

let store = KeychainDeviceAccessStore(service: "com.example.myapp.devices")
guard let origin = DeviceAccess.origin(of: typedURL) else { return }

// 1. Redeem the pairing code for a sign-in bound to a new device key.
let access = try await DeviceAccessClient.redeem(
    code: typedCode,
    origin: origin,
    label: DeviceAccess.label(deviceName: "Ana's iPhone", appName: "MyApp")
)

// 2. Check it works, then keep it.
let client = try DeviceAccessClient(access: access, store: store)
guard try await client.session().isSignedIn(as: access.credentialId) else { return }
try store.save(access)

// 3. Ask bb something, signed in as this device.
let (data, response) = try await client.send(path: "/api/v1/threads")
```

### Show errors as they are written

The kit's own operations (pairing, sessions, health, device sign-in, the
Keychain stores) throw a ``MessageError`` whose ``MessageError/message`` is a
sentence for the person using the app, with the next step in it and no
secret. It is also the error's `localizedDescription`:

```swift
do {
    let pairing = try await ConnectPairing.redeem(code: code)
} catch {
    alert = error.message   // "That code has expired — codes last 10 minutes. Make a new one."
}
```

The messages name no app ("this device", "this app"). To word a case your own
way, switch on the error: every error type is an `Equatable` enum or struct with
public cases.

A request you send yourself through an ``HTTPClient``, such as the relay
request above, throws whatever the transport throws: a `URLError` from
``URLSessionHTTPClient``, not a ``MessageError``. ``errorText(_:)`` gives a
sentence for any `Error`, the kit's, Foundation's or yours:

```swift
do {
    let (data, response) = try await URLSessionHTTPClient.shared.send(request)
} catch {
    alert = errorText(error)
}
```

### Next steps

- Run the example in the repository's `Examples` folder: it pairs, signs in and
  makes signed requests against a stand-in bb on loopback, with no account and
  no network.
- Read <doc:SessionLifecycleAndRenewal> before you ship: what expires, when,
  and what your app has to do about it.
- Read <doc:SecurityModelAndStorage> to know what the kit protects and what is
  left to your app.
