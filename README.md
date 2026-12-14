# BBConnectKit

[![CI](https://github.com/gpambrozio/BBConnectKit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gpambrozio/BBConnectKit/actions/workflows/ci.yml)

A Swift package for apps that talk to [bb](https://getbb.app). It covers the two ways an app gets
to a bb and stays signed in:

- **bb Connect.** Redeem a machine code at getbb.app for a pairing, keep it in the Keychain, make
  requests through bb's relay, mint the desktop session a web view or WebSocket needs, and tell an
  offline server from a revoked pairing.
- **Device sign-in** (bb 0.52.0 and later), for a bb reached directly. Redeem a pairing code for a
  credential bound to a device key (DPoP, RFC 9449), send signed requests, and renew, mint browser
  sessions and sign out the way bb's own app does.

iOS 17+ and macOS 14+. Foundation, Security and CryptoKit only: no dependencies. MIT.

> [!IMPORTANT]
> **Unofficial.** BBConnectKit is not made by, affiliated with, or endorsed by bb's makers. It is a
> client of getbb.app and of bb endpoints that bb does not document (bb Connect's relay routes and
> bb's device sign-in routes), written from bb's own sources and live behaviour. bb can change
> those endpoints in any release, and this kit may break when it does.

## Requirements

| | |
| --- | --- |
| Platforms | iOS 17 or later, macOS 14 or later |
| Swift | 6.1 tools or later (Xcode 16.3 or later); built in Swift 6 language mode |
| bb | Any bb with a bb Connect account for pairing through the relay; bb 0.52.0 or later for device sign-in |

## Installation

Releases are tagged `X.Y.Z`. Pin one exactly: the kit follows endpoints bb does not document, so a
new version can change behaviour your app should test before taking.

In a `Package.swift`:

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
`https://github.com/gpambrozio/BBConnectKit`, choose the dependency rule **Exact Version**, and add
the `BBConnectKit` library to your app target.

## Quick start

### Pair through bb Connect

The person makes a machine code in bb (text, a QR code, or `bb connect machine-code`) and gives it
to your app.

```swift
import BBConnectKit

let store = KeychainPairingStore(service: "com.example.myapp.pairings")

// Redeem what the person pasted or scanned: a bare code, bb's QR payload, or a link with ?code=.
let code = try ConnectPairing.parseInput(pasted)
let pairing = try await ConnectPairing.redeem(code: code, deviceName: "Ana's iPhone")
try store.save(pairing)

// Ask the paired bb something, through the relay.
if let request = pairing.relayRequest(path: "/api/v1/threads") {
    let (data, response) = try await URLSessionHTTPClient.shared.send(request)
}

// A web view or a WebSocket needs a desktop session instead of the header. Every pairing's
// session cookie has the same name, domain and path, so give each pairing's web view a website
// data store of its own, made before the web view. In a shared store (WebKit's default one
// included) a second pairing's session would replace the first's. Drop the store with the
// pairing: a new pairing gets a new one.
let configuration = WKWebViewConfiguration()
configuration.websiteDataStore = .nonPersistent()   // or WKWebsiteDataStore(forIdentifier:), one id per pairing
let webView = WKWebView(frame: .zero, configuration: configuration)
let minted = try await ConnectSession.mint(pairing: pairing)
if let cookie = minted.cookie() { await configuration.websiteDataStore.httpCookieStore.setCookie(cookie) }

// When something fails, ask the relay why.
switch await ConnectHealth.probe(pairing: pairing) {
case .live: break
case let health: show(health.message(handle: pairing.handle))   // offline, revoked, unreachable…
}
```

### Sign in to a bb reached directly

The person makes a pairing code on bb's Devices page and gives your app the code and the server's
address.

```swift
import BBConnectKit

let store = KeychainDeviceAccessStore(service: "com.example.myapp.devices")
guard let origin = DeviceAccess.origin(of: typedURL) else { return }

// Redeem the code for a sign-in bound to a new device key (in the Secure Enclave where there is one).
let access = try await DeviceAccessClient.redeem(
    code: typedCode,
    origin: origin,
    label: DeviceAccess.label(deviceName: "Ana's iPhone", appName: "MyApp")
)

// Check that bb takes it, then keep it.
let client = try DeviceAccessClient(access: access, store: store)
guard try await client.session().isSignedIn(as: access.credentialId) else { return }
try store.save(access)

// Signed requests: a fresh DPoP proof each time, renewal and bb's retries handled.
let (data, response) = try await client.send(path: "/api/v1/threads")

// A web view gets a one-hour browser session cookie.
let browser = try await client.mintBrowserSession()
```

### Errors are sentences

The kit's own operations (pairing, sessions, health, device sign-in, the Keychain stores) throw a
`MessageError`. Its `message` (also its `localizedDescription`) is a sentence for the person using
the app, with the next step in it and never a secret:

```swift
do {
    let pairing = try await ConnectPairing.redeem(code: code)
} catch {
    alert = error.message   // "That code has expired — codes last 10 minutes. Make a new one."
}
```

`redeem` uses typed throws, so `error` above is a `ConnectPairingError` you can switch over.

A request you send yourself through an `HTTPClient`, like the relay request above, throws
whatever the transport throws: a `URLError` from `URLSessionHTTPClient`, not a `MessageError`.
`errorText(_:)` gives a sentence for any error, the kit's or not:

```swift
do {
    let (data, response) = try await URLSessionHTTPClient.shared.send(request)
} catch {
    alert = errorText(error)   // "The Internet connection appears to be offline."
}
```

## Documentation

The package has a DocC catalog with symbol documentation for the whole public API and these
articles:

| Article | |
| --- | --- |
| [Getting started](Sources/BBConnectKit/BBConnectKit.docc/GettingStarted.md) | Add the package, choose a flow, make a first request |
| [Pairing with bb Connect](Sources/BBConnectKit/BBConnectKit.docc/PairingWithBBConnect.md) | Machine codes, pairings, relay requests, desktop sessions, health |
| [Direct-host device sign-in](Sources/BBConnectKit/BBConnectKit.docc/DirectHostDeviceSignIn.md) | Probing, pairing codes, device keys, signed requests, browser sessions |
| [Session lifecycle and renewal](Sources/BBConnectKit/BBConnectKit.docc/SessionLifecycleAndRenewal.md) | What expires and when, what the kit renews, what your app has to do |
| [Security model and storage](Sources/BBConnectKit/BBConnectKit.docc/SecurityModelAndStorage.md) | What is secret, where it is kept, what the kit refuses to do |
| [Testing your integration](Sources/BBConnectKit/BBConnectKit.docc/TestingYourIntegration.md) | Fakes for the transport and the stores, no network |

To read it with links between symbols, open the package in Xcode and choose **Product → Build
Documentation**, or build the archive from a terminal:

```sh
xcodebuild docbuild -scheme BBConnectKit -destination 'generic/platform=macOS' -derivedDataPath .build/xcode
```

## Example

[`Examples/`](Examples) has `bbconnect-demo`, a command-line walkthrough of both flows. It needs no
bb, no account and no network: it pairs with stand-ins that answer in process and on `127.0.0.1`,
with codes, tokens and keys made up at run time.

```sh
swift run --package-path Examples bbconnect-demo
```

## What is in the package

| Type | What it does |
| --- | --- |
| `ConnectPairing` | `parseInput` (a bare code, bb's QR JSON, or a link with `?code=`) and `redeem` → `Pairing`, sending the device's name when given |
| `Pairing` | One pairing: `https://<handle>.getbb.app`, machine id, credential. `relayRequest(path:)` and `relayHeaders` for requests through the relay |
| `ConnectSession` | `mint` → `Minted` (`cookie()`, `cookieHeader`, `expiry(mintedAt:)`) for a web view; `dialHeaders` for a `/ws` upgrade |
| `ConnectHealth` | `probe` → `.live`, `.offline`, `.revoked`, `.unreachable`, `.unreadable`, each with a message |
| `PairingStore` / `KeychainPairingStore` | One Keychain item per handle, optional access group; `handles()` lists items without reading a secret; `migrateSingleAccountItem` moves an older single-pairing item |
| `DeviceAccessClient` | `probe`, `redeem` (static); per sign-in: `send`, `session`, `renew`, `renewIfIdle`, `mintBrowserSession`, `signOut`, `forget` |
| `DeviceAccess` | One sign-in: origin, server id, stored key, credential id, label, access token and expiries |
| `DeviceAccessStore` / `KeychainDeviceAccessStore` | One Keychain item per origin, optional access group |
| `DeviceBrowserSession` | The one-hour `bb_session_<port>` cookie for a web view |
| `DeviceSigningKey`, `DeviceKeys`, `DPoP` | The P-256 device key (Secure Enclave where available, software otherwise) and the proofs made with it |
| `HTTPClient` / `URLSessionHTTPClient` | The transport: ephemeral, cookie-less, never follows redirects. Pass your own to test without a network |
| `MessageError`, `errorText`, `Redaction` | Errors as sentences, and scrubbing secrets from text you did not write |

## Security

- Pairing credentials, access tokens, session values and device keys are redacted whenever a value
  that holds one is printed, interpolated, dumped or reflected. No error message is built from a
  request, an answer's body or a transport failure's own text.
- A machine code and the credential it buys are only ever sent to getbb.app and to the pairing's
  own `https://<handle>.getbb.app`. A device's token is only sent to the origin it was issued for.
- The transport never follows a redirect, so a credential cannot be carried to another host. It
  stores no cookies and has no cache.
- The Keychain stores write items as `AfterFirstUnlockThisDeviceOnly`: they never sync, and in the
  data protection keychain (iOS, and macOS with an access group) they are not restored to another
  device. Device keys are made in the Secure Enclave where there is one.

[Security model and storage](Sources/BBConnectKit/BBConnectKit.docc/SecurityModelAndStorage.md) has
the whole picture, including what is left to your app.

To report a vulnerability, please do not put the details in a public issue. Open an issue that
says only that you have a security report, and the maintainer will arrange a private channel.

## Versions and upgrading

[CHANGELOG.md](CHANGELOG.md) lists what changed in each release. The kit is pre-1.0: a minor
version can change API, and the changelog says so when one does. Two notes for the apps that
already use it:

- **0.2.0 → 0.3.0** has one breaking change for every adopter: `DeviceAccess.label(deviceName:)`
  is removed. Call `DeviceAccess.label(deviceName:appName:)` with your app's name instead. Two
  more changes need an edit in some code, and the changelog's
  [Upgrading from 0.2.0](CHANGELOG.md#upgrading-from-020) has the fix for each:
  - a `PairingStore` of your own that declares `load(handle:)` with less than the store's own
    visibility no longer compiles;
  - a `catch let error as ConnectPairingError` after `parseInput` or `redeem` alone now warns
    that the cast always succeeds, which fails a build that treats warnings as errors.
- **bb shell: before moving its pin off 0.1.0**, read
  [Upgrading from 0.1.0](CHANGELOG.md#upgrading-from-010-bb-shell) in the changelog: one Keychain
  migration case needs handling in the app first.

## Used by

- bb shell, an iOS client for bb (not public yet).
- [bb Icon](https://github.com/gpambrozio/bb-menubar), a macOS menu bar indicator for bb threads.

The kit began as bb Icon's Connect code and was shared with bb shell as a local package before it
moved here with its history.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers building, the
tests (including the ones that need a simulator or a throwaway bb), and the rules for anything
that touches a credential.

```sh
swift build
swift test
```

## Licence

MIT. See [LICENSE](LICENSE).
