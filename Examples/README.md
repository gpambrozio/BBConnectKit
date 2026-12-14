# BBConnectKit examples

A command-line walkthrough of both things BBConnectKit does, start to finish.
It runs on any Mac with Swift 6.1 or later and needs no bb, no account and no
network:

```sh
swift run --package-path Examples bbconnect-demo            # both walkthroughs
swift run --package-path Examples bbconnect-demo connect    # pairing through bb Connect
swift run --package-path Examples bbconnect-demo direct     # device sign-in to a direct host
```

Each step prints what it did and checks the result, so the run fails loudly
(exit code 1) if the kit and the walkthrough ever disagree. CI runs it on every
pull request.

## What it shows

| File | Flow |
| --- | --- |
| [`ConnectWalkthrough.swift`](Sources/BBConnectDemo/ConnectWalkthrough.swift) | Read a machine code out of a QR payload, redeem it for a `Pairing`, store it, make a request through the relay, mint a desktop session for a web view or a WebSocket, tell an offline server from a revoked pairing, forget the pairing. |
| [`DeviceSignInWalkthrough.swift`](Sources/BBConnectDemo/DeviceSignInWalkthrough.swift) | Probe a server, redeem a pairing code for a `DeviceAccess` bound to a new device key, verify and store it, send DPoP-signed requests with `DeviceAccessClient.send`, renew an expired token, mint a browser session cookie, sign out, and notice a revoked device. |
| [`MemoryStores.swift`](Sources/BBConnectDemo/MemoryStores.swift) | In-memory `PairingStore` and `DeviceAccessStore`, the same shape you would use in your own tests. |

## Nothing here is real

The demo never contacts getbb.app or anyone's bb, and it ships no credentials.
Everything it pairs with is a stand-in from the `StandInBB` target, and every
code, token and key is random and made at run time:

- **`StandInRelay`** is an `HTTPClient` that answers as getbb.app and one
  paired bb would, in process. No socket is opened; a request to any other
  host fails. The walkthrough passes it as the `http:` argument, which is the
  kit's seam for exactly this.
- **`StandInBB`** is a small HTTP server bound to `127.0.0.1` on a port the
  system picks. The device sign-in walkthrough reaches it over a real
  `URLSession`, and it checks each request's DPoP proof (signature, method,
  URL, freshness, replay, token binding) the way bb does.

The demo also leaves your Keychain alone: it keeps what it pairs in memory and
signs with a `SoftwareDeviceKey`, so it behaves the same on a laptop and on a
CI virtual machine with no Secure Enclave.

## Moving to a real app

Three things change, and nothing else:

1. Leave out `http:`. The default, `URLSessionHTTPClient.shared`, talks to the
   real getbb.app and refuses redirects.
2. Swap the in-memory stores for `KeychainPairingStore(service:)` and
   `KeychainDeviceAccessStore(service:)`.
3. Leave out `makeKey:`. The default makes the device key in the Secure
   Enclave where there is one.

The stand-ins implement only what the walkthroughs need. They are useful as a
starting point for your own tests, and no reference for bb's API: for that,
see the package documentation and bb itself.
