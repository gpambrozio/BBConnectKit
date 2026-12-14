# Testing your integration

Test the code that uses BBConnectKit without getbb.app, a bb server, or the
Keychain.

## Overview

Two protocols are the kit's seams: ``HTTPClient`` is every network call, and
``PairingStore`` / ``DeviceAccessStore`` are every Keychain call. Give your
own code the same two parameters and a test controls everything outside the
process.

### Answer requests from a table

```swift
actor TableHTTPClient: HTTPClient {
    private var routes: [String: (status: Int, body: String)] = [:]
    private(set) var requests: [URLRequest] = []

    func setRoute(_ path: String, status: Int = 200, body: String) {
        routes[path] = (status, body)
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let (status, body) = routes[request.url?.path() ?? ""] ?? (404, "")
        let response = HTTPURLResponse(
            url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil
        )!
        return (Data(body.utf8), response)
    }
}
```

Every call in the kit takes the client as its `http` argument:

```swift
@Test func expiredCodeIsNamed() async {
    let http = TableHTTPClient()
    await http.setRoute("/api/connect/redeem-machine", status: 410, body: #"{"error":"expired"}"#)
    await #expect(throws: ConnectPairingError.expired) {
        try await ConnectPairing.redeem(code: "ABCD-1234", http: http)
    }
}
```

### Keep pairings in memory

``PairingStore`` and ``DeviceAccessStore`` are small enough to fake in a few
lines. They are synchronous, so use a lock rather than an actor:

```swift
final class MemoryPairingStore: PairingStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [String: Pairing] = [:]

    func loadAll() throws -> StoredPairings {
        lock.withLock { StoredPairings(pairings: stored.values.sorted { $0.handle < $1.handle }) }
    }
    func save(_ pairing: Pairing) throws { lock.withLock { stored[pairing.handle] = pairing } }
    func delete(handle: String) throws { lock.withLock { stored[handle] = nil } }
}
```

Fixtures are built with the public initializers, which validate like the real
thing:

```swift
let pairing = try Pairing(
    serverURL: URL(string: "https://studio.getbb.app")!, handle: "studio",
    machineId: "m-test", credential: "cred-test"
)
```

For a device sign-in, pass `makeKey: { SoftwareDeviceKey() }` and a fixed
`now` to ``DeviceAccessClient/redeem(code:origin:label:http:makeKey:now:)``
so a test neither touches the Secure Enclave nor depends on the clock.

### Test the Keychain where it works

On macOS, `swift test` can use the login keychain, and the kit's own tests
do. A bare iOS test bundle has no Keychain entitlement
(`errSecMissingEntitlement`), so test ``KeychainPairingStore`` and
``KeychainDeviceAccessStore`` on iOS from tests hosted in your app, where
your access group is also what gets exercised. Give each test its own
service name and delete its items when it ends.

### Never test against a bb you use

A test that pairs, signs in, renews or signs out changes real state: it
spends codes, adds devices and revokes sessions. The repository's
`Examples` folder has a stand-in bb that listens on loopback and checks
proofs the way bb does; the kit's opt-in live test runs against a throwaway
bb installed under a temporary directory. Use one of those, not your own
server.

### Keep secrets out of test output

A failed expectation prints the values it compared, whether they were
written inside the macro or read into locals first. The kit's types redact
themselves, but a bare `String` does not, so a failed
`#expect(pairing.credential == expected)` prints the credential. Compare
outside the macro and expect only the answer:

```swift
let credentialMatches = pairing.credential == expected
#expect(credentialMatches)                 // a failure prints "false", and no value

let leaked = error.localizedDescription.contains(pairing.credential)
#expect(!leaked)
```

Use obviously fake values in fixtures (`cred-test`, `bbt_test.mac`), so a
value that does show up in a log is never mistaken for a real one.
