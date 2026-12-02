# BBConnectKit

bb Connect for Swift clients of bb: redeeming a machine code at getbb.app, minting the relay's
desktop-session cookie, probing whether a paired server is live, and keeping pairings in the
Keychain. iOS 17+ and macOS 14+, Foundation and Security only, no dependencies.

Taken out of bb-menubar (`BBIconPackage/Sources/BBIconCore/Connect`, `Server/HTTPClient.swift`,
`ErrorText.swift`, and `failureText` from `Server/APIModels.swift`) at 6775bdf, same owner,
AGPL-3.0, so bb shell and bb-menubar share one copy. bb-menubar does not use it yet.

| Type | What it does |
| --- | --- |
| `ConnectPairing` | `parseInput` (a bare code, bb's QR JSON, or a link with `?code=`) and `redeem` → `Pairing` |
| `Pairing` | One pairing: `https://<handle>.getbb.app`, machine id, credential (always redacted when printed) |
| `ConnectSession` | `mint` → `Minted(value, expiresAt)` for a web view; `dialHeaders` for a `/ws` upgrade |
| `ConnectHealth` | `probe` → `.live`, `.offline`, `.revoked`, `.unreachable`, `.unreadable` |
| `PairingStore` / `KeychainPairingStore` | One item per handle (account = handle), optional access group; `migrateSingleAccountItem` moves an old single-account item |
| `HTTPClient` / `URLSessionHTTPClient` | Ephemeral, cookie-less, never follows redirects |

Differences from bb-menubar's copy: several pairings instead of one; an optional access group
(which uses the data protection keychain); `mint` is public and returns `expiresAt`; messages
name no app ("this device", "this app").

Adopting it in bb-menubar later: replace `load()`/`save`/`delete()` with
`loadAll().pairings.first`, `save` and `delete(handle:)`, and call
`migrateSingleAccountItem(service: "br.eng.gustavo.bb-menubar.connect")` once at launch.

## Tests

```sh
swift test                      # macOS, uses the login keychain
xcodebuild -scheme BBConnectKit -destination 'platform=iOS Simulator,name=iPhone Duo' test
```

In the iOS simulator a bare test bundle has no Keychain entitlement, so the real-Keychain tests
are skipped there (`KeychainAvailability`); bb shell's hosted `HostedKeychainTests` cover the
iOS Keychain with the access group.
