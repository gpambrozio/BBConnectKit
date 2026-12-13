# BBConnectKit

bb Connect for Swift clients of bb: redeeming a machine code at getbb.app, minting the relay's
desktop-session cookie, probing whether a paired server is live, and keeping pairings in the
Keychain. And bb 0.52.0's device sign-in for servers reached directly (DPoP-bound device
credentials). iOS 17+ and macOS 14+, Foundation, Security and CryptoKit only, no dependencies.

> [!IMPORTANT]
> **Unofficial.** BBConnectKit is not made by, affiliated with, or endorsed by bb's makers. It is a
> client of getbb.app and of bb endpoints that bb does not document (bb Connect's relay routes and
> bb's device sign-in routes), written from bb's own sources and live behaviour. bb can change
> those endpoints in any release, and this kit may break when it does.

Taken out of bb-menubar (`BBIconPackage/Sources/BBIconCore/Connect`, `Server/HTTPClient.swift`,
`ErrorText.swift`, and `failureText` from `Server/APIModels.swift`) at 6775bdf, same owner, so bb
shell (iOS) and bb Icon (bb-menubar) share one copy. It lived in bb-shell-ios as a local package
(`BBConnectKit/`) until it moved here with its history; it was AGPL-3.0 there and is MIT here
(`LICENSE`). bb shell and bb Icon (bb-menubar) use it.

## Adding it as a dependency

Releases are tagged `X.Y.Z` (the first is `0.1.0`); pin one exactly.

In a `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/gpambrozio/BBConnectKit", exact: "0.1.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "BBConnectKit", package: "BBConnectKit"),
    ]),
]
```

In an Xcode project: File → Add Package Dependencies…, enter
`https://github.com/gpambrozio/BBConnectKit`, choose Dependency Rule "Exact Version" with the release,
and add the `BBConnectKit` library to the app target. The repository is private for now, so Xcode
and `swift package resolve` need a GitHub account with access (Xcode → Settings → Accounts, or git
credentials for `github.com`).

To work on the kit from an app that uses it, drag a local clone of this repository into the app's
Xcode project (or workspace): a local package with the same name overrides the remote one until it
is removed. Commit and push the change here; once it is in a release, move the app's pin to that
version.

| Type | What it does |
| --- | --- |
| `ConnectPairing` | `parseInput` (a bare code, bb's QR JSON, or a link with `?code=`) and `redeem` → `Pairing`, sending the device's name (trimmed, at most 128 UTF-16 units) when given (`redeem(code:deviceName:http:)`; 0.1.0's `redeem(code:http:)` sends none), and never a `kind`; a transport failure's text is scrubbed of the code |
| `Pairing` | One pairing: `https://<handle>.getbb.app`, machine id, credential (always redacted when printed) |
| `ConnectSession` | `mint` → `Minted(value, expiresAt)` for a web view; `dialHeaders` for a `/ws` upgrade |
| `ConnectHealth` | `probe` → `.live`, `.offline`, `.revoked`, `.unreachable`, `.unreadable` |
| `PairingStore` / `KeychainPairingStore` | One item per handle (account = handle), optional access group; `handles()` lists every item from attributes alone (no secret read); `migrateSingleAccountItem` moves an old single-account item, from another service or the store's own, reading and deleting that item alone by its persistent reference; only one item, and only within the store's access group (no group: macOS's file-based keychain); an old item in any other group, or more than one, is a `KeychainMigrationConflict` (`reason` `.otherGroup` or `.several`), thrown with every old item left in place, and again at every call while they remain |
| `HTTPClient` / `URLSessionHTTPClient` | Ephemeral, cookie-less, never follows redirects |

### Device sign-in (`Sources/BBConnectKit/DeviceAccess/`)

bb 0.52.0's `/api/v1/access/*` routes as bb's own phone app uses them (get-bb/bb desktop-v0.52.0,
`apps/server/src/routes/access.ts`, `apps/mobile/src/lib/device-auth/`). The design is
`firstmate/data/bb-shell-device-sign-in-spec/report.md` (the owner's planning notes, outside this
repository) and the owner's `decisions.md` beside it.

| Type | What it does |
| --- | --- |
| `DeviceSigningKey`, `DeviceKeys` | P-256 key: `SecureEnclaveDeviceKey` where `SecureEnclave.isAvailable` (the iOS simulator and Apple-silicon Macs report one), else `SoftwareDeviceKey` |
| `DPoP` | `proof` (ES256, `r ‖ s`), `htu` as bb normalizes it (WHATWG URL: IP literals in their short form, `[::1]`, `127.0.0.1`), `thumbprint` (RFC 7638), `accessTokenHash` (`ath`) |
| `DeviceAccess` | One sign-in: origin, `serverId`, stored key, credential id, label, access token and expiries, `renewedAt`. Validated, redacted when printed. `label(deviceName:)` → `<name> · bb shell` |
| `DeviceAccessStore` / `KeychainDeviceAccessStore` | One item per origin (account = `scheme://host[:port]`), `AfterFirstUnlockThisDeviceOnly`, optional access group |
| `DeviceAccessClient` | `probe`, `redeem` and `signOutBrowserSession` (static); per sign-in: `renew` (single-flight, stores the result), `renewIfIdle` (at most daily), `mintBrowserSession`, `session`, `signOut`, `forget` |
| `DeviceBrowserSession` | The 1-hour `bb_session_<port>` cookie for a web view (`cookie(for:)`: HttpOnly, Secure only over https) |
| `DeviceAccessError` | bb's error codes mapped as bb's app maps them; `isSignedOut`, `isTransient` |

Retries, as bb's app: a token with under 60 s left is renewed first; `access_token_expired`
renews and retries once; `invalid_dpop_proof` retries once with a fresh proof, then is
`.keyRefused` (the clock); `unauthenticated` is `.signedOut` and the client makes no more
requests. A renewed token the store didn't keep doesn't stop the request it was for
(`storageProblem` says so). `unauthenticated` is `.signedOut` only on a request that carried the
device's sign-in. `signOut` (whatever bb answered) and `forget` end the client before the app
removes the stored sign-in: it sends nothing more, and a renewal or request still out is dropped
when it comes back, so a late renewal can't write a forgotten sign-in back. On a server that doesn't require sign-in a refused token reads as an anonymous caller,
so the device-only routes answer `device_credential_required`: that renews (which is definitive)
and retries once. Signing out an old in-page browser session first checks, with its cookie, that
it isn't this device's own browser session, which would sign the device out.

How it differs from the copy bb-menubar had before it moved here: several pairings instead of one;
an optional access group (which uses the data protection keychain); `mint` is public and returns
`expiresAt`; `parseInput` also reads links; messages name no app ("this device", "this app"), so an
app whose own wording is fixed (bb Icon's design names "bb Icon") words those cases itself. bb Icon
keeps one pairing per Mac on top of `KeychainPairingStore`, in its old service
(`br.eng.gustavo.bb-menubar.connect`), moving the old fixed-account item with
`migrateSingleAccountItem` before it reads.

### bb shell: before moving its pin off 0.1.0

0.1.0 moved bb shell's spike item (service `com.gpambrozio.bbshell.connect`, account `pairing`)
into the shared group from whatever group it was in. This version moves it only from the shared
group, and throws `KeychainMigrationConflict` otherwise, leaving it in place. The spike
(2026-12-01) wrote its item with no access group and had no Keychain-sharing entitlement, so on a
device that still holds it, it is in the app-ID group, not `<team>.com.gpambrozio.bbshell.shared`
(added 2026-12-02). Such a device is one that installed the spike, paired, and never ran a
build from 2026-12-02 on, or whose earlier migration did not finish; a device whose migration
ran under 0.1.0 has nothing left to move. On it, bb shell's launch catches the error into its
launch alert, and because neither re-pairing nor Forget touches the old service, the alert would
come back at every cold launch. Before bb shell moves its pin, it should:

- catch `KeychainMigrationConflict` on its own, apart from other Keychain failures (which it
  should keep retrying), and keep loading its current pairings either way;
- add a hosted test that seeds the old item explicitly in the app-ID group (its fixture today
  inserts with no group, which under today's entitlements lands in the shared group and only
  exercises the move);
- explain it once, with the acknowledgement persisted, and offer to pair again; or, to keep the
  old pairing, move that one known item itself: read it from the app-ID group by its persistent
  reference, check the shared group has nothing for that handle, save, read the saved item back,
  and then delete only the original reference.

## Tests

```sh
swift test                      # macOS, uses the login keychain
xcodebuild -scheme BBConnectKit -destination 'platform=iOS Simulator,name=iPhone Duo' test
```

In the iOS simulator a bare test bundle has no Keychain entitlement, so the real-Keychain tests
are skipped there (`KeychainAvailability`); bb shell's hosted `HostedKeychainTests` (in
bb-shell-ios) cover the iOS Keychain with the access group. `HostedChecks/KeychainMigration/run.sh`
runs `migrateSingleAccountItem` inside a throwaway iOS app that has an access group of its own
and a shared one (moves within the group, a second run, and the two conflicts: one account in two
groups, and an item outside a group-less store's default), on a simulator it creates and deletes;
it is not part of `swift test`.

Every proof the client tests send goes through `BBProofVerifier`, a Swift copy of bb's
`verifyDpopProof` with its replay cache. `LiveDeviceAccessTests` is opt-in: it runs the whole
sign-in against a throwaway bb 0.52.0 that requires sign-in (its doc comment has the recipe:
`bb-app@0.52.0` from npm under `mktemp -d`, its own ports, `BBCONNECTKIT_LIVE_ORIGIN` and
`BBCONNECTKIT_LIVE_CODE_FILE`). Never point it at a bb you use.

## Licence

MIT (`LICENSE`).
