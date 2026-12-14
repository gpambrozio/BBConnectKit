# Changelog

What changed in each release of BBConnectKit. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions are `X.Y.Z` tags; while the kit
is pre-1.0 a minor version can change API, and an entry says so under **Changed** or **Removed**
with what to do about it.

## Unreleased

Planned as 0.3.0. **One breaking change:** `DeviceAccess.label(deviceName:)` is removed (see
Removed). Everything else is source compatible with 0.2.0, and nothing the kit sends or accepts on
the wire changed.

### Added

- **Signed requests for device sign-in.** `DeviceAccessClient.send(_:path:queryItems:body:contentType:)`
  sends a request to the signed-in bb with the access token and a fresh DPoP proof, renewing and
  retrying as bb's own app does. It takes a path, not a URL, so the token cannot be sent to
  another origin.
- **Relay requests for bb Connect.** `Pairing.relayRequest(path:method:queryItems:)` builds a
  request to the pairing's own server with the machine credential and cookies off;
  `Pairing.relayHeaders` and `Pairing.credentialHeader` are there for callers that build their own.
- **Cookies for web views.** `ConnectSession.Minted.cookie(mintedAt:)`, `cookieHeader` and
  `expiry(mintedAt:)`, so an app no longer assembles the relay's session cookie by hand.
- **A default transport.** `URLSessionHTTPClient.shared`, and `http:` now defaults to it in
  `ConnectPairing.redeem(code:deviceName:http:)`, `ConnectSession.mint`, `ConnectSession.dialHeaders`
  and `ConnectHealth.probe`, as it already did for device sign-in.
- **`DeviceAccess.label(deviceName:appName:)`**, which names your app in bb's Devices list. It
  replaces `label(deviceName:)` (see Removed).
- **`AccessSession.needsSignIn`**: whether a probed server wants a pairing code from this caller.
- **`PairingStore.load(handle:)`** is a protocol requirement with a default, so a store can read
  one pairing without reading them all. `KeychainPairingStore` does.
- **`Redaction`**: `placeholder` and `scrub(_:from:)`, the scrubbing the kit applies to transport
  failures, for the text your own app logs.
- **`KeychainOperation`**, shared by both Keychain stores' errors.
  `KeychainPairingStoreError.Operation` is now an alias of it.
- **Documentation.** A DocC catalog with articles on getting started, both flows, session
  lifecycle and renewal, the security model, and testing, plus documentation for every public
  symbol.
- **An example.** `Examples/` has `bbconnect-demo`, a runnable walkthrough of both flows against
  stand-ins on loopback.
- **Continuous integration** on GitHub Actions: tests on macOS and the iOS simulator, the
  documentation build, and the example.

### Changed

- `ConnectPairing.parseInput` and both `redeem` functions declare `throws(ConnectPairingError)`.
  Existing `catch` clauses keep working; a `catch` after them no longer needs a cast.
- `MessageError` refines `LocalizedError`, so `localizedDescription` on any of the kit's errors is
  its `message` instead of Foundation's generic sentence.
- A `URLSessionHTTPClient` now invalidates its `URLSession` when it is released. Calls that used to
  make a client per request share `URLSessionHTTPClient.shared`.

### Removed

- **Breaking:** `DeviceAccess.label(deviceName:)`, which named bb shell whatever app called it.
  Migration: call `DeviceAccess.label(deviceName: name, appName: "<your app's name>")`; with
  `appName: "bb shell"` it returns exactly what the old function did.

## 0.2.0 (2026-12-13)

From bb Icon's adoption. The public API is a superset of 0.1.0's.

### Added

- `ConnectPairing.redeem(code:deviceName:http:)` sends the device's name, trimmed and cut to 128
  UTF-16 units, and still never a `kind`. `redeem(code:http:)` is unchanged.
- `PairingStore.handles()` lists every stored item's handle from attributes alone, without reading
  a secret. Other conformers get a default built on `loadAll()`.
- `KeychainMigrationConflict`, thrown by `migrateSingleAccountItem` (see Changed).
- `ConnectHealth.credentialHeader`, `Pairing.redacted` and `Pairing.isHeaderToken` are public.
- `HostedChecks/KeychainMigration/run.sh` checks the migration inside an iOS app that has access
  groups.

### Changed

- `KeychainPairingStore.migrateSingleAccountItem` moves only a single old item, and only from the
  store's own access group. In every other case (`reason` `.otherGroup` or `.several`) it throws
  `KeychainMigrationConflict` and leaves every old item in place.
- Citations point at bb 0.52.0.

### Fixed

- A transport failure's text no longer carries the unspent machine code.
- Migration reads and deletes old items only through their persistent reference.
- Migration keeps an item already in place for a server named `pairing`, and an unreadable one in
  the store's own service.
- A second migration run finds nothing left to do.

### Upgrading from 0.1.0 (bb shell)

0.1.0 moved bb shell's spike item (service `com.gpambrozio.bbshell.connect`, account `pairing`)
into the shared group from whatever group it was in. From 0.2.0 on, the kit moves it only from the
shared group, and throws `KeychainMigrationConflict` otherwise, leaving it in place. The spike
(2026-12-01) wrote its item with no access group and had no Keychain-sharing entitlement, so on a
device that still holds it, it is in the app-ID group, not `<team>.com.gpambrozio.bbshell.shared`
(added 2026-12-02). Such a device is one that installed the spike, paired, and never ran a build
from 2026-12-02 on, or whose earlier migration did not finish; a device whose migration ran under
0.1.0 has nothing left to move. On it, bb shell's launch catches the error into its launch alert,
and because neither re-pairing nor Forget touches the old service, the alert would come back at
every cold launch. Before bb shell moves its pin off 0.1.0, it should:

- catch `KeychainMigrationConflict` on its own, apart from other Keychain failures (which it
  should keep retrying), and keep loading its current pairings either way;
- add a hosted test that seeds the old item explicitly in the app-ID group (its fixture today
  inserts with no group, which under today's entitlements lands in the shared group and only
  exercises the move);
- explain it once, with the acknowledgement persisted, and offer to pair again; or, to keep the
  old pairing, move that one known item itself: read it from the app-ID group by its persistent
  reference, check the shared group has nothing for that handle, save, read the saved item back,
  and then delete only the original reference.

## 0.1.0 (2026-12-12)

First release: bb Connect pairing (machine-code redemption), relay desktop sessions and health
probes, Keychain storage of pairings, and bb 0.52.0 device sign-in for directly reached servers
(DPoP-bound device credentials). iOS 17+ and macOS 14+, no dependencies. MIT.

How it differs from the copy bb Icon had before the kit was split out: several pairings instead of
one; an optional access group (which uses the data protection keychain); `ConnectSession.mint` is
public and returns `expiresAt`; `parseInput` also reads links; messages name no app ("this
device", "this app"), so an app whose own wording is fixed words those cases itself.
