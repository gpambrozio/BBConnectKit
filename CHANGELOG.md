# Changelog

What changed in each release of BBConnectKit. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions are `X.Y.Z` tags; while the kit
is pre-1.0 a minor version can change API, and an entry says so under **Changed** or **Removed**
with what to do about it.

## Unreleased

Planned as 0.3.0. **One breaking change for every adopter:** `DeviceAccess.label(deviceName:)` is
removed (see Removed). Two more changes need an edit in some code: a custom `PairingStore` with
its own non-public `load(handle:)`, and a `catch` that casts to `ConnectPairingError`; see
[Upgrading from 0.2.0](#upgrading-from-020). Everything else is source compatible with 0.2.0.

On the wire, the kit's own requests to getbb.app and to bb are what 0.2.0 sent. The request
builders that are new in this release encode a literal `+` in a query as `%2B`, and the relay's
session cookie built for a web view says `SameSite=Lax`, as the relay's own does.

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
  A `catch` after them no longer needs a cast, and one that still casts can warn (see
  [Upgrading from 0.2.0](#upgrading-from-020)).
- **A transport failure is named by its kind, not by its own text.** Where no answer arrives, the
  detail in `ConnectPairingError.unreachable`, `ConnectSessionError.failed`,
  `ConnectHealthFinding.unreachable` and `DeviceAccessError.unreachable` is now a sentence the kit
  writes from the failure's error domain and code (for example "The request timed out."), or
  from its type's name. Before, it was the failure's own description with known secrets
  scrubbed out, which could still carry whatever else a transport quoted from the request.
- **A store's failure is named, not quoted.** When a renewed device sign-in is not kept,
  `DeviceAccessError.storage` and `DeviceAccessClient.storageProblem` carry
  `KeychainDeviceAccessStoreError`'s message as before, and name any other store's error by its
  type (or a system error domain) and code: "the store failed (SQLiteError, code 19)." Before,
  they carried that error's own text, and a store is handed the sign-in it fails to save.
- **`DeviceAccessClient.renew()` returns nothing to a client that was ended.** After `forget()`
  or `signOut()` it throws `signedOut`, also for a renewal that had already succeeded and been
  stored when the client was ended, and for every caller sharing that renewal. Before, a renewal
  that finished just ahead of `forget()` could still hand its sign-in to a caller.
- `ConnectPairingError.foreignApex` carries the refused apex as its scheme, host and port alone,
  or `another service` when it is not an http or https URL with a plain host name, instead of
  the scanned payload's text.
- `URLSessionHTTPClient.defaultConfiguration()` has no URL cache at all (`urlCache` is nil).
  Before, cached answers were never read but could still be kept in memory.
- `MessageError` refines `LocalizedError`, so `localizedDescription` on any of the kit's errors is
  its `message` instead of Foundation's generic sentence.
- A `URLSessionHTTPClient` now invalidates its `URLSession` when it is released. Calls that used to
  make a client per request share `URLSessionHTTPClient.shared`.

### Removed

- **Breaking:** `DeviceAccess.label(deviceName:)`, which named bb shell whatever app called it.
  Migration: call `DeviceAccess.label(deviceName: name, appName: "<your app's name>")`; with
  `appName: "bb shell"` it returns exactly what the old function did.

### Upgrading from 0.2.0

- **`DeviceAccess.label(deviceName:)` is gone.** Call `label(deviceName:appName:)`, as above.
- **A `PairingStore` of your own with its own `load(handle:)`.** `load(handle:)` is now a
  requirement of the protocol, so a method with that name in a conforming type is taken as its
  implementation and must be at least as visible as the type. A `public` store that declared it
  without `public` fails with "method 'load(handle:)' must be declared public because it matches
  a requirement in public protocol 'PairingStore'". Fix: mark it `public`, and give it the
  protocol's shape, `func load(handle: String) throws -> Pairing?`. A store that never declared
  one needs nothing: the default still searches `loadAll()`.
- **A `catch` that casts to `ConnectPairingError`.** In a `do` whose only throwing calls are
  `ConnectPairing.parseInput` or `ConnectPairing.redeem`, `catch let error as ConnectPairingError`
  now warns "'as' test is always true", and a build with warnings as errors fails. Fix: write a
  plain `catch`; `error` in it is already a `ConnectPairingError`. A `do` that also calls
  something else that throws is unaffected.
- **Code that compares a failure's detail.** The detail of an `unreachable` or `failed` error is
  now the kit's own sentence (see Changed), `foreignApex` carries a sanitized apex, and
  `storage` names a custom store's error by type and code. Tests that compared any of them with
  a transport error's text, a payload's text or a store error's text need the new values.
- **A custom `DeviceAccessStore` whose error text you showed.** `storageProblem` no longer
  repeats it, and your own code should not either: a database's or a coder's error can quote
  the sign-in it rejected, token and key. Have the store throw an error that names the
  operation that failed and carries a code (an enum with one case per failure, or a
  `CustomNSError` with an `errorCode`), and log and show that name and code. The code is what
  `storageProblem` shows next to the error's type.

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
