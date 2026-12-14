# Pairing with bb Connect

Redeem a machine code for a pairing, keep it in the Keychain, and reach the
paired bb through the relay.

## Overview

bb Connect is bb's relay: a bb signed in to a bb Connect account is reachable at
`https://<handle>.getbb.app`, and each device that may reach it holds a
*pairing* — a machine id and a machine credential that the relay checks on
every request. BBConnectKit does what bb's own mobile app does to get and use
one.

### Get a machine code into the app

The person makes a machine code on the computer that runs bb: bb shows one as
text and as a QR code, and `bb connect machine-code` prints one. A code lasts
10 minutes and works once.

Whatever they paste or scan, hand it to ``ConnectPairing/parseInput(_:)``. It
takes a bare code, the JSON payload bb's QR code carries, or a link with a
`code` query item, and refuses a payload that names any apex but getbb.app, so
a code is never sent anywhere else:

```swift
let code: String
do {
    code = try ConnectPairing.parseInput(pastedOrScanned)
} catch {
    show(error.message)   // "That has no machine code in it."
    return
}
```

Nothing is sent by parsing.

### Redeem it

```swift
let pairing = try await ConnectPairing.redeem(code: code, deviceName: deviceName)
```

``ConnectPairing/redeem(code:deviceName:http:)`` posts the code to getbb.app
and returns a ``Pairing``:

- ``Pairing/handle`` — the server's name under getbb.app, to show the person
  and to key the stored item.
- ``Pairing/serverURL`` — `https://<handle>.getbb.app`.
- ``Pairing/machineId`` — this device's id in the getbb.app dashboard.
- ``Pairing/credential`` — the machine credential. A password: see
  <doc:SecurityModelAndStorage>.

Pass a `deviceName`. It is what the dashboard at getbb.app lists the device
as, and without one the row has nothing to tell it apart.

The redeem can fail in ways worth telling apart
(``ConnectPairingError``): the code ``ConnectPairingError/expired`` or was
``ConnectPairingError/alreadyUsed``, the account has no free slot
(``ConnectPairingError/machineLimit``), or getbb.app was
``ConnectPairingError/unreachable(_:)``.

Two outcomes leave it unknown whether the code was spent:

- ``ConnectPairingError/unreachable(_:)`` when no answer arrived. The request
  may never have left the device, in which case the same code still works.
  Or getbb.app may have received it and spent the code, and only the answer
  was lost, with the credential in it.
- ``ConnectPairingError/unreadableAnswer``: getbb.app answered a success your
  app could not read.

Trying the same code again tells you less than it seems to:

- **It pairs.** Your app is paired, by this try. That says nothing about the
  first one, which may never have arrived, or arrived and failed before the
  code was spent. Either way it left no device behind, since a device is
  only added once the code is spent, and there is nothing to clean up.
- **``ConnectPairingError/alreadyUsed``.** The code has been spent, and that
  is all it means. It does not say who spent it: the first try, or anyone
  else who had the code. Nor does it say that a device was paired:
  getbb.app spends a code before it adds the device, so a spent code can
  have no device behind it.

When the app ends up without a pairing (the retry was refused, or there was
none), the dashboard is what settles it, and the person needs a new code to
pair. Ask them to look at getbb.app/dashboard for a stray device: one with
the name you passed as `deviceName`, added at the time of the failed try,
that is not a device they use. Your app never got that device's credential.
It is harmless, but it takes a machine slot until they remove it there. If
they cannot tell such a device apart from the ones they use, they should
leave the list alone: removing a device that is in use revokes it. The
message of ``ConnectPairingError/unreadableAnswer`` says to check the
dashboard; in the other cases, say it yourself.

### Keep it

```swift
let store = KeychainPairingStore(service: "com.example.myapp.pairings")
try store.save(pairing)

// At launch:
let stored = try store.loadAll()
for pairing in stored.pairings { … }
for handle in stored.unreadableHandles { … }   // offer to forget these
```

A ``KeychainPairingStore`` keeps one item per handle, so an app can be paired
with several bbs. ``StoredPairings/unreadableHandles`` names items that no
longer read as a pairing for their handle; they never hide the readable ones.
To share pairings between an app and its extensions, pass an `accessGroup`.

### Make requests through the relay

The relay takes the credential in the `x-bb-connect-machine` header on every
HTTP request to the paired server.
``Pairing/relayRequest(path:method:queryItems:)`` builds such a request:

```swift
guard let request = pairing.relayRequest(path: "/api/v1/threads") else { return }
let (data, response) = try await URLSessionHTTPClient.shared.send(request)
```

Send it with ``URLSessionHTTPClient`` or another ``HTTPClient`` that never
follows redirects: the request carries the credential, and a followed redirect
would carry it to whatever host the `Location` names. For a request you build
yourself, ``Pairing/relayHeaders`` is the header to add.

### Open a WebSocket or a web view

The relay refuses the machine header on a WebSocket upgrade. It wants a
*desktop session* cookie instead, minted with the credential:

```swift
// A WebSocket: mint for each dial.
var upgrade = URLRequest(url: socketURL)   // wss://<handle>.getbb.app/ws
for (name, value) in try await ConnectSession.dialHeaders(pairing: pairing) {
    upgrade.setValue(value, forHTTPHeaderField: name)
}

// A web view: a data store for this pairing alone, then mint, install the
// cookie and load the page.
let configuration = WKWebViewConfiguration()
configuration.websiteDataStore = dataStore(for: pairing)   // see below
let webView = WKWebView(frame: .zero, configuration: configuration)

let minted = try await ConnectSession.mint(pairing: pairing)
if let cookie = minted.cookie() {
    await configuration.websiteDataStore.httpCookieStore.setCookie(cookie)
}
webView.load(URLRequest(url: pairing.serverURL))
```

A session expires; <doc:SessionLifecycleAndRenewal> says when to mint the next
one.

### Give each pairing its own cookie store

Every desktop session cookie has the same name
(``ConnectSession/cookieName``), the same domain
(``ConnectSession/cookieDomain``, shared by every server under getbb.app) and
the same path. A cookie store holds one cookie with that name, so two
pairings must never share a store: installing the second pairing's cookie
replaces the first's, and the first web view then sends the other pairing's
session. If the two pairings belong to different bb Connect accounts, the
first view loses its server; either way a view is acting with a session that
is not its own.

WebKit's default data store is shared by every web view that does not ask for
another, so do not use it for more than one pairing. Choose the pairing's
store before you make its web view, and use that store for that pairing only:

```swift
/// One website data store per pairing, for as long as the pairing lasts.
@MainActor
final class PairingDataStores {
    private var stores: [String: WKWebsiteDataStore] = [:]

    func dataStore(for pairing: Pairing) -> WKWebsiteDataStore {
        if let store = stores[pairing.handle] { return store }
        // In memory only: nothing of the session outlives the app.
        let store = WKWebsiteDataStore.nonPersistent()
        stores[pairing.handle] = store
        return store
    }

    /// Retires a pairing's store. Call it when the pairing is forgotten,
    /// and before a new pairing for the same handle gets a web view.
    func removeDataStore(forHandle handle: String) async {
        guard let store = stores.removeValue(forKey: handle) else { return }
        await store.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast)
    }
}
```

A store belongs to one pairing, not to one handle. When a pairing is
forgotten, or replaced by a new pairing with the same handle (the person
paired again after a revocation, or another account now has that name),
close its web view and call `removeDataStore(forHandle:)` before the new
pairing gets a view. A store left in the registry would hand the new pairing
the old one's session cookie and whatever bb's page kept in local storage.
<doc:PairingWithBBConnect#Forget-a-pairing> shows the order.

To keep bb's page state between launches, use
`WKWebsiteDataStore(forIdentifier:)` with a `UUID` you save for each pairing,
and remove that store (`WKWebsiteDataStore.remove(forIdentifier:)`) when the
pairing is forgotten or replaced; a new pairing gets a new `UUID`. A
WebSocket dialed with ``ConnectSession/dialHeaders(pairing:http:)`` carries
its cookie as a header and uses no store.

### Say why a server cannot be reached

When a request or a socket to a paired server fails, the raw failure rarely
says why. ``ConnectHealth/probe(pairing:http:)`` asks the relay:

```swift
switch await ConnectHealth.probe(pairing: pairing) {
case .live:        break   // the server is up: show the original failure
case .offline:     break   // bb is closed or its computer is asleep
case .revoked:     break   // the pairing was removed: pair again, or forget it
case .unreachable: break   // getbb.app itself did not answer
case .unreadable:  break   // an answer the kit cannot read
}
```

``ConnectHealthFinding/message(handle:)`` has a sentence for each.

### Forget a pairing

```swift
try store.delete(handle: pairing.handle)

// Stop renewing the pairing's session, and wait until that task has ended.
// `sessionRenewal` is the Task running `keepSession(for:in:)` for it.
sessionRenewal.cancel()
_ = await sessionRenewal.result

// Only then: the pairing's web view goes, and the website data it kept.
webView.removeFromSuperview()
await dataStores.removeDataStore(forHandle: pairing.handle)
```

Deleting the stored item makes the app forget the server. The order of the
rest matters. A task that keeps the web view's session fresh
(<doc:SessionLifecycleAndRenewal>) holds the pairing and the web view, and a
mint it has out when the pairing is forgotten would otherwise come back and
install a new session cookie in the store you just cleared. So cancel that
task and wait for it to end, and clear the data after. Retiring the web view
and its data store (`dataStores` is the `PairingDataStores` above) then
removes the session cookie and bb's page state, so a later pairing with the
same handle starts clean. Do the same before you save a new pairing over an
old one with the same handle.

Forgetting does not remove the device from the bb Connect account: the
person does that at getbb.app/dashboard, which also revokes the credential.

### Moving from one pairing to several

An app that used to keep a single pairing under a fixed Keychain account can
move it into a ``KeychainPairingStore`` once, at launch, with
``KeychainPairingStore/migrateSingleAccountItem(service:account:)``. It moves
one item within the store's access group and throws a
``KeychainMigrationConflict``, touching nothing, when it would have to guess.
