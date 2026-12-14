# Session lifecycle and renewal

What expires, when, and what your app has to do to stay signed in.

## Overview

Nothing BBConnectKit hands you lasts forever except a ``Pairing``. This
article lists each credential's lifetime and who renews it.

| Credential | Lifetime | Renewed by |
| --- | --- | --- |
| ``Pairing`` (machine credential) | Until revoked at getbb.app/dashboard | Nothing to renew |
| Desktop session (``ConnectSession/Minted``) | 7 days from current relays, 1 hour from older ones | Your app: mint another |
| Device credential (``DeviceAccess``) | 30 days after its last renewal | The client, when asked |
| Access token (``DeviceAccess/accessToken``) | 1 hour | The client, by itself |
| Browser session (``DeviceBrowserSession``) | 1 hour, never extended | Your app: mint another |

### bb Connect: the desktop session

A desktop session is needed for a WebSocket upgrade and for a web view; plain
HTTP requests through the relay carry the machine credential and need none.

**A WebSocket** mints a session for every dial with
``ConnectSession/dialHeaders(pairing:http:)``, so there is nothing to renew:
when the socket drops, dial again and a fresh session comes with it.

**A web view** keeps one session and replaces it shortly before it expires,
as bb's own apps do. The web view must have a data store that belongs to this
pairing alone (<doc:PairingWithBBConnect>): every pairing's cookie has the
same name, and in a shared store each renewal would overwrite another
pairing's session.

```swift
func keepSession(for pairing: Pairing, in webView: WKWebView) async throws {
    while !Task.isCancelled {
        let mintedAt = Date()
        let minted = try await ConnectSession.mint(pairing: pairing)
        // Cancelled while the mint was out: install nothing.
        try Task.checkCancellation()
        if let cookie = minted.cookie(mintedAt: mintedAt) {
            await webView.configuration.websiteDataStore.httpCookieStore.setCookie(cookie)
        }
        // Renew five minutes early, and never spin on a short expiry.
        let wait = max(30, minted.expiry(mintedAt: mintedAt).timeIntervalSinceNow - 5 * 60)
        try await Task.sleep(for: .seconds(wait))
    }
}
```

Keep the `Task` that runs this for each pairing. When the pairing is
forgotten or replaced, cancel it and wait for it to end *before* clearing
the web view's data (<doc:PairingWithBBConnect#Forget-a-pairing>): the task
holds the pairing and the web view, and a mint it still has out would
otherwise install a session in a store that was just emptied.

``ConnectSession/Minted/expiry(mintedAt:)`` is the relay's `expiresAt`, or
``ConnectSession/fallbackLifetime`` (one hour, the shortest any relay has
minted) after `mintedAt` when the answer named none. Keep sessions in memory:
they are cheap to mint and there is no reason to store one.

A mint fails in two ways (``ConnectSessionError``):

- ``ConnectSessionError/revoked(handle:)`` — the relay no longer accepts the
  pairing. No retry helps; offer to pair again or forget the server.
- ``ConnectSessionError/failed(_:)`` — anything else. Back off and try again;
  ``ConnectHealth/probe(pairing:http:)`` says whether the server is offline
  or getbb.app is unreachable.

### Device sign-in: the access token

A ``DeviceAccessClient`` renews its access token by itself. Before each
request it checks the token and renews one with less than
``DeviceAccess/accessTokenMargin`` (60 seconds) left; if bb answers
`access_token_expired` anyway, it renews and retries the request once.

Renewals are **single-flight**: callers that arrive while one is running get
its result, from one request. That only holds within one client, which is why
an app keeps one client per origin.

Each renewed sign-in is written to the ``DeviceAccessStore`` the client was
made with, before the renewal returns. If the store refuses, the renewal
still counts: the request it was for goes ahead with the new token, and
``DeviceAccessClient/storageProblem`` says what was not kept until a later
renewal is stored. The older stored token still renews, since bb renews from
an expired token as long as the credential is live and the proof comes from
the same key.

### Device sign-in: the credential's 30 days

bb forgets a device credential 30 days after its last renewal
(``DeviceAccess/sessionExpiresAt``). A server the person opens every day is
renewed as a side effect of use. One they have not opened in a month is not,
unless the app renews it: call
``DeviceAccessClient/renewIfIdle(interval:)`` for every signed-in server when
the app comes to the front.

```swift
// On scenePhase == .active, or applicationDidBecomeActive:
for client in clients {
    do {
        try await client.renewIfIdle()   // at most once a day per sign-in
    } catch let error where error.isSignedOut {
        await forgetServer(client)       // remove the stored sign-in, ask for a code
    } catch {
        continue                         // unreachable right now: try next time
    }
}
```

### Device sign-in: the browser session

A browser session lasts one hour from
``DeviceAccessClient/mintBrowserSession()`` and is never extended. A web view
that stays open needs the next one installed before
``DeviceBrowserSession/expiresAt``:

```swift
func keepBrowserSession(_ client: DeviceAccessClient, origin: String, in webView: WKWebView) async throws {
    while !Task.isCancelled {
        let session = try await client.mintBrowserSession()
        if let cookie = session.cookie(for: origin) {
            await webView.configuration.websiteDataStore.httpCookieStore.setCookie(cookie)
        }
        let wait = max(30, session.expiresAt.timeIntervalSinceNow - 5 * 60)
        try await Task.sleep(for: .seconds(wait))
    }
}
```

### When a sign-in ends

A device sign-in ends in one of three ways, and after each the client makes
no more requests (``DeviceAccessClient/isActive`` is false):

- **bb ends it.** Any call that bb answers `unauthenticated` throws
  ``DeviceAccessError/signedOut`` and sets
  ``DeviceAccessClient/isSignedOut``. The credential was revoked on bb's
  Devices page, or went 30 days without a renewal.
- **The app signs out.** ``DeviceAccessClient/signOut()`` tells bb, then ends
  the client whether or not bb could be told.
- **The app forgets it.** ``DeviceAccessClient/forget()`` ends the client
  without a request.

The client never deletes the stored sign-in; the app does, after one of the
above. Ending the client *first* matters: a renewal still out when the item
is deleted is dropped when it comes back, instead of writing the forgotten
sign-in back to the store — or over a newer sign-in to the same origin.

```swift
await client.forget()
try store.delete(origin: origin)
```

If a web view was open on that sign-in, also cancel the task that renews its
browser session and wait for it to end, then remove the web view's data. A
client that is forgotten mints nothing more and drops a mint that comes back
late, so no new cookie is installed, but the last one stays in the web
view's store until it is removed or its hour is up; ``DeviceAccessClient/signOut()``
has bb revoke it at once.

### Clocks

A DPoP proof carries the device's time, and bb accepts one within five
minutes of its own. A device whose clock is further off cannot sign in or
renew: ``DeviceAccessError/keyRefused``, whose message says to check the
clock.
