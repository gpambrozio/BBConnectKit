# Device sign-in to a direct host

Sign a device in to a bb you reach by its own address, with a credential bound
to a key that never leaves the device.

## Overview

bb 0.52.0 added *device sign-in* for servers reached directly rather than
through bb Connect. A device redeems a one-time pairing code for a *device
credential*. The credential is bound to a P-256 key the device made: every
request carries a short-lived access token and a fresh DPoP proof
([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) signed with that key, so
a token copied off the wire is useless without the key. bb lists each
signed-in device on its Devices page, where it can be revoked.

BBConnectKit does what bb's own phone app does with those routes
(`/api/v1/access/*`). ``DeviceAccess`` is the sign-in, ``DeviceAccessStore``
keeps it, and ``DeviceAccessClient`` uses and renews it.

### Spell the server's origin

Every call takes the server as an *origin*: `scheme://host[:port]`,
lowercased, nothing after it. ``DeviceAccess/origin(of:)`` makes one from
whatever URL the person typed:

```swift
guard let url = URL(string: typed), let origin = DeviceAccess.origin(of: url) else {
    show("Enter the server's address, such as http://studio.local:38886")
    return
}
```

The origin is the sign-in's identity: it keys the stored item, and every
request the sign-in makes goes there and nowhere else.

### Ask what the server offers

```swift
switch try await DeviceAccessClient.probe(origin: origin) {
case .noDeviceSignIn:
    // bb 0.51 or older: no device sign-in. Its page handles its own sign-in.
    break
case .session(let session) where session.needsSignIn:
    askForCode()
case .session:
    // The server does not require sign-in: anyone who reaches it is in.
    break
}
```

### Redeem a pairing code

The person makes a code on the server — `bb access pair` prints one, and bb's
Devices page shows one. It lasts 10 minutes and works once.

```swift
let access = try await DeviceAccessClient.redeem(
    code: typedCode,
    origin: origin,
    label: DeviceAccess.label(deviceName: deviceName, appName: "MyApp")
)
```

``DeviceAccessClient/redeem(code:origin:label:http:makeKey:now:)`` reads the
server's `/health` first, so something that is not bb is found out before the
code is spent; makes the device key (in the Secure Enclave where the device
has one, see ``DeviceKeys``); and posts the code with a proof from that key.
The `label` is what bb's Devices list shows.

A wrong, expired or used code is ``DeviceAccessError/invalidCode``; after ten
wrong codes in five minutes bb answers ``DeviceAccessError/rateLimited``.

### Check it, then keep it

Redeeming stores nothing. Make a client, confirm bb takes the sign-in, then
save it:

```swift
let store = KeychainDeviceAccessStore(service: "com.example.myapp.devices")
let client = try DeviceAccessClient(access: access, store: store)

guard try await client.session().isSignedIn(as: access.credentialId) else {
    show("The server did not accept the new sign-in.")
    return
}
try store.save(access)
```

Keep **one client per origin** and share it with everything that uses that
sign-in. The client renews the access token (single-flight, however many
callers ask at once) and writes each renewed sign-in to the store. At the next
launch, make the client from the stored sign-in:

```swift
if let access = try store.load(origin: origin) {
    let client = try DeviceAccessClient(access: access, store: store)
}
```

### Make requests as the device

```swift
let (data, response) = try await client.send(path: "/api/v1/threads")
guard response.statusCode == 200 else { … }

let body = try JSONEncoder().encode(newThread)
let (created, _) = try await client.send("POST", path: "/api/v1/threads", body: body)
```

``DeviceAccessClient/send(_:path:queryItems:body:contentType:)`` adds the
access token and a fresh proof, renews the token first when it is about to
expire, and retries once where bb's own app does. Any other answer comes back
as it is, whatever its status.

### Load bb's page in a web view

A web view cannot sign its own requests, so bb mints the device a one-hour
*browser session* cookie instead:

```swift
let session = try await client.mintBrowserSession()
if let cookie = session.cookie(for: access.origin) {
    await webView.configuration.websiteDataStore.httpCookieStore.setCookie(cookie)
}
webView.load(URLRequest(url: URL(string: access.origin)!))
```

The session is a child of the device's credential: revoking the device
revokes it. It is never extended; mint the next one before it expires
(<doc:SessionLifecycleAndRenewal>).

If the person had already signed in on bb's own page inside your web view,
that older session stays listed on bb's Devices page.
``DeviceAccessClient/signOutBrowserSession(cookieName:value:origin:keeping:http:)``
signs it out, and leaves it alone when it turns out to be the device's own.

### Handle the errors that need an action

``DeviceAccessError`` maps bb's error codes as bb's own app does. Three
properties and cases cover what an app has to act on:

- ``DeviceAccessError/isSignedOut`` — bb no longer accepts the credential
  (revoked, or 30 days without a renewal). Remove the stored sign-in and ask
  for a new code; retrying cannot help. The client refuses every later call.
- ``DeviceAccessError/isTransient`` — no answer, or a server error. Keep what
  is on screen and try again later.
- ``DeviceAccessError/keyRefused`` — bb refused the device's proofs twice.
  Almost always the device's clock: a proof must be within five minutes of
  the server's time.

### Sign out

```swift
_ = try? await client.signOut()      // best effort: tell bb
try store.delete(origin: access.origin)
```

``DeviceAccessClient/signOut()`` asks bb to revoke the credential, its browser
sessions and its open sockets, and then ends the client whatever bb answered.
To drop a sign-in without telling bb, call ``DeviceAccessClient/forget()``
before deleting the stored item: it stops a renewal that is still out from
writing the sign-in back.

### What is not covered

- **Realtime sockets.** bb's own app opens its WebSocket with a ticket from
  `/api/v1/access/websocket-tickets`; the kit does not wrap that route. An
  app that loads bb's page in a web view does not need it: the page opens its
  own socket with the browser session.
- **Servers older than 0.52.0.** They have no access routes:
  ``AccessProbe/noDeviceSignIn``, ``DeviceAccessError/notSupported``.
