# Security model and storage

What BBConnectKit treats as a secret, how it keeps each one from leaking, and
what is left to your app.

## Overview

A bb server runs commands on someone's computer. Whatever lets a device reach
one is a password, and the kit is written so that mishandling one takes
effort.

### What is a secret

| Secret | Held by | Why it matters |
| --- | --- | --- |
| Machine credential | ``Pairing/credential`` | The relay accepts it for a paired server until it is revoked |
| Desktop session | ``ConnectSession/Minted/value`` | Stands for the machine credential for up to 7 days |
| Device key | ``DeviceAccess/key`` | Signs every proof; whoever has it and a token is the device |
| Access token | ``DeviceAccess/accessToken`` | Presented with each request and each renewal |
| Browser session | ``DeviceBrowserSession/value`` | A bearer cookie for bb's page, for one hour |
| Codes | What the person typed | A machine code or pairing code is a credential until it is spent |

Ids are not secrets: a pairing's handle and machine id, a sign-in's origin,
server id, credential id and label.

### Secrets do not print

Every type that holds a secret conforms to `CustomStringConvertible`,
`CustomDebugStringConvertible` and `CustomReflectable`, and shows
``Redaction/placeholder`` in the secret's place. `print`, string
interpolation, `dump`, the debugger's summary, and a failed test expectation
all show `<redacted>`:

```swift
print(pairing)
// Pairing(serverURL: https://studio.getbb.app, handle: studio, machineId: m_123, credential: <redacted>)
```

Reading the property itself (`pairing.credential`) still gives the value.
Never pass that to a logger, an analytics event or an error message. In a
test, never compare a secret inside `#expect`: a failed expectation prints
the values it compared, also when they were read into locals first. Compare
outside the macro and expect the Boolean (<doc:TestingYourIntegration>).

### Error messages carry no secrets

Every error the kit's own operations throw (pairing, sessions, health,
device sign-in, the Keychain stores) is a ``MessageError``. A message is
built from a status code, one of bb's error codes, or a field's name; never
from a server's answer, which on success holds the very credential being
fetched.

Two kinds of error are not the kit's, and it promises nothing about their
text. A request you send yourself through an ``HTTPClient``, such as one
from ``Pairing/relayRequest(path:method:queryItems:)``, throws whatever the
transport throws: a `URLError` from ``URLSessionHTTPClient``, which a
`catch` for ``MessageError`` alone does not catch. And a ``PairingStore`` or
``DeviceAccessStore`` of your own throws your own errors.

``errorText(_:)`` gives a sentence for any of them, in that error's own
words, and that is the catch: use it only where you trust those words. The
system's URL loading errors do not quote the request. An error from code
that was handed a secret can: a transport of your own was given the request,
and a store was given the pairing or the sign-in, so a database's or a
coder's error can contain the row it rejected, which holds the token and,
for a software key, the private key. Do not log or show the text of such an
error, where it is thrown or anywhere else. Give it a name and a code you
choose, as the kit's own stores do (``KeychainDeviceAccessStoreError`` says
which operation failed and the `OSStatus`), and log and show those.

When a renewed device sign-in is not kept, the store's error is named and
not quoted: ``KeychainDeviceAccessStoreError`` keeps its message, which
names an `OSStatus`, and any other store's error appears in
``DeviceAccessError/storage(_:)`` and
``DeviceAccessClient/storageProblem`` as its type and code only. The store
was handed the sign-in to save, and a database's or a coder's error can
quote what it was given.

A request that gets no answer is described by the kind of failure alone: a
sentence the kit writes from the failure's error domain and code ("The
request timed out."), or from its type's name. The failure's own text is
never used, because a transport may quote the request in it, and a request
carries more than the kit could scrub out: a token and a proof, but also
whatever your app put in the path, the query and the body.

A machine-code payload is not trusted either: when one names another apex,
the error names that apex by scheme and host only
(``ConnectPairingError/foreignApex(_:)``).

``Redaction`` is for your app's own messages, where text you did not write
has to be shown. It replaces exact occurrences of the secrets you give it,
so prefer, as the kit does, not to show such text at all.

### Credentials go to one place only

- **bb Connect.** The apex is fixed at getbb.app (``ConnectPairing/apex``). A
  pasted payload naming another apex is refused before anything is sent, and
  a redeemed pairing whose server is not exactly `https://<label>.getbb.app`
  is refused. A ``Pairing`` cannot be built or decoded with any other server,
  so a machine credential cannot be aimed elsewhere by editing a stored item.
- **Device sign-in.** A ``DeviceAccess`` names one origin, and every request
  its client makes is built on that origin. A path given to
  ``DeviceAccessClient/send(_:path:queryItems:body:contentType:)`` cannot
  move a request off it.
- **Stored items are not trusted.** An item is decoded through the same
  validation as a new value and must name the handle or origin it is stored
  under. One that does not is reported as unreadable and never used.

### The transport keeps nothing and follows nothing

``URLSessionHTTPClient`` uses an ephemeral session with no cache, in memory
or on disk, no cookie store, and no cookies sent. It never follows a redirect. A followed redirect
re-sends the request's headers — the machine credential, or a token and its
proof — to whatever host the `Location` names, so a 3xx is handed back as the
answer, and every caller in the kit treats it as a refusal.

If you supply your own ``HTTPClient``, it must do the same.

### Device keys and proofs

Device sign-in binds the credential to a P-256 key the device makes at
sign-in (``DeviceKeys/make(secureEnclave:)``):

- Where the device has a Secure Enclave, the key is made there
  (``SecureEnclaveDeviceKey``). Its private half cannot be exported; what the
  Keychain item holds is a blob only that device's enclave can use. The key
  is usable after the device's first unlock, with no biometric prompt: every
  request is signed, so a prompt per request would not work.
- Where there is no enclave, a software key is used (``SoftwareDeviceKey``),
  and its private scalar is in the Keychain item. A device that has an
  enclave but fails to make a key there throws; it does not quietly fall
  back.

Each request gets its own ``DPoP`` proof: an ES256-signed JWT naming the
method, the URL, the time, a unique id, and a hash of the access token. bb
refuses a proof it has seen before, one for another method or URL, and one
more than five minutes from its clock. A token captured in transit cannot be
used without the key.

The browser session is different: it is a bearer cookie, because a web view
cannot sign requests. That is why bb limits it to an hour and ties it to the
device that minted it.

### Plain HTTP

Device sign-in is for servers reached by their own address, which is often
`http://` on a local network. Over plain HTTP anyone on the path can read
the traffic, including a browser-session cookie. bb marks a credential made
over HTTPS as ``DeviceAccess/secureOnly`` and refuses it over HTTP
(``DeviceAccessError/requiresHTTPS``); the kit sets the cookie's `Secure`
flag only over HTTPS. Prefer HTTPS where the server offers it. bb Connect is
always HTTPS.

### Where things are stored

``KeychainPairingStore`` and ``KeychainDeviceAccessStore`` keep each pairing
or sign-in as one generic-password item:

| | Pairings | Device sign-ins |
| --- | --- | --- |
| Service | Yours, such as `com.example.myapp.pairings` | Yours, such as `com.example.myapp.devices` |
| Account | The handle | The origin |
| Data | The JSON-encoded ``Pairing`` | The JSON-encoded ``DeviceAccess`` |
| Accessibility | `AfterFirstUnlockThisDeviceOnly` | `AfterFirstUnlockThisDeviceOnly` |

- **This device only.** Items are never synced to iCloud Keychain and never
  restored to another device. An enclave key would not work elsewhere anyway.
- **After first unlock.** Items can be read in the background once the device
  has been unlocked since boot, so a renewal or a push handler works with the
  screen locked.
- **Access groups.** Pass an `accessGroup` to share items between an app and
  its extensions. It must be in the app's `keychain-access-groups`
  entitlement, with the team prefix; without the entitlement the Keychain
  answers `errSecMissingEntitlement` (-34018).
- **macOS.** Without an access group, items go to the login keychain, which
  an unsigned or ad-hoc-signed build can use. That keychain ignores the
  accessibility attribute: an item there is not synced, but Migration
  Assistant does carry it to a new Mac. With an access group, items go to
  the data protection keychain, as on iOS.
- **Replaced, never updated.** Saving over an item deletes it and adds a new
  one, so an item never inherits the access list of one the store did not
  create.
- **Listing reads no secrets.** ``PairingStore/handles()`` lists items from
  their attributes alone, so an item whose data cannot be read can still be
  removed.

Nothing is written anywhere else: no file, no `UserDefaults`, no cache.

### What is left to your app

- **Do not log secrets.** The kit cannot stop `logger.info("\(pairing.credential)")`.
- **Remove what is revoked.** The kit reports a revoked pairing
  (``ConnectHealthFinding/revoked``, ``ConnectSessionError/revoked(handle:)``)
  and a signed-out device (``DeviceAccessError/signedOut``) but never deletes
  a stored item itself.
- **Web view cookies.** A session cookie installed in a web view's data store
  lives there, outside the Keychain, along with what bb's page keeps in
  local storage. Remove a pairing's data store when the pairing is forgotten
  or replaced, a non-persistent one too: kept for the life of the app, it
  would hand the next pairing with that handle the old session
  (<doc:PairingWithBBConnect>).
- **One cookie store per pairing.** Every bb Connect session cookie has the
  same name and domain, so two pairings in one web view data store overwrite
  each other's session. Give each pairing its own store
  (<doc:PairingWithBBConnect>).
- **Gate the app if you need to.** Items are readable whenever the app runs
  after first unlock. An app that wants Face ID before it shows a server adds
  that itself.
- **The endpoints are bb's.** The kit is unofficial and follows routes bb
  does not document. Pin an exact version and test before moving the pin.
