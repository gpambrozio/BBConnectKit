# ``BBConnectKit``

Pair a Swift app with bb, keep it signed in, and make requests as that device.

## Overview

BBConnectKit is a client for the two ways an app on another device reaches a
[bb](https://getbb.app) server:

- **Through bb Connect.** The person makes a one-time *machine code* on the
  computer that runs bb; your app redeems it at getbb.app for a ``Pairing``, and
  from then on reaches the server at `https://<handle>.getbb.app` through bb's
  relay. Start with <doc:PairingWithBBConnect>.
- **Directly, with device sign-in.** For a bb you reach by its own address (on
  your network, over a VPN or a tunnel), bb 0.52.0 and later sign each device in
  with a credential bound to a key that never leaves it (DPoP). Your app redeems
  a *pairing code* for a ``DeviceAccess`` and a ``DeviceAccessClient`` keeps it
  renewed. Start with <doc:DirectHostDeviceSignIn>.

Both keep their credentials in the Keychain, and both are built so a secret
cannot leak by accident: every type that holds one redacts it when printed, no
error message carries one, and the HTTP client never follows a redirect or
stores a cookie. <doc:SecurityModelAndStorage> has the details.

The kit is Foundation, Security and CryptoKit only, with no dependencies, for
iOS 17 and macOS 14 or later.

> Important: BBConnectKit is unofficial. It is not made by, affiliated with, or
> endorsed by bb's makers. It is a client of getbb.app and of bb endpoints that
> bb does not document, written from bb's own sources and live behaviour. bb
> can change those endpoints in any release, and the kit may break when it
> does.

## Topics

### Essentials

- <doc:GettingStarted>
- <doc:SecurityModelAndStorage>
- <doc:SessionLifecycleAndRenewal>
- <doc:TestingYourIntegration>

### Pairing through bb Connect

- <doc:PairingWithBBConnect>
- ``ConnectPairing``
- ``Pairing``
- ``ConnectPairingError``
- ``PairingValidationError``

### Using a pairing

- ``ConnectSession``
- ``ConnectSessionError``
- ``ConnectHealth``
- ``ConnectHealthFinding``

### Keeping pairings

- ``PairingStore``
- ``KeychainPairingStore``
- ``StoredPairings``
- ``KeychainPairingStoreError``
- ``KeychainMigrationConflict``
- ``KeychainOperation``

### Device sign-in to a direct host

- <doc:DirectHostDeviceSignIn>
- ``DeviceAccessClient``
- ``DeviceAccess``
- ``AccessProbe``
- ``AccessSession``
- ``DeviceBrowserSession``
- ``BrowserSignOutOutcome``
- ``DeviceAccessError``
- ``DeviceAccessValidationError``

### Keeping device sign-ins

- ``DeviceAccessStore``
- ``KeychainDeviceAccessStore``
- ``StoredDeviceAccesses``
- ``KeychainDeviceAccessStoreError``

### Device keys and proofs

- ``DeviceKeys``
- ``DeviceSigningKey``
- ``SecureEnclaveDeviceKey``
- ``SoftwareDeviceKey``
- ``StoredDeviceKey``
- ``DeviceKeyError``
- ``DPoP``

### Transport

- ``HTTPClient``
- ``URLSessionHTTPClient``

### Errors and redaction

- ``MessageError``
- ``errorText(_:)``
- ``Redaction``
