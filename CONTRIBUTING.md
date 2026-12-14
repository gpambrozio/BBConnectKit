# Contributing to BBConnectKit

Issues and pull requests are welcome. This page says how to build and test the kit and what a
change needs before it can merge.

BBConnectKit is unofficial: it follows endpoints bb does not document. A change in how the kit
talks to bb should say which bb version it was checked against and where in bb's sources (or which
live behaviour) it comes from. The existing code cites `get-bb/bb` by tag and file.

## Building and testing

You need Xcode 16.3 or later (Swift 6.1 tools). There are no dependencies to fetch.

```sh
swift build
swift test                                        # macOS
swift run --package-path Examples bbconnect-demo  # the example, which checks itself
```

On the iOS simulator, with any iPhone simulator you have:

```sh
xcodebuild test -scheme BBConnectKit -destination 'platform=iOS Simulator,name=iPhone 17'
```

The documentation, as CI builds it (warnings are errors):

```sh
xcodebuild docbuild -scheme BBConnectKit -destination 'generic/platform=macOS' \
  -derivedDataPath .build/xcode OTHER_DOCC_FLAGS=--warnings-as-errors
```

CI (`.github/workflows/ci.yml`) runs all of the above on every pull request, and also builds and
tests with Swift 6.1, the oldest toolchain the package supports.

### Tests that touch the Keychain

On macOS, `swift test` writes to and removes items from your login keychain under service names
made up for each test, and nowhere else. On the iOS simulator a bare test bundle has no Keychain
entitlement, so those tests skip themselves there (`KeychainAvailability`).

`HostedChecks/KeychainMigration/run.sh` covers what a bare bundle cannot: it runs
`migrateSingleAccountItem` inside a throwaway iOS app that has an access group of its own and a
shared one, on a simulator it creates and deletes. It is not part of `swift test` or CI. Run it
when you change `KeychainPairingStore` or `KeychainItems`.

### The live test

`LiveDeviceAccessTests` runs the whole device sign-in against a real bb 0.52.0. It is opt-in: it
does nothing unless `BBCONNECTKIT_LIVE_ORIGIN` and `BBCONNECTKIT_LIVE_CODE_FILE` are set, and its
doc comment has the recipe for a throwaway bb under `mktemp -d`. **Never point it at a bb you
use**: it signs a device in and out. Run it when you change `DeviceAccessClient` or `DPoP`.

## What a change needs

- **Tests.** The suite uses Swift Testing (`@Test`, `#expect`). Nothing in it reaches the network:
  the transport is the `HTTPClient` protocol, and `Tests/BBConnectKitTests/Support` has fakes for
  it and for both stores. Every DPoP proof the client tests send goes through `BBProofVerifier`, a
  Swift copy of bb's `verifyDpopProof` with its replay cache.
- **Documentation.** Every public declaration has a doc comment (reviewers check this: the
  documentation build does not notice a missing one), and the documentation build must
  stay free of warnings. If a change alters what an adopter does, update the article that covers
  it in `Sources/BBConnectKit/BBConnectKit.docc` and the example if it shows that step.
- **A changelog entry** under *Unreleased* in `CHANGELOG.md`.
- **Source compatibility where possible.** Two apps pin this package by exact version. Prefer
  adding to changing; deprecate before removing; when a break pays for itself, give it its own
  commit and a migration note in the changelog.
- **No new dependencies.** The kit uses Foundation, Security and CryptoKit only.

## Rules for anything that touches a secret

Machine codes, pairing credentials, access tokens, session cookie values and device keys are
secrets. The kit's promise is that it never shows one, so:

- A type that holds a secret prints as `<redacted>`: implement `CustomStringConvertible`,
  `CustomDebugStringConvertible` and `CustomReflectable` together, as `Pairing` does, and add a
  test that `"\(value)"`, `String(reflecting:)` and `dump` do not contain it.
- An error message never quotes a secret, a response body, a scanned payload, or a transport
  failure's own text. A request that got no answer is described with `transportFailureText`,
  which uses the failure's kind alone. In a test, never compare a secret inside `#expect`: a
  failure prints the compared values. Compute a Boolean first and expect that.
- A credential is only ever sent to the host it belongs to. Requests are built from a path and the
  stored origin, never from a caller's URL, and `HTTPClient` implementations must not follow
  redirects.
- Nothing is logged. The kit has no logging, and should not grow any.
- Tests, examples and documentation use made-up values. Never commit a real code, token, cookie or
  handle, and never point a test or the example at a real bb or at getbb.app.

## Releasing (maintainer)

1. Move *Unreleased* in `CHANGELOG.md` under the new version and date, and make sure the version
   in the README's and the documentation's installation examples matches.
2. Tag the merge commit `X.Y.Z` (no `v`) and publish a GitHub release with the changelog section.
3. Move each app's pin when that app is ready; the changelog's upgrade notes say what to check.
