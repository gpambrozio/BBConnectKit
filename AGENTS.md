# Notes for coding agents

BBConnectKit is a public Swift package (MIT) and an unofficial client of bb: bb Connect pairing
through getbb.app, and bb 0.52.0's device sign-in. Two apps pin it by exact version. Read
`CONTRIBUTING.md` first; it has the commands and the rules. The points below are the ones that are
easy to get wrong.

## Commands

```sh
swift build && swift test                          # macOS; no network, uses the login keychain under made-up services
swift run --package-path Examples bbconnect-demo   # the example checks itself; exit 0 means every step passed
xcodebuild test -scheme BBConnectKit -destination 'platform=iOS Simulator,name=<an iPhone simulator>'
xcodebuild docbuild -scheme BBConnectKit -destination 'generic/platform=macOS' \
  -derivedDataPath .build/xcode OTHER_DOCC_FLAGS=--warnings-as-errors
```

CI runs all four. The documentation build fails on what DocC warns about: a broken symbol link in
an article or a doc comment, or a parameter left out of a symbol's parameter list. It does not
notice a public declaration with no doc comment at all, so write one for every public declaration
and check for it in review.

## Rules

- **Secrets never show.** Codes, credentials, tokens, cookie values and keys print as `<redacted>`
  and never appear in an error message, a log, a test expectation's failure text, an example's
  output or a commit. Types that hold one implement `CustomStringConvertible`,
  `CustomDebugStringConvertible` and `CustomReflectable` together, with a test. An error message
  is never built from a transport failure's own text (`transportFailureText` names its kind), a
  response body or a scanned payload. `#expect` prints the values it compares when it fails, so a
  test compares a secret outside the macro and expects the Boolean.
- **A credential goes only to its own host.** Requests are built from the stored origin or handle
  plus a path. `HTTPClient` implementations must not follow redirects.
- **Do not change what goes on the wire** without evidence from bb's sources (`get-bb/bb`, cited
  by tag and file in the code) or from a live check against a throwaway bb. `LiveDeviceAccessTests`
  has the recipe. Never point a test or the example at getbb.app or at a bb someone uses.
- **Stay source compatible** unless a break clearly pays for itself: add, deprecate, then remove.
  A break gets its own commit and a migration note in `CHANGELOG.md`.
- **No dependencies.** Foundation, Security and CryptoKit only. `Examples/` is a separate package
  so that its targets never reach an adopter.
- **Releases are the maintainer's.** Do not tag, publish, or move an app's pin.

## Layout

- `Sources/BBConnectKit/` is bb Connect (`ConnectPairing`, `ConnectSession`, `ConnectHealth`,
  `KeychainPairingStore`) and the shared pieces (`HTTPClient`, `MessageError`, `Redaction`).
- `Sources/BBConnectKit/DeviceAccess/` is device sign-in (`DeviceAccessClient`, `DPoP`, keys,
  stores).
- `Sources/BBConnectKit/BBConnectKit.docc/` is the documentation catalog. The landing page lists
  every public type under Topics; add new ones there.
- `Tests/BBConnectKitTests/Support/` has the fakes. Tests use Swift Testing.
- `HostedChecks/KeychainMigration/run.sh` checks the Keychain migration inside a throwaway iOS app
  on a simulator it creates and deletes. Run it after changing the Keychain stores.
