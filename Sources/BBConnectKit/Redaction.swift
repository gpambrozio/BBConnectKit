import Foundation

/// Keeping secrets out of text that is shown or logged.
///
/// BBConnectKit's own types never print a secret: ``Pairing``,
/// ``ConnectSession/Minted``, ``DeviceAccess``, ``StoredDeviceKey`` and
/// ``DeviceBrowserSession`` show ``placeholder`` in its place in every
/// rendering (`description`, `debugDescription`, `dump`, a `Mirror`), and
/// every error message built around a request is scrubbed of what the
/// request carried. `Redaction` is the same tool for an app's own messages:
/// a transport error that echoes a header it sent, say.
public enum Redaction {
    /// What stands in for a secret: `<redacted>`.
    public static let placeholder = "<redacted>"

    /// `text` with every occurrence of `secret` replaced by ``placeholder``.
    /// An empty secret replaces nothing.
    public static func scrub(_ secret: String, from text: String) -> String {
        scrub([secret], from: text)
    }

    /// `text` with every occurrence of each of `secrets` replaced by
    /// ``placeholder``. Longest first, so a secret that contains another is
    /// replaced whole. Empty secrets are ignored.
    public static func scrub(_ secrets: some Sequence<String>, from text: String) -> String {
        secrets
            .filter { !$0.isEmpty }
            .sorted { $0.utf8.count > $1.utf8.count }
            .reduce(text) { $0.replacingOccurrences(of: $1, with: placeholder) }
    }
}

/// `text` with every occurrence of `credential` replaced. Failure text built
/// around a request is shown to the user, and the credential is a password:
/// a transport error that echoes what it sent must not carry it into a row.
func scrubbing(_ credential: String, from text: String) -> String {
    Redaction.scrub(credential, from: text)
}
