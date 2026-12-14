import Foundation

/// Keeping secrets out of text that is shown or logged.
///
/// BBConnectKit's own types never print a secret: ``Pairing``,
/// ``ConnectSession/Minted``, ``DeviceAccess``, ``StoredDeviceKey`` and
/// ``DeviceBrowserSession`` show ``placeholder`` in its place in every
/// rendering (`description`, `debugDescription`, `dump`, a `Mirror`), and no
/// error message is built from a request, an answer's body or a transport
/// failure's own text. `Redaction` is for an app's own messages, where text
/// it did not write has to be shown: scrub from it every secret the app
/// knows it sent. It replaces exact occurrences only, so an encoded copy of
/// a secret (percent-encoded, Base64, JSON-escaped) is not found.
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

/// `text` with every occurrence of `credential` replaced: for a finding's
/// detail built from an answer the credential was sent to get.
func scrubbing(_ credential: String, from text: String) -> String {
    Redaction.scrub(credential, from: text)
}
