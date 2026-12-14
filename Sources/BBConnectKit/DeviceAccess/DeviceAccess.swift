import Foundation

/// This device's sign-in to one directly reached bb (bb 0.52.0's device
/// sign-in): the key it signs with, the credential bb made for that key, and
/// the latest access token.
///
/// ``DeviceAccessClient/redeem(code:origin:label:http:makeKey:now:)`` makes
/// one from a pairing code; a ``DeviceAccessStore`` keeps it; a
/// ``DeviceAccessClient`` uses and renews it.
///
/// ``key`` and ``accessToken`` are secrets. Keep them in memory and in the
/// Keychain item (``KeychainDeviceAccessStore``) and nowhere else; every
/// rendering — `description`, `debugDescription`, `dump`, a `Mirror` — shows
/// the other fields and redacts them. `Codable` is for the Keychain item
/// alone.
///
/// Valid by construction, whether built or decoded: ``origin`` is an http or
/// https origin, and every string is a header-safe token of bounded length.
/// A stored item is never trusted to be what this library wrote, since the
/// token and proofs it makes are sent to whatever origin it names.
///
/// The access token is kept even once it has expired: bb renews from an
/// expired token as long as the credential is live and the proof comes from
/// the same key (`renewDeviceToken` reads the token's `sid` and doesn't check
/// its `exp`).
public struct DeviceAccess: Codable, Equatable, Sendable {
    /// The stored item's format (its `v`). An item with any other is
    /// unreadable.
    public static let formatVersion = 1

    /// The server's origin, `scheme://host[:port]`, lowercased, with the
    /// port as the user gave it (``origin(of:)``). It keys the stored item,
    /// and every request this sign-in makes goes there and nowhere else.
    public let origin: String
    /// `/health`'s `serverId` when the device signed in: which bb this is,
    /// whatever address reached it. Not a secret, and not used to key.
    public let serverId: String
    /// The device key, as kept in the Keychain item. A secret.
    public let key: StoredDeviceKey
    /// bb's id for the device credential, as its Devices list shows it. An
    /// id, not a secret.
    public let credentialId: String
    /// What bb lists this device as.
    public let label: String
    /// Made over HTTPS: bb then refuses it over plain HTTP
    /// (``DeviceAccessError/requiresHTTPS``).
    public let secureOnly: Bool
    /// The latest access token (`bbt_…`), good for an hour. A secret. Kept
    /// even once expired, since a renewal presents it.
    public let accessToken: String
    /// When bb stops taking ``accessToken`` on requests.
    public let accessTokenExpiresAt: Date
    /// When bb forgets the credential unless it is renewed first: 30 days
    /// after the last renewal.
    public let sessionExpiresAt: Date
    /// When the credential was last made or renewed. A renewal is what moves
    /// ``sessionExpiresAt``, so this is the bookkeeping for renewing idle
    /// servers at most daily (``isIdleRenewalDue(now:interval:)``).
    public let renewedAt: Date

    /// The longest token, id or label part accepted. Far above anything bb
    /// mints; it bounds what goes into a request header.
    public static let maxTokenLength = 4096
    /// bb's `ACCESS_CREDENTIAL_LABEL_MAX_LENGTH`, in UTF-16 code units as
    /// JavaScript counts a string's length.
    public static let maxLabelLength = 80

    /// A sign-in from its parts, checked: throws naming the first field that
    /// is not what a sign-in can hold (never its value).
    /// ``DeviceAccessClient/redeem(code:origin:label:http:makeKey:now:)`` is
    /// what makes one; this is for tests and for a store of your own.
    public init(
        origin: String,
        serverId: String,
        key: StoredDeviceKey,
        credentialId: String,
        label: String,
        secureOnly: Bool,
        accessToken: String,
        accessTokenExpiresAt: Date,
        sessionExpiresAt: Date,
        renewedAt: Date
    ) throws(DeviceAccessValidationError) {
        guard Self.origin(of: origin) == origin else { throw .origin }
        guard Pairing.isHeaderToken(serverId) else { throw .serverId }
        guard !key.data.isEmpty else { throw .key }
        guard Pairing.isHeaderToken(credentialId) else { throw .credentialId }
        guard Self.isLabel(label) else { throw .label }
        guard Self.isAccessToken(accessToken) else { throw .accessToken }
        self.origin = origin
        self.serverId = serverId
        self.key = key
        self.credentialId = credentialId
        self.label = label
        self.secureOnly = secureOnly
        self.accessToken = accessToken
        self.accessTokenExpiresAt = accessTokenExpiresAt
        self.sessionExpiresAt = sessionExpiresAt
        self.renewedAt = renewedAt
    }

    /// This access with a renewed token.
    func renewed(accessToken: String, accessTokenExpiresAt: Date, sessionExpiresAt: Date, at now: Date) throws(DeviceAccessValidationError) -> DeviceAccess {
        try DeviceAccess(
            origin: origin, serverId: serverId, key: key, credentialId: credentialId, label: label,
            secureOnly: secureOnly, accessToken: accessToken, accessTokenExpiresAt: accessTokenExpiresAt,
            sessionExpiresAt: sessionExpiresAt, renewedAt: now
        )
    }

    /// `url`'s origin, `scheme://host[:port]`, lowercased, or nil unless it
    /// is http or https with a host. An IPv6 literal keeps its brackets
    /// (`http://[::1]:38886`), and the port stays as the URL has it: a
    /// default port that is spelled out is kept.
    ///
    /// This is the spelling ``DeviceAccessClient`` takes an `origin` in:
    /// turn the address the user typed into one with it.
    ///
    /// ```swift
    /// let typed = URL(string: "http://Studio.local:38886/some/page")!
    /// DeviceAccess.origin(of: typed)   // "http://studio.local:38886"
    /// ```
    public static func origin(of url: URL) -> String? {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedHost?.lowercased(),
              !host.isEmpty
        else { return nil }
        var components = URLComponents()
        components.scheme = scheme
        components.percentEncodedHost = host
        components.port = url.port
        return components.string
    }

    /// `text` as an origin, or nil if it is anything more or less.
    static func origin(of text: String) -> String? {
        guard let url = URL(string: text), url.path().isEmpty, url.query() == nil, url.fragment() == nil,
              url.user() == nil, url.password() == nil
        else { return nil }
        return origin(of: url)
    }

    /// Whether the access token has less than `margin` left. A
    /// ``DeviceAccessClient`` renews such a token before it sends a request,
    /// as bb's app does.
    public func isAccessTokenDue(now: Date, margin: TimeInterval = DeviceAccess.accessTokenMargin) -> Bool {
        accessTokenExpiresAt.timeIntervalSince(now) < margin
    }

    /// How much life an access token must have left to be sent as it is:
    /// 60 seconds, as in bb's own app.
    public static let accessTokenMargin: TimeInterval = 60

    /// Whether an idle server's credential should be renewed now: it was
    /// last renewed `interval` ago or more, or the device's clock went back
    /// past it. bb forgets a credential 30 days after its last renewal, so
    /// renewing every signed-in server when the app comes to the front, at
    /// most daily, keeps one that is rarely opened signed in
    /// (``DeviceAccessClient/renewIfIdle(interval:)``).
    public func isIdleRenewalDue(now: Date, interval: TimeInterval = DeviceAccess.idleRenewalInterval) -> Bool {
        now.timeIntervalSince(renewedAt) >= interval || now < renewedAt
    }

    /// How long a sign-in is left alone before an idle renewal: one day.
    public static let idleRenewalInterval: TimeInterval = 24 * 60 * 60

    // MARK: - The label

    /// A label for bb's Devices list: `<device name> · <app name>`, as
    /// `Ana's iPhone · MyApp`. The device's name is shortened so the whole
    /// fits bb's 80 UTF-16 units; control characters are dropped from both;
    /// with no device name the label is the app's name alone, and with no
    /// app name the device's alone.
    ///
    /// ```swift
    /// let label = DeviceAccess.label(deviceName: UIDevice.current.name, appName: "MyApp")
    /// ```
    ///
    /// - Returns: A label
    ///   ``DeviceAccessClient/redeem(code:origin:label:http:makeKey:now:)``
    ///   accepts, or an empty string when both names are blank.
    public static func label(deviceName: String, appName: String) -> String {
        func clean(_ text: String, limit: Int) -> String {
            var kept = ""
            var units = 0
            let visible = text.trimmingCharacters(in: .whitespacesAndNewlines)
                .filter { !$0.unicodeScalars.contains(where: isControl) }
            for character in visible {
                units += character.utf16.count
                guard units <= limit else { break }
                kept.append(character)
            }
            return kept.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let app = clean(appName, limit: maxLabelLength)
        guard !app.isEmpty else { return clean(deviceName, limit: maxLabelLength) }
        let suffix = " · " + app
        let name = clean(deviceName, limit: maxLabelLength - suffix.utf16.count)
        return name.isEmpty ? app : name + suffix
    }

    /// bb shell's label, `<device name> · bb shell`.
    @available(*, deprecated, message: "Names bb shell, whatever app calls it. Use label(deviceName:appName:) with your app's name.")
    public static func label(deviceName: String) -> String {
        label(deviceName: deviceName, appName: "bb shell")
    }

    // MARK: - Checks

    static func isLabel(_ label: String) -> Bool {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && trimmed == label && label.utf16.count <= maxLabelLength
            && !label.unicodeScalars.contains(where: isControl)
    }

    /// A C0/C1 control (`Cc`): not format characters, so an emoji's
    /// zero-width joiners stay.
    private static func isControl(_ scalar: Unicode.Scalar) -> Bool {
        scalar.properties.generalCategory == .control
    }

    /// bb's device access token: `bbt_<claims>.<mac>`, header-safe.
    static func isAccessToken(_ token: String) -> Bool {
        token.hasPrefix("bbt_") && Pairing.isHeaderToken(token)
    }

    // MARK: - Codable

    private enum CodingKeys: String, CodingKey {
        case v, origin, serverId, key, credentialId, label, secureOnly
        case accessToken, accessTokenExpiresAt, sessionExpiresAt, renewedAt
    }

    /// Decodes a stored sign-in through the same checks as the memberwise
    /// initializer, after checking its ``formatVersion``. A failure is a
    /// `DecodingError` that names the field, never its value.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        guard try container.decode(Int.self, forKey: .v) == Self.formatVersion else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Unknown device access format."))
        }
        do {
            try self.init(
                origin: container.decode(String.self, forKey: .origin),
                serverId: container.decode(String.self, forKey: .serverId),
                key: container.decode(StoredDeviceKey.self, forKey: .key),
                credentialId: container.decode(String.self, forKey: .credentialId),
                label: container.decode(String.self, forKey: .label),
                secureOnly: container.decode(Bool.self, forKey: .secureOnly),
                accessToken: container.decode(String.self, forKey: .accessToken),
                accessTokenExpiresAt: Date(timeIntervalSince1970: container.decode(Double.self, forKey: .accessTokenExpiresAt)),
                sessionExpiresAt: Date(timeIntervalSince1970: container.decode(Double.self, forKey: .sessionExpiresAt)),
                renewedAt: Date(timeIntervalSince1970: container.decode(Double.self, forKey: .renewedAt))
            )
        } catch let error as DeviceAccessValidationError {
            // The message names the field, never its value.
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: error.message))
        }
    }

    /// Encodes the sign-in for its Keychain item, secrets included: encode
    /// one only to store it.
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(Self.formatVersion, forKey: .v)
        try container.encode(origin, forKey: .origin)
        try container.encode(serverId, forKey: .serverId)
        try container.encode(key, forKey: .key)
        try container.encode(credentialId, forKey: .credentialId)
        try container.encode(label, forKey: .label)
        try container.encode(secureOnly, forKey: .secureOnly)
        try container.encode(accessToken, forKey: .accessToken)
        try container.encode(accessTokenExpiresAt.timeIntervalSince1970, forKey: .accessTokenExpiresAt)
        try container.encode(sessionExpiresAt.timeIntervalSince1970, forKey: .sessionExpiresAt)
        try container.encode(renewedAt.timeIntervalSince1970, forKey: .renewedAt)
    }
}

/// Which field made a device access invalid. Messages name the field only.
public enum DeviceAccessValidationError: MessageError, Equatable, Sendable {
    /// The origin is not `scheme://host[:port]` with http or https.
    case origin
    /// The server id is not a header-safe token.
    case serverId
    /// The stored key is empty.
    case key
    /// The credential id is not a header-safe token.
    case credentialId
    /// The label is empty, over 80 UTF-16 units, has surrounding space, or
    /// holds a control character.
    case label
    /// The access token is not a bb device token (`bbt_…`).
    case accessToken

    public var message: String {
        switch self {
        case .origin: "A device sign-in's server must be an http or https origin."
        case .serverId: "A device sign-in's server id must be 1 to 4096 visible ASCII characters."
        case .key: "A device sign-in's key is empty."
        case .credentialId: "A device sign-in's credential id must be 1 to 4096 visible ASCII characters."
        case .label: "A device sign-in's label must be 1 to 80 characters with no surrounding space."
        case .accessToken: "A device sign-in's access token must be a bb device token (bbt_…)."
        }
    }
}

extension DeviceAccess: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The sign-in with its key and access token redacted.
    public var description: String {
        "DeviceAccess(origin: \(origin), serverId: \(serverId), key: \(key), credentialId: \(credentialId), "
            + "label: \(label), secureOnly: \(secureOnly), accessToken: \(Pairing.redacted), "
            + "accessTokenExpiresAt: \(accessTokenExpiresAt), sessionExpiresAt: \(sessionExpiresAt), renewedAt: \(renewedAt))"
    }

    /// The same as ``description``: the secrets are redacted here too.
    public var debugDescription: String { description }

    /// A mirror whose `key` and `accessToken` children are redacted, so
    /// `dump` and test failures do not show them.
    public var customMirror: Mirror {
        Mirror(self, children: [
            "origin": origin,
            "serverId": serverId,
            "key": key,
            "credentialId": credentialId,
            "label": label,
            "secureOnly": secureOnly,
            "accessToken": Pairing.redacted,
            "accessTokenExpiresAt": accessTokenExpiresAt,
            "sessionExpiresAt": sessionExpiresAt,
            "renewedAt": renewedAt,
        ], displayStyle: .struct)
    }
}
