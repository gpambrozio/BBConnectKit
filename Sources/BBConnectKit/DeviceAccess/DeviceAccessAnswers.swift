import Foundation

/// A short-lived browser session bb minted for a signed-in device
/// (`POST /api/v1/access/device-browser-sessions`): the cookie a web view
/// needs to load the server's page as this device. bb sends it in the answer,
/// never as `Set-Cookie`, so the client installs it.
///
/// It lasts 1 hour (never extended; capped by the device credential) and is
/// a child of the device: revoking the device revokes it. ``value`` is a
/// credential: it goes into a web view's cookie store or a `Cookie` header
/// and nowhere else. `description` and `Mirror` redact it.
///
/// ```swift
/// let session = try await client.mintBrowserSession()
/// if let cookie = session.cookie(for: access.origin) {
///     await webView.configuration.websiteDataStore.httpCookieStore.setCookie(cookie)
/// }
/// ```
public struct DeviceBrowserSession: Equatable, Sendable {
    /// `bb_session_<server port>`.
    public let cookieName: String
    /// The cookie's value (`bbs_…`): a credential. Never log or display it.
    public let value: String
    /// When bb stops accepting the session: an hour after it was minted.
    public let expiresAt: Date
    /// The session's own credential id (its parent is the device).
    public let credentialId: String

    /// A session from its parts, checked.
    /// ``DeviceAccessClient/mintBrowserSession()`` is what makes one; this is
    /// for tests and for a fake of your own.
    ///
    /// - Throws: ``DeviceAccessError/unreadableAnswer(_:)`` naming the part
    ///   that is not what bb sends.
    public init(cookieName: String, value: String, expiresAt: Date, credentialId: String) throws(DeviceAccessError) {
        guard Self.isCookieName(cookieName) else { throw .unreadableAnswer("cookieName is not bb_session_<port>") }
        guard ConnectSession.isCookieValue(value) else { throw .unreadableAnswer("token is not 1 to 4096 cookie-safe characters") }
        guard Pairing.isHeaderToken(credentialId) else { throw .unreadableAnswer("credential.id is not a token") }
        self.cookieName = cookieName
        self.value = value
        self.expiresAt = expiresAt
        self.credentialId = credentialId
    }

    /// The cookie for a web view's store on `origin`'s host, as bb's app
    /// installs it (`apps/mobile/src/lib/session/cookie-store.ts`): domain
    /// the host, path `/`, `HttpOnly` (the page's scripts never read it),
    /// `Secure` only over https, expiring when bb stops accepting it.
    /// Nil when `origin` is not an http or https origin.
    public func cookie(for origin: String) -> HTTPCookie? {
        guard let url = URL(string: origin), let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https", let host = url.host(), !host.isEmpty
        else { return nil }
        var properties: [HTTPCookiePropertyKey: Any] = [
            .name: cookieName,
            .value: value,
            .domain: host,
            .path: "/",
            .expires: expiresAt,
            HTTPCookiePropertyKey("HttpOnly"): "TRUE",
        ]
        if scheme == "https" { properties[.secure] = "TRUE" }
        return HTTPCookie(properties: properties)
    }

    /// bb's cookie name, `bb_session_` and the server's port.
    public static func isCookieName(_ name: String) -> Bool {
        let prefix = "bb_session_"
        guard name.hasPrefix(prefix) else { return false }
        let port = name.dropFirst(prefix.count)
        return (1...5).contains(port.count) && port.allSatisfy { $0.isASCII && $0.isNumber }
    }
}

extension DeviceBrowserSession: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The session with its value redacted.
    public var description: String {
        "DeviceBrowserSession(cookieName: \(cookieName), value: \(Pairing.redacted), expiresAt: \(expiresAt), credentialId: \(credentialId))"
    }

    /// The same as ``description``: the value is redacted here too.
    public var debugDescription: String { description }

    /// A mirror whose `value` child is redacted.
    public var customMirror: Mirror {
        Mirror(self, children: [
            "cookieName": cookieName,
            "value": Pairing.redacted,
            "expiresAt": expiresAt,
            "credentialId": credentialId,
        ], displayStyle: .struct)
    }
}

/// `GET /api/v1/access/session`: who bb takes the caller to be. No secret.
///
/// ``DeviceAccessClient/probe(origin:http:)`` returns an anonymous caller's,
/// which says whether a code is needed (``needsSignIn``);
/// ``DeviceAccessClient/session()`` returns the signed-in device's, which
/// confirms a sign-in works (``isSignedIn(as:)``).
public struct AccessSession: Equatable, Sendable {
    /// Whether bb takes the caller as signed in. True for anyone on a server
    /// that does not require sign-in.
    public let authenticated: Bool
    /// `local`, `plugin`, `connect`, `credential`, `machine` or `open`
    /// (signed in because the server doesn't require sign-in), or nil.
    public let via: String?
    /// The caller's credential; a device's for one of its browser sessions.
    public let credentialId: String?
    /// Why a credential sent was not taken: `credential_requires_https`,
    /// `access_token_expired` or `invalid_dpop_proof`.
    public let problem: String?
    /// Whether the server requires sign-in at all (bb's **Require sign-in**
    /// setting).
    public let requireSignIn: Bool

    /// A session from its parts, for tests and fakes.
    public init(authenticated: Bool, via: String?, credentialId: String?, problem: String?, requireSignIn: Bool) {
        self.authenticated = authenticated
        self.via = via
        self.credentialId = credentialId
        self.problem = problem
        self.requireSignIn = requireSignIn
    }

    /// Whether bb took the caller as the credential `credentialId` (or one
    /// of its browser sessions), not merely as an open server's anyone.
    public func isSignedIn(as credentialId: String) -> Bool {
        authenticated && via == "credential" && self.credentialId == credentialId
    }

    /// Whether the caller has to sign in to use this server: it requires
    /// sign-in and does not take the caller as signed in. For an anonymous
    /// probe that means "ask for a code".
    public var needsSignIn: Bool {
        requireSignIn && !authenticated
    }
}

/// What a server says about device sign-in before any is made
/// (``DeviceAccessClient/probe(origin:http:)``).
public enum AccessProbe: Equatable, Sendable {
    /// No access routes (404): bb 0.51 or older. No device sign-in there.
    case noDeviceSignIn
    /// bb 0.52.0 or later: the session's ``AccessSession/needsSignIn`` says
    /// whether a code is needed (sign-in required and not signed in).
    case session(AccessSession)
}

/// What signing out an older in-page browser session came to
/// (``DeviceAccessClient/signOutBrowserSession(cookieName:value:origin:keeping:http:)``).
public enum BrowserSignOutOutcome: Equatable, Sendable {
    /// bb revoked it.
    case signedOut
    /// bb didn't take the cookie as a sign-in: expired, revoked, or the
    /// server doesn't require one. Nothing to sign out.
    case notSignedIn
    /// The cookie is this device's own (one of its browser sessions).
    /// Signing it out would sign the device out, so it was left alone.
    case thisDevice
    /// bb answered that nothing was signed out.
    case notSignedOut
}
