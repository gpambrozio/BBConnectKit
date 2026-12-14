import Foundation

/// Why a desktop session could not be had. Messages never carry the answer's
/// body, the cookie's value, or the credential.
public enum ConnectSessionError: MessageError, Equatable, Sendable {
    /// The relay refused the machine credential (401/403): the pairing has
    /// been revoked, which is how ``ConnectHealth/probe(pairing:http:)``
    /// names it too. Only pairing again helps.
    case revoked(handle: String)
    /// No answer, another refusal, or an answer that is not a session cookie
    /// this client can send. The detail says which.
    case failed(String)

    public var message: String {
        switch self {
        case .revoked(let handle): ConnectHealthFinding.revokedMessage(handle: handle)
        case .failed(let detail): "Could not start a session with getbb.app: \(detail)"
        }
    }
}

/// The desktop session the getbb.app relay requires on a `/ws` upgrade, and
/// that a web view needs to load a paired server's page through the relay.
///
/// The relay takes the machine credential in `x-bb-connect-machine` on HTTP
/// requests (``Pairing/relayRequest(path:method:queryItems:)``), but refuses
/// it on a WebSocket upgrade (HTTP 401). What it accepts there is a desktop
/// session: `POST {serverUrl}/api/connect/desktop-session` with the machine
/// header and `{}` answers
/// `{"cookie": {"name", "value", "domain", "expiresAt"}}`, and an upgrade that
/// sends `Cookie: <name>=<value>` opens. Established against the live relay on
/// 2026-09-30 (bb 0.44.0); bb's own desktop client is the model.
///
/// - A WebSocket dial mints a session every time:
///   ``dialHeaders(pairing:http:)``.
/// - A web view keeps one (``mint(pairing:http:)``, installed with
///   ``Minted/cookie(mintedAt:)``) and mints the next shortly before
///   ``Minted/expiry(mintedAt:)``, as bb's own apps do. The relay at
///   get-bb/bb 4d7a9af mints 7-day sessions; older relays, 1 hour.
///
/// The cookie's value is a credential like the machine credential it was
/// minted with. It goes into a `Cookie` header or a web view's cookie store
/// and nowhere else: never a log line or a message.
public enum ConnectSession {
    static let path = "/api/connect/desktop-session"
    /// The only cookie this client will send. A different name in the answer
    /// is a relay it does not know, and is refused rather than guessed at.
    public static let cookieName = "__Secure-bb-connect.desktop_session"
    /// The domain the relay sets the session cookie for: every server under
    /// getbb.app.
    public static let cookieDomain = ".getbb.app"
    /// Far above the ~290 characters the relay mints; it bounds what goes
    /// into a request header.
    static let maxValueLength = 4096

    /// The extra headers for one `/ws` upgrade to `pairing`'s server: its
    /// session cookie, freshly minted. The value is a credential: put it on
    /// the upgrade request and nowhere else.
    public static func dialHeaders(
        pairing: Pairing, http: any HTTPClient = URLSessionHTTPClient.shared
    ) async throws(ConnectSessionError) -> [String: String] {
        let minted = try await mint(pairing: pairing, http: http)
        return ["Cookie": minted.cookieHeader]
    }

    /// A minted desktop session. ``value`` is a credential: never log or
    /// display it. `description` and `Mirror` redact it.
    public struct Minted: Equatable, Sendable, CustomStringConvertible, CustomReflectable {
        /// The session cookie's value: a credential.
        public let value: String
        /// When the relay stops accepting it. Nil when the answer had no
        /// usable `expiresAt`; ``expiry(mintedAt:)`` then assumes
        /// ``ConnectSession/fallbackLifetime``.
        public let expiresAt: Date?

        /// A session from its parts. ``ConnectSession/mint(pairing:http:)``
        /// is what makes one; this is for tests and for a fake of your own.
        public init(value: String, expiresAt: Date?) {
            self.value = value
            self.expiresAt = expiresAt
        }

        /// The session with its value redacted.
        public var description: String {
            "Minted(value: \(Pairing.redacted), expiresAt: \(expiresAt.map { "\($0)" } ?? "nil"))"
        }

        /// A mirror whose `value` child is redacted.
        public var customMirror: Mirror {
            Mirror(self, children: ["value": Pairing.redacted, "expiresAt": expiresAt as Any], displayStyle: .struct)
        }

        /// When to stop using the session: ``expiresAt``, or
        /// ``ConnectSession/fallbackLifetime`` after `mintedAt` when the
        /// relay named no expiry.
        ///
        /// - Parameter mintedAt: When ``ConnectSession/mint(pairing:http:)``
        ///   returned this session.
        public func expiry(mintedAt: Date) -> Date {
            expiresAt ?? mintedAt.addingTimeInterval(ConnectSession.fallbackLifetime)
        }

        /// The `Cookie` header's value for a request that carries this
        /// session: `<name>=<value>`. A credential: never log it.
        public var cookieHeader: String {
            "\(ConnectSession.cookieName)=\(value)"
        }

        /// The cookie for a web view's store, as the relay itself would set
        /// it (`desktopSessionSetCookie` in bb's
        /// `apps/connect/src/desktop-session.ts`):
        /// ``ConnectSession/cookieName`` on ``ConnectSession/cookieDomain``,
        /// path `/`, `Secure`, `HttpOnly` (the page's scripts never read
        /// it), `SameSite=Lax`, expiring at ``expiry(mintedAt:)``.
        ///
        /// Every pairing's cookie has this same name, domain and path, so
        /// two pairings must never share a cookie store: the second cookie
        /// would replace the first, and the first web view would then send
        /// the other pairing's session. Give each pairing's web view its own
        /// `WKWebsiteDataStore`, made before the web view is, and remove
        /// that store when the pairing is forgotten or replaced:
        ///
        /// ```swift
        /// let configuration = WKWebViewConfiguration()
        /// configuration.websiteDataStore = dataStore(for: pairing)   // one per pairing, never `.default()`
        /// let webView = WKWebView(frame: .zero, configuration: configuration)
        ///
        /// let minted = try await ConnectSession.mint(pairing: pairing)
        /// if let cookie = minted.cookie() {
        ///     await configuration.websiteDataStore.httpCookieStore.setCookie(cookie)
        /// }
        /// webView.load(URLRequest(url: pairing.serverURL))
        /// ```
        ///
        /// - Parameter mintedAt: When the session was minted; now by
        ///   default, which is right when the cookie is built as soon as
        ///   `mint` returns.
        public func cookie(mintedAt: Date = Date()) -> HTTPCookie? {
            HTTPCookie(properties: [
                .name: ConnectSession.cookieName,
                .value: value,
                .domain: ConnectSession.cookieDomain,
                .path: "/",
                .secure: "TRUE",
                .expires: expiry(mintedAt: mintedAt),
                .sameSitePolicy: HTTPCookieStringPolicy.sameSiteLax,
                HTTPCookiePropertyKey("HttpOnly"): "TRUE",
            ])
        }
    }

    /// How long a session without `expiresAt` is assumed to last: the
    /// shortest any relay has minted, one hour.
    public static let fallbackLifetime: TimeInterval = 3600

    /// Asks the relay for a desktop session for `pairing`'s server and
    /// returns it, checked to be exactly the cookie this client expects and
    /// safe to put in a header, with its expiry (`expiresAt`, ms since 1970,
    /// as bb's own `desktop-session.ts` reads it).
    ///
    /// - Throws: ``ConnectSessionError/revoked(handle:)`` when the relay no
    ///   longer accepts the pairing, ``ConnectSessionError/failed(_:)`` for
    ///   anything else.
    public static func mint(
        pairing: Pairing, http: any HTTPClient = URLSessionHTTPClient.shared
    ) async throws(ConnectSessionError) -> Minted {
        guard let url = ConnectHealth.relayURL(pairing.serverURL, path: path) else {
            throw .failed("the paired server's address is not a usable URL")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "content-type")
        request.setValue(pairing.credential, forHTTPHeaderField: ConnectHealth.credentialHeader)
        request.httpBody = Data("{}".utf8)

        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await http.send(request)
        } catch {
            throw .failed(transportFailureText(error))
        }
        switch response.statusCode {
        case 200..<300: break
        case 401, 403: throw .revoked(handle: pairing.handle)
        case 500...: throw .failed("HTTP \(response.statusCode)")
        default: throw .failed("getbb.app answered HTTP \(response.statusCode)")
        }

        // The answer holds the cookie's value, so no decoding error's detail,
        // and none of the answer's fields, reach the message: each failure
        // names the field it is about.
        guard let answer = try? JSONDecoder().decode(Answer.self, from: data) else {
            throw .failed("the answer is not {cookie: {name, value, domain}}")
        }
        guard let cookie = answer.cookie else { throw .failed("the answer has no cookie object") }
        guard cookie.name == cookieName else { throw .failed("the cookie is not named \(cookieName)") }
        guard cookie.domain?.lowercased() == cookieDomain else { throw .failed("the cookie's domain is not \(cookieDomain)") }
        guard let value = cookie.value, isCookieValue(value) else {
            throw .failed("the cookie's value is not 1 to \(maxValueLength) cookie-safe characters")
        }
        let expiresAt = cookie.expiresAt.flatMap { $0 > 0 ? Date(timeIntervalSince1970: $0 / 1000) : nil }
        return Minted(value: value, expiresAt: expiresAt)
    }

    /// RFC 6265's `cookie-octet`, one to `maxValueLength` of them: visible
    /// ASCII except `"`, `,`, `;`, and `\`. No whitespace, so the value
    /// cannot split the header or add a cookie of its own.
    static func isCookieValue(_ value: String) -> Bool {
        let bytes = value.utf8
        return (1...maxValueLength).contains(bytes.count) && bytes.allSatisfy { byte in
            (0x21...0x7E).contains(byte) && byte != 0x22 && byte != 0x2C && byte != 0x3B && byte != 0x5C
        }
    }

    /// Every field optional and read without throwing, so a missing or
    /// mistyped one is named rather than failing the whole answer.
    private struct Answer: Decodable {
        let cookie: Cookie?

        private enum CodingKeys: String, CodingKey { case cookie }

        init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            cookie = try? container.decode(Cookie.self, forKey: .cookie)
        }
    }

    private struct Cookie: Decodable {
        let name: String?
        let value: String?
        let domain: String?
        let expiresAt: Double?

        private enum CodingKeys: String, CodingKey { case name, value, domain, expiresAt }

        init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            name = try? container.decode(String.self, forKey: .name)
            value = try? container.decode(String.self, forKey: .value)
            domain = try? container.decode(String.self, forKey: .domain)
            expiresAt = try? container.decode(Double.self, forKey: .expiresAt)
        }
    }
}
