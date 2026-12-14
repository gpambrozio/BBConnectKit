import Foundation

/// bb 0.52.0's device sign-in, from the device's side: redeeming a pairing
/// code as a device, renewing its access token, minting the web view's
/// browser session, signing out, and probing what a server offers. The
/// routes are `/api/v1/access/*` (get-bb/bb desktop-v0.52.0,
/// `apps/server/src/routes/access.ts`); bb's own app is the model for when to
/// renew and retry (`apps/mobile/src/lib/device-auth/direct-device-auth.ts`).
///
/// Before there is a sign-in, the static calls: ``probe(origin:http:)`` asks
/// what a server offers, and
/// ``redeem(code:origin:label:http:makeKey:now:)`` turns a pairing code into
/// a ``DeviceAccess``. With one, make a client:
///
/// ```swift
/// let access = try await DeviceAccessClient.redeem(code: code, origin: origin, label: label)
/// let client = try DeviceAccessClient(access: access, store: store)
/// guard try await client.session().isSignedIn(as: access.credentialId) else { … }
/// try store.save(access)
///
/// let (data, response) = try await client.send(path: "/api/v1/threads")
/// ```
///
/// One client per signed-in origin, shared by everything that uses that
/// sign-in: renewals are single-flight, and each renewed token is written to
/// the store, since a renewal needs the latest token kept. The client never
/// deletes the stored sign-in: after ``signOut()``, or once bb has said it is
/// signed out, the app removes it. ``signOut()`` and ``forget()`` end the
/// client first, whatever bb answered, so nothing it still has out (a renewal
/// runs on in its own task even when its caller is cancelled) writes the
/// sign-in back or hands a result to anyone.
///
/// Every request goes to the sign-in's own origin only, through `http`, which
/// must not follow redirects (``URLSessionHTTPClient`` doesn't): a redirect
/// would carry the token and proof elsewhere. A 3xx is a refusal. Each
/// request gets its own DPoP proof, made just before it is sent.
///
/// Retries are bb's own app's: a token with under 60 s left is renewed
/// first; `access_token_expired` renews and retries once;
/// `invalid_dpop_proof` retries once with a fresh proof, then is
/// ``DeviceAccessError/keyRefused``; `unauthenticated` is
/// ``DeviceAccessError/signedOut``, and the client makes no more requests.
public actor DeviceAccessClient {
    /// The sign-in as it is now: the latest renewal's token and expiries.
    public private(set) var access: DeviceAccess
    /// bb has said this sign-in is gone (`unauthenticated`), or `signOut`
    /// signed it out. Every later call throws `.signedOut` without a request.
    public private(set) var isSignedOut = false
    /// Why the last renewal wasn't kept in the store, until one is. The
    /// renewal itself worked and the sign-in in memory is current, so
    /// requests carry on; the app reports this (the stored token is older
    /// but still renews, since bb renews from an older token).
    ///
    /// The sentence names the origin and the kind of failure. It has
    /// ``KeychainDeviceAccessStoreError``'s own message, which names an
    /// `OSStatus`; any other store's error is named by its type and code
    /// alone, never by its own text, which could quote the sign-in it was
    /// given to save.
    public private(set) var storageProblem: String?
    /// Ended here by `forget` or `signOut`, whatever bb answered.
    public private(set) var isForgotten = false
    /// Neither signed out nor forgotten: the client still makes requests and
    /// keeps what its renewals bring back.
    public var isActive: Bool { !isSignedOut && !isForgotten }

    private let key: any DeviceSigningKey
    private let store: (any DeviceAccessStore)?
    private let http: any HTTPClient
    private let now: @Sendable () -> Date
    private var renewal: Task<Result<DeviceAccess, DeviceAccessError>, Never>?

    /// A client for one sign-in. Makes no request.
    ///
    /// - Parameters:
    ///   - access: The sign-in, from
    ///     ``redeem(code:origin:label:http:makeKey:now:)`` or a store.
    ///   - store: Receives every renewed sign-in; nil keeps it in memory
    ///     only. The client never saves the first one or deletes any: the
    ///     app does.
    ///   - http: The transport. Must not follow redirects (``HTTPClient``).
    ///   - now: The clock, for tests.
    /// - Throws: ``DeviceAccessError/key(_:)`` when the stored key cannot be
    ///   restored on this device.
    public init(
        access: DeviceAccess,
        store: (any DeviceAccessStore)?,
        http: any HTTPClient = URLSessionHTTPClient.shared,
        now: @escaping @Sendable () -> Date = { Date() }
    ) throws(DeviceAccessError) {
        do {
            key = try DeviceKeys.restore(access.key)
        } catch {
            throw .key(error.message)
        }
        self.access = access
        self.store = store
        self.http = http
        self.now = now
    }

    // MARK: - Paths

    static let sessionPath = "/api/v1/access/session"
    static let redeemPath = "/api/v1/access/pairings/redeem"
    static let tokenPath = "/api/v1/access/token"
    static let browserSessionPath = "/api/v1/access/device-browser-sessions"
    static let signOutPath = "/api/v1/access/sign-out"
    static let healthPath = "/health"

    // MARK: - Before a sign-in

    /// What `origin` offers: no device sign-in (bb 0.51 or older), or its
    /// access session for an anonymous caller (whether sign-in is required,
    /// and whether this caller is in anyway because it isn't).
    ///
    /// ```swift
    /// switch try await DeviceAccessClient.probe(origin: origin) {
    /// case .noDeviceSignIn: break                              // bb before 0.52
    /// case .session(let session) where session.needsSignIn:   // ask for a code
    ///     askForCode()
    /// case .session: break                                     // open server
    /// }
    /// ```
    ///
    /// - Parameters:
    ///   - origin: The server, spelled as ``DeviceAccess/origin(of:)``
    ///     spells it.
    ///   - http: The transport. Must not follow redirects (``HTTPClient``).
    public static func probe(origin: String, http: any HTTPClient = URLSessionHTTPClient.shared) async throws(DeviceAccessError) -> AccessProbe {
        let url = try url(origin: origin, path: sessionPath)
        let (data, response) = try await send(request("GET", url), http: http)
        if response.statusCode == 404 { return .noDeviceSignIn }
        try check(data, response, signedIn: false)
        return .session(try decodeSession(data))
    }

    /// Redeems a pairing code (from `bb access pair`, bb's Devices page, or
    /// the page's own `adopt-device`) as a device credential bound to a new
    /// key, and returns the sign-in. Nothing is stored: the caller saves it
    /// once it has checked it (``session()``).
    ///
    /// Reads `/health` first for the server's id, so a server that is not bb
    /// is found out before the code is spent. A proof refused once is retried
    /// with a fresh one: bb doesn't use up a code on a refused proof.
    ///
    /// - Parameters:
    ///   - code: The code, 1 to 64 visible ASCII characters once trimmed. It
    ///     lasts 10 minutes and is spent by the first redeem bb accepts.
    ///   - origin: The server, spelled as ``DeviceAccess/origin(of:)``
    ///     spells it.
    ///   - label: What bb's Devices list shows for this device
    ///     (``DeviceAccess/label(deviceName:appName:)``).
    ///   - http: The transport. Must not follow redirects (``HTTPClient``).
    ///   - makeKey: Makes the device key; by default
    ///     ``DeviceKeys/make(secureEnclave:)``, a Secure Enclave key where
    ///     there is an enclave.
    ///   - now: The clock, for tests.
    /// - Throws: ``DeviceAccessError``: ``DeviceAccessError/invalidCode`` for
    ///   a wrong, expired or used code,
    ///   ``DeviceAccessError/notSupported`` for a bb without device sign-in.
    public static func redeem(
        code: String,
        origin: String,
        label: String,
        http: any HTTPClient = URLSessionHTTPClient.shared,
        makeKey: @Sendable () throws -> any DeviceSigningKey = { try DeviceKeys.make() },
        now: @Sendable () -> Date = { Date() }
    ) async throws(DeviceAccessError) -> DeviceAccess {
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
        // bb's page hands over codes of 1 to 64 characters (`adopt-device`).
        guard (1...64).contains(code.utf8.count), Pairing.isHeaderToken(code) else {
            throw .invalidInput("Enter the sign-in code.")
        }
        guard DeviceAccess.isLabel(label) else {
            throw .invalidInput("A device label must be 1 to 80 characters with no surrounding space.")
        }
        let serverId = try await health(origin: origin, http: http)

        let key: any DeviceSigningKey
        do {
            key = try makeKey()
        } catch {
            throw .key(errorText(error))
        }
        let url = try url(origin: origin, path: redeemPath)
        let body: Data
        do {
            body = try JSONSerialization.data(withJSONObject: ["kind": "device", "code": code, "label": label])
        } catch {
            throw .invalidInput("Could not encode the sign-in request.")
        }
        var data = Data()
        var response: HTTPURLResponse?
        for _ in 0..<2 {
            var request = request("POST", url, body: body)
            request.setValue(try proof(key: key, method: "POST", url: url, accessToken: nil, now: now()), forHTTPHeaderField: "DPoP")
            (data, response) = try await send(request, http: http)
            guard response?.statusCode == 401, errorCode(data) == "invalid_dpop_proof" else { break }
        }
        guard let response else { throw .unreachable("no answer") }
        try check(data, response, signedIn: false)

        guard let answer = try? JSONDecoder().decode(RedeemAnswer.self, from: data) else {
            throw .unreadableAnswer("not {kind, credential, accessToken, accessTokenExpiresAt}")
        }
        guard answer.kind == "device" else { throw .unreadableAnswer("kind is not device") }
        guard answer.credential.deviceBound != false else { throw .unreadableAnswer("credential is not device-bound") }
        do {
            return try DeviceAccess(
                origin: origin,
                serverId: serverId,
                key: key.stored,
                credentialId: answer.credential.id,
                label: label,
                secureOnly: answer.credential.secureOnly,
                accessToken: answer.accessToken,
                accessTokenExpiresAt: date(ms: answer.accessTokenExpiresAt),
                sessionExpiresAt: date(ms: answer.credential.expiresAt),
                renewedAt: now()
            )
        } catch {
            throw .unreadableAnswer(error.message)
        }
    }

    /// Signs out an older in-page browser session on `origin` given its
    /// cookie: one the person made by signing in on bb's own page in the web
    /// view, read from the web view's cookie store before the device's own
    /// cookie replaces it, so it does not linger in bb's Devices list. bb's
    /// sign-out revokes whatever credential the caller is, and a device's
    /// own browser session stands for the device, so the cookie is first
    /// checked (`/access/session`) and left alone when it is
    /// `deviceCredentialId`'s.
    ///
    /// - Parameters:
    ///   - cookieName: The cookie's name, `bb_session_<port>`.
    ///   - value: The cookie's value. A credential: never log it.
    ///   - origin: The server, spelled as ``DeviceAccess/origin(of:)``
    ///     spells it.
    ///   - deviceCredentialId: This device's ``DeviceAccess/credentialId``,
    ///     whose own sessions are never signed out here.
    ///   - http: The transport. Must not follow redirects (``HTTPClient``).
    public static func signOutBrowserSession(
        cookieName: String,
        value: String,
        origin: String,
        keeping deviceCredentialId: String,
        http: any HTTPClient = URLSessionHTTPClient.shared
    ) async throws(DeviceAccessError) -> BrowserSignOutOutcome {
        guard DeviceBrowserSession.isCookieName(cookieName), ConnectSession.isCookieValue(value) else {
            throw .invalidInput("The browser session's cookie is not bb's.")
        }
        let cookie = "\(cookieName)=\(value)"

        var check = request("GET", try url(origin: origin, path: sessionPath))
        check.setValue(cookie, forHTTPHeaderField: "Cookie")
        let (checkData, checkResponse) = try await send(check, http: http)
        try Self.check(checkData, checkResponse, signedIn: false)
        let session = try decodeSession(checkData)
        guard session.authenticated, session.via == "credential", let credentialId = session.credentialId else {
            return .notSignedIn
        }
        guard credentialId != deviceCredentialId else { return .thisDevice }

        var signOut = request("POST", try url(origin: origin, path: signOutPath))
        signOut.setValue(cookie, forHTTPHeaderField: "Cookie")
        let (data, response) = try await send(signOut, http: http)
        // Gone between the check and the sign-out: nothing left to sign out.
        if response.statusCode == 401, errorCode(data) == "unauthenticated" { return .notSignedIn }
        try Self.check(data, response, signedIn: false)
        return try decodeSignedOut(data) ? .signedOut : .notSignedOut
    }

    // MARK: - With a sign-in

    /// Renews the access token now, whatever its expiry, which also moves
    /// the credential's 30-day idle end. Single-flight: callers that arrive
    /// while a renewal runs get its result. The renewed sign-in is stored
    /// before it is returned.
    ///
    /// - Returns: The renewed sign-in.
    /// - Throws: ``DeviceAccessError``: ``DeviceAccessError/signedOut`` when
    ///   bb no longer accepts the sign-in, or when the client was ended
    ///   (``forget()``, ``signOut()``) before the call or while the renewal
    ///   was out; ``DeviceAccessError/storage(_:)`` when the renewal worked
    ///   and the store did not keep it.
    @discardableResult
    public func renew() async throws(DeviceAccessError) -> DeviceAccess {
        // A renewal that has finished stays in `renewal` until the caller
        // that started it runs again, so a client ended in between must not
        // join it and be handed its sign-in.
        guard isActive else { throw .signedOut }
        let result: Result<DeviceAccess, DeviceAccessError>
        if let renewal {
            result = await renewal.value
        } else {
            let task = Task { await self.performRenewal() }
            renewal = task
            result = await task.value
            renewal = nil
        }
        // Ended while this caller waited: the renewal may have succeeded and
        // been stored before that, but its sign-in is handed to no one.
        guard isActive else { throw .signedOut }
        return try result.get()
    }

    /// Renews when the credential was last made or renewed a day ago or
    /// more (``DeviceAccess/isIdleRenewalDue(now:interval:)``). Call it for
    /// every signed-in server when the app comes to the front, so one not
    /// opened in 30 days is still signed in. Returns whether it renewed.
    @discardableResult
    public func renewIfIdle(interval: TimeInterval = DeviceAccess.idleRenewalInterval) async throws(DeviceAccessError) -> Bool {
        guard access.isIdleRenewalDue(now: now(), interval: interval) else { return false }
        try await renew()
        return true
    }

    /// A fresh browser session for a web view: one hour, never extended.
    /// Install it with ``DeviceBrowserSession/cookie(for:)`` and mint the
    /// next before it expires.
    public func mintBrowserSession() async throws(DeviceAccessError) -> DeviceBrowserSession {
        let (data, response) = try await signedSend("POST", path: Self.browserSessionPath)
        try Self.check(data, response)
        guard let answer = try? JSONDecoder().decode(BrowserSessionAnswer.self, from: data) else {
            throw .unreadableAnswer("not {credential, token, cookieName, expiresAt}")
        }
        let expiresAt = Self.date(ms: answer.expiresAt)
        guard expiresAt > now() else { throw .unreadableAnswer("expiresAt is already past") }
        return try DeviceBrowserSession(
            cookieName: answer.cookieName, value: answer.token, expiresAt: expiresAt, credentialId: answer.credential.id
        )
    }

    /// Who bb takes this sign-in to be:
    /// ``AccessSession/isSignedIn(as:)`` with ``DeviceAccess/credentialId``
    /// confirms a fresh sign-in works before it is kept.
    public func session() async throws(DeviceAccessError) -> AccessSession {
        var retried = false
        while true {
            let (data, response) = try await signedSend("GET", path: Self.sessionPath)
            try Self.check(data, response)
            let session = try Self.decodeSession(data)
            // This route answers 200 whatever the token; a problem says why
            // it wasn't taken.
            guard !retried else { return session }
            switch session.problem {
            case "access_token_expired": try await renew()
            case "invalid_dpop_proof": break
            default: return session
            }
            retried = true
        }
    }

    /// Signs this device out of bb: the credential, its browser sessions and
    /// open sockets go at once, and bb's Devices list no longer shows it.
    /// Best effort, before the app removes the stored sign-in. Returns
    /// whether bb no longer accepts the sign-in, which includes one it had
    /// already let go.
    ///
    /// Afterwards the client is forgotten (``forget()``), also when bb
    /// couldn't be told or wouldn't sign it out: the app removes the stored
    /// sign-in next. A client already forgotten can't ask bb any more, so it
    /// answers false.
    @discardableResult
    public func signOut() async throws(DeviceAccessError) -> Bool {
        defer { forget() }
        if isSignedOut { return true }
        guard !isForgotten else { return false }
        do {
            if try await signOutOnce() { return markSignedOut() }
            // A server that doesn't require sign-in takes a token it refuses
            // as an anonymous caller, and answers that nothing was signed
            // out. A renewal says for sure whether the sign-in is live.
            try await renewForRequest()
            return try await signOutOnce() ? markSignedOut() : false
        } catch .signedOut {
            // bb said so (marked where it was read), or `forget` came first.
            return isSignedOut
        }
    }

    /// Ends this client here, at once and for good, whether or not bb has
    /// heard of it: no later call makes a request, and a renewal or request
    /// already out is dropped when it comes back (`.signedOut`), storing and
    /// returning nothing. Call it before removing the stored sign-in, so a
    /// late renewal can't write it back, nor over a newer sign-in to the
    /// same origin. ``signOut()`` does it too.
    public func forget() {
        isForgotten = true
    }

    /// One request to this sign-in's server, signed in as this device: it
    /// carries the access token (`Authorization: DPoP …`) and a fresh proof
    /// (`DPoP`), as bb's own app sends its API requests.
    ///
    /// The token is renewed first when it has under a minute left, and the
    /// request is retried once after `access_token_expired` (with a renewed
    /// token) or `invalid_dpop_proof` (with a fresh proof). Any other answer
    /// is returned as it came, whatever its status: read
    /// `response.statusCode` yourself.
    ///
    /// ```swift
    /// let (data, response) = try await client.send(path: "/api/v1/threads", queryItems: [
    ///     URLQueryItem(name: "limit", value: "20"),
    /// ])
    /// guard response.statusCode == 200 else { … }
    /// ```
    ///
    /// - Parameters:
    ///   - method: The HTTP method. `GET` by default.
    ///   - path: The absolute path on the server, starting with `/`, not
    ///     percent-encoded, and with no `.` or `..` segment. The request
    ///     always goes to the sign-in's own ``DeviceAccess/origin``.
    ///   - queryItems: The query, if any, not percent-encoded. A literal `+`
    ///     is sent as `%2B`, so bb reads it as a plus and not as a space. A
    ///     proof does not cover the query.
    ///   - body: The request's body, if any.
    ///   - contentType: The body's `Content-Type`; JSON by default.
    /// - Returns: The answer's body and head.
    /// - Throws: ``DeviceAccessError``: ``DeviceAccessError/signedOut`` when
    ///   bb no longer accepts the sign-in or the client was ended,
    ///   ``DeviceAccessError/unreachable(_:)`` when no answer arrived (bb
    ///   may still have acted on a request that was sent),
    ///   ``DeviceAccessError/invalidInput(_:)`` for a path that does not
    ///   start with `/` or has a `.` or `..` segment.
    public func send(
        _ method: String = "GET",
        path: String,
        queryItems: [URLQueryItem] = [],
        body: Data? = nil,
        contentType: String = "application/json"
    ) async throws(DeviceAccessError) -> (Data, HTTPURLResponse) {
        let url = try Self.url(origin: access.origin, path: path, queryItems: queryItems)
        return try await signedSend(method, url: url, body: body, contentType: contentType)
    }

    private func signOutOnce() async throws(DeviceAccessError) -> Bool {
        let (data, response) = try await signedSend("POST", path: Self.signOutPath)
        try Self.check(data, response)
        return try Self.decodeSignedOut(data)
    }

    // MARK: - Signed requests

    /// One request carrying the access token and a proof, renewed first
    /// when under 60 s are left. As bb's app does:
    /// `access_token_expired` renews and retries once; `invalid_dpop_proof`
    /// retries once with a fresh proof (a replay or a raced restart);
    /// `unauthenticated` is signed out. On a server that doesn't require
    /// sign-in, a refused token reads as an anonymous caller, and the
    /// device-only routes answer `device_credential_required`: that renews
    /// (which says for sure whether the sign-in is live) and retries once.
    /// Any other answer is the caller's to read.
    private func signedSend(_ method: String, path: String) async throws(DeviceAccessError) -> (Data, HTTPURLResponse) {
        try await signedSend(method, url: try Self.url(origin: access.origin, path: path), body: nil, contentType: "application/json")
    }

    private func signedSend(
        _ method: String, url: URL, body: Data?, contentType: String
    ) async throws(DeviceAccessError) -> (Data, HTTPURLResponse) {
        guard isActive else { throw .signedOut }
        if access.isAccessTokenDue(now: now()) { try await renewForRequest() }
        var renewed = false
        var freshProof = false
        while true {
            let (token, data, response) = try await signedAttempt(method, url: url, body: body, contentType: contentType)
            guard response.statusCode == 401 else { return (data, response) }
            switch Self.errorCode(data) {
            case "access_token_expired" where !renewed, "device_credential_required" where !renewed:
                renewed = true
                // Another caller renewed while this request was out: retry
                // with that token rather than renewing again.
                if access.accessToken == token { try await renewForRequest() }
            case "invalid_dpop_proof" where !freshProof:
                freshProof = true
            case "unauthenticated":
                markSignedOut()
                throw .signedOut
            default:
                return (data, response)
            }
        }
    }

    /// One attempt at a signed request: the token as it is now, a fresh
    /// proof, one send. Returns the token the request carried with bb's
    /// answer.
    ///
    /// The attempt checks for itself that the client is still active,
    /// whatever its caller checked before: the caller has usually waited on
    /// something (a renewal, an earlier attempt), and the client can be
    /// forgotten or signed out by the time it gets here. Nothing between
    /// that check and handing the request to the transport suspends, so a
    /// client that is no longer active signs and sends nothing. Internal,
    /// not private, so that check is tested apart from its callers' own.
    func signedAttempt(
        _ method: String, url: URL, body: Data?, contentType: String
    ) async throws(DeviceAccessError) -> (token: String, data: Data, response: HTTPURLResponse) {
        guard isActive else { throw .signedOut }
        let token = access.accessToken
        var request = Self.request(method, url, body: body, contentType: contentType)
        request.setValue("DPoP \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(
            try Self.proof(key: key, method: method, url: url, accessToken: token, now: now()),
            forHTTPHeaderField: "DPoP"
        )
        let (data, response) = try await Self.send(request, http: http)
        // Forgotten or signed out while the request was out: its answer is
        // no one's any more.
        guard isActive else { throw .signedOut }
        return (token, data, response)
    }

    /// A renewal on the way to a request. One the store didn't keep still
    /// renewed the token in memory, so the request goes ahead
    /// (`storageProblem` says what wasn't kept).
    private func renewForRequest() async throws(DeviceAccessError) {
        do {
            try await renew()
        } catch .storage {
            return
        }
    }

    private func performRenewal() async -> Result<DeviceAccess, DeviceAccessError> {
        do throws(DeviceAccessError) {
            guard isActive else { throw .signedOut }
            let url = try Self.url(origin: access.origin, path: Self.tokenPath)
            var data = Data()
            var response: HTTPURLResponse?
            for _ in 0..<2 {
                var request = Self.request("POST", url)
                request.setValue("DPoP \(access.accessToken)", forHTTPHeaderField: "Authorization")
                // A renewal's proof has no `ath` (bb checks it against no token).
                request.setValue(try Self.proof(key: key, method: "POST", url: url, accessToken: nil, now: now()), forHTTPHeaderField: "DPoP")
                (data, response) = try await Self.send(request, http: http)
                // Signed out or forgotten while the renewal was out (`signOut`,
                // `forget`, or another call told so): never bring the sign-in
                // back, nor store it, nor try again. Nothing below suspends, so
                // the store is written only by a client still active.
                guard isActive else { throw .signedOut }
                guard response?.statusCode == 401, Self.errorCode(data) == "invalid_dpop_proof" else { break }
            }
            guard let response else { throw .unreachable("no answer") }
            if response.statusCode == 401, Self.errorCode(data) == "unauthenticated" {
                markSignedOut()
                throw .signedOut
            }
            try Self.check(data, response)
            guard let answer = try? JSONDecoder().decode(RenewAnswer.self, from: data) else {
                throw .unreadableAnswer("not {accessToken, accessTokenExpiresAt, sessionExpiresAt}")
            }
            let renewed: DeviceAccess
            do {
                renewed = try access.renewed(
                    accessToken: answer.accessToken,
                    accessTokenExpiresAt: Self.date(ms: answer.accessTokenExpiresAt),
                    sessionExpiresAt: Self.date(ms: answer.sessionExpiresAt),
                    at: now()
                )
            } catch {
                throw .unreadableAnswer(error.message)
            }
            access = renewed
            if let store {
                do {
                    try store.save(renewed)
                    storageProblem = nil
                } catch {
                    let problem = "The renewed sign-in for \(renewed.origin) was not kept: \(storeFailureText(error))"
                    storageProblem = problem
                    throw .storage(problem)
                }
            }
            return .success(renewed)
        } catch {
            return .failure(error)
        }
    }

    @discardableResult
    private func markSignedOut() -> Bool {
        isSignedOut = true
        return true
    }

    // MARK: - HTTP

    static func url(origin: String, path: String) throws(DeviceAccessError) -> URL {
        guard DeviceAccess.origin(of: origin) == origin, let url = URL(string: origin + path) else {
            throw .invalidInput("The server's address must be an http or https origin.")
        }
        return url
    }

    /// `path`, with `queryItems`, on `origin`, for a caller's own request.
    /// Built from parts, so nothing in the path can move the request off the
    /// origin or start a query of its own.
    ///
    /// A `.` or `..` segment is refused. bb resolves them before it compares
    /// the request's URL with the proof's `htu` (`new URL(…)` in
    /// `verifyDpopProof`), and the proof names the path as it was sent, so
    /// bb would refuse every such request as `invalid_dpop_proof`.
    static func url(origin: String, path: String, queryItems: [URLQueryItem]) throws(DeviceAccessError) -> URL {
        guard DeviceAccess.origin(of: origin) == origin, var components = URLComponents(string: origin) else {
            throw .invalidInput("The server's address must be an http or https origin.")
        }
        guard path.hasPrefix("/") else { throw .invalidInput("A request's path must start with /.") }
        guard !path.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0 == "." || $0 == ".." }) else {
            throw .invalidInput("A request's path must not have . or .. segments.")
        }
        components.path = path
        components.setQuery(queryItems)
        guard let url = components.url, DeviceAccess.origin(of: url) == origin else {
            throw .invalidInput("A request's path must stay on the signed-in server.")
        }
        return url
    }

    /// A request that carries exactly the headers set on it: no cookie from
    /// any store, and a 10 s timeout.
    static func request(_ method: String, _ url: URL, body: Data? = nil, contentType: String = "application/json") -> URLRequest {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            request.httpBody = body
            request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        return request
    }

    static func proof(key: any DeviceSigningKey, method: String, url: URL, accessToken: String?, now: Date) throws(DeviceAccessError) -> String {
        do {
            return try DPoP.proof(key: key, method: method, url: url, accessToken: accessToken, now: now)
        } catch {
            throw .key(error.message)
        }
    }

    /// One round trip. A transport failure is named by its kind alone
    /// (`transportFailureText`), never by its own text, which may quote the
    /// request: the token, the proof, a query or a body.
    static func send(_ request: URLRequest, http: any HTTPClient) async throws(DeviceAccessError) -> (Data, HTTPURLResponse) {
        do {
            return try await http.send(request)
        } catch {
            throw .unreachable(transportFailureText(error))
        }
    }

    /// Throws unless the answer is a 2xx. `signedIn`: the request carried
    /// this device's sign-in, so `unauthenticated` is about it.
    static func check(_ data: Data, _ response: HTTPURLResponse, signedIn: Bool = true) throws(DeviceAccessError) {
        guard !(200..<300).contains(response.statusCode) else { return }
        throw failure(status: response.statusCode, code: errorCode(data), signedIn: signedIn)
    }

    /// An unsuccessful answer as an error, after any retry: bb's error code
    /// first, then the status. `unauthenticated` is `.signedOut` only for a
    /// request that carried the device's sign-in; anywhere else it is about
    /// something else (a cookie), and the device may well be signed in.
    static func failure(status: Int, code: String?, signedIn: Bool = true) -> DeviceAccessError {
        switch code {
        case "unauthenticated" where signedIn: return .signedOut
        case "credential_requires_https": return .requiresHTTPS
        // Still refused after a fresh proof: out of time, or not this key.
        case "invalid_dpop_proof": return .keyRefused
        case "invalid_pairing_code": return .invalidCode
        case "pairing_rate_limited": return .rateLimited
        default: break
        }
        switch status {
        case 429: return .rateLimited
        case 404: return .notSupported
        default: return .refused(status: status, code: code)
        }
    }

    /// bb's error answer is `{code, message, …}`. Only a code of the shape
    /// bb uses is read, so nothing else from the body reaches a message.
    static func errorCode(_ data: Data) -> String? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let code = object["code"] as? String,
              (1...64).contains(code.count),
              code.allSatisfy({ $0.isASCII && ($0.isLowercase || $0.isNumber || $0 == "_") })
        else { return nil }
        return code
    }

    static func date(ms: Double) -> Date { Date(timeIntervalSince1970: ms / 1000) }

    /// `/health` must answer `{ok: true, serverId}`; returns the id.
    static func health(origin: String, http: any HTTPClient) async throws(DeviceAccessError) -> String {
        let (data, response) = try await send(request("GET", try url(origin: origin, path: healthPath)), http: http)
        try check(data, response)
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any], object["ok"] as? Bool == true else {
            throw .unreadableAnswer("/health is not {ok: true}")
        }
        guard let serverId = object["serverId"] as? String, Pairing.isHeaderToken(serverId) else {
            throw .unreadableAnswer("/health has no serverId")
        }
        return serverId
    }

    static func decodeSession(_ data: Data) throws(DeviceAccessError) -> AccessSession {
        guard let answer = try? JSONDecoder().decode(SessionAnswer.self, from: data) else {
            throw .unreadableAnswer("not {authenticated, via, credentialId, problem, requireSignIn}")
        }
        return AccessSession(
            authenticated: answer.authenticated, via: answer.via, credentialId: answer.credentialId,
            problem: answer.problem, requireSignIn: answer.requireSignIn
        )
    }

    static func decodeSignedOut(_ data: Data) throws(DeviceAccessError) -> Bool {
        guard let answer = try? JSONDecoder().decode(SignOutAnswer.self, from: data) else {
            throw .unreadableAnswer("not {signedOut}")
        }
        return answer.signedOut
    }

    // MARK: - Answers (bb's `packages/server-contract/src/api/access.ts`)

    private struct Credential: Decodable {
        let id: String
        let secureOnly: Bool
        let expiresAt: Double
        let deviceBound: Bool?
    }

    private struct RedeemAnswer: Decodable {
        let kind: String
        let credential: Credential
        let accessToken: String
        let accessTokenExpiresAt: Double
    }

    private struct RenewAnswer: Decodable {
        let accessToken: String
        let accessTokenExpiresAt: Double
        let sessionExpiresAt: Double
    }

    private struct BrowserSessionAnswer: Decodable {
        let credential: Credential
        let token: String
        let cookieName: String
        let expiresAt: Double
    }

    private struct SessionAnswer: Decodable {
        let authenticated: Bool
        let via: String?
        let credentialId: String?
        let problem: String?
        let requireSignIn: Bool
    }

    private struct SignOutAnswer: Decodable {
        let signedOut: Bool
    }
}
