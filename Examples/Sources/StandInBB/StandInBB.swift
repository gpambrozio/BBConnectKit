import BBConnectKit
import Foundation

/// A stand-in for a directly reached bb 0.52.0, for the demo only.
///
/// It listens on 127.0.0.1, on a port the system picks, and answers the
/// routes BBConnectKit's device sign-in uses — `/health` and
/// `/api/v1/access/*` — in the shapes bb sends, checking every DPoP proof
/// the way bb does. It also answers one of bb's API routes,
/// `GET /api/v1/threads`, with two made-up threads in bb's shape (a
/// top-level array), to have something to ask once signed in.
///
/// It is **not bb**: it runs nothing, keeps everything in memory, and every
/// token, code and id it hands out is random and worthless anywhere else.
public final class StandInBB: @unchecked Sendable {
    /// `http://127.0.0.1:<port>`: what to give BBConnectKit as the origin.
    public var origin: String { "http://127.0.0.1:\(port)" }

    private var port: UInt16 = 0
    private var server: LoopbackHTTPServer?
    private let lock = NSLock()
    private let serverId = "srv_standin_" + ProofCheck.random(bytes: 6)
    private var codes: Set<String> = []
    private var devices: [String: Device] = [:]
    private var proofs = ProofCheck()
    private var log: [String] = []

    private struct Device {
        let id: String
        let label: String
        let thumbprint: String
        var accessToken: String
        var accessTokenExpiresAt: Date
        var expiresAt: Date
        var browserSessions: [String: Date] = [:]
    }

    /// What `GET /api/v1/threads` lists here. Made up.
    public static let threads: [[String: String]] = [
        ["id": "thr_demo_1", "title": "A thread on the stand-in bb"],
        ["id": "thr_demo_2", "title": "Another one"],
    ]

    static let accessTokenLifetime: TimeInterval = 3600
    static let credentialLifetime: TimeInterval = 30 * 24 * 3600
    static let browserSessionLifetime: TimeInterval = 3600

    private init() {}

    /// Starts a stand-in bb on loopback.
    public static func start() throws -> StandInBB {
        let bb = StandInBB()
        let server = try LoopbackHTTPServer { [bb] request in bb.answer(request) }
        bb.lock.withLock {
            bb.port = server.port
            bb.server = server
        }
        return bb
    }

    /// Stops listening.
    public func stop() {
        lock.withLock { server }?.stop()
    }

    /// A one-time pairing code, as `bb access pair` or bb's Devices page
    /// would show one.
    public func makePairingCode() -> String {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        let half = { String((0..<5).map { _ in alphabet[Int.random(in: 0..<alphabet.count)] }) }
        let code = half() + "-" + half()
        lock.withLock { _ = codes.insert(code) }
        return code
    }

    /// Revokes every device, as removing them on bb's Devices page would.
    public func revokeAllDevices() {
        lock.withLock { devices.removeAll() }
    }

    /// Makes every access token look expired, as an hour passing would.
    public func expireAccessTokens() {
        lock.withLock {
            for id in devices.keys { devices[id]?.accessTokenExpiresAt = .distantPast }
        }
    }

    /// What bb's Devices page would list: each signed-in device's label.
    public var deviceLabels: [String] {
        lock.withLock { devices.values.map(\.label).sorted() }
    }

    /// Every request answered so far, as `METHOD path → status`. No header
    /// or body is kept, so nothing secret is in it.
    public var requestLog: [String] {
        lock.withLock { log }
    }

    // MARK: - Routes

    private func answer(_ request: HTTPRequest) -> HTTPResponse {
        lock.withLock {
            let response = route(request)
            log.append("\(request.method) \(request.path) → \(response.status)")
            return response
        }
    }

    private func route(_ request: HTTPRequest) -> HTTPResponse {
        switch (request.method, request.path) {
        case ("GET", "/health"):
            return .json(200, ["ok": true, "serverId": serverId])
        case ("GET", "/api/v1/access/session"):
            return session(request)
        case ("POST", "/api/v1/access/pairings/redeem"):
            return redeem(request)
        case ("POST", "/api/v1/access/token"):
            return renew(request)
        case ("POST", "/api/v1/access/device-browser-sessions"):
            return mintBrowserSession(request)
        case ("POST", "/api/v1/access/sign-out"):
            return signOut(request)
        case ("GET", "/api/v1/threads"):
            if case .anonymous(let problem) = caller(request) { return refusal(problem) }
            // bb answers a top-level array (`threadListResponseSchema`).
            return .json(200, array: Self.threads)
        default:
            return Self.error(404, "not_found")
        }
    }

    private func session(_ request: HTTPRequest) -> HTTPResponse {
        switch caller(request) {
        case .device(let id), .browser(let id):
            .json(200, ["authenticated": true, "via": "credential", "credentialId": id, "problem": NSNull(), "requireSignIn": true])
        case .anonymous(let problem):
            .json(200, [
                "authenticated": false, "via": NSNull(), "credentialId": NSNull(),
                "problem": problem ?? NSNull(), "requireSignIn": true,
            ])
        }
    }

    private func redeem(_ request: HTTPRequest) -> HTTPResponse {
        guard let body = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any],
              body["kind"] as? String == "device", let code = body["code"] as? String,
              let label = body["label"] as? String, !label.isEmpty, label.utf16.count <= 80
        else { return Self.error(400, "invalid_request") }
        // The proof first: a refused proof does not spend the code.
        guard let thumbprint = checkProof(request, expectedThumbprint: nil, accessToken: nil) else {
            return Self.error(401, "invalid_dpop_proof")
        }
        guard codes.remove(code) != nil else { return Self.error(401, "invalid_pairing_code") }
        let now = Date()
        let device = Device(
            id: "acc_" + ProofCheck.random(bytes: 9), label: label, thumbprint: thumbprint,
            accessToken: Self.makeAccessToken(), accessTokenExpiresAt: now.addingTimeInterval(Self.accessTokenLifetime),
            expiresAt: now.addingTimeInterval(Self.credentialLifetime)
        )
        devices[device.id] = device
        return .json(200, [
            "kind": "device",
            "credential": Self.credential(device.id, expiresAt: device.expiresAt),
            "accessToken": device.accessToken,
            "accessTokenExpiresAt": Self.milliseconds(device.accessTokenExpiresAt),
        ])
    }

    /// A renewal presents the latest token, expired or not, and a proof
    /// without `ath` from the key the credential is bound to.
    private func renew(_ request: HTTPRequest) -> HTTPResponse {
        guard let token = Self.presentedToken(request),
              var device = devices.values.first(where: { $0.accessToken == token })
        else { return Self.error(401, "unauthenticated") }
        guard checkProof(request, expectedThumbprint: device.thumbprint, accessToken: nil) != nil else {
            return Self.error(401, "invalid_dpop_proof")
        }
        let now = Date()
        device.accessToken = Self.makeAccessToken()
        device.accessTokenExpiresAt = now.addingTimeInterval(Self.accessTokenLifetime)
        device.expiresAt = now.addingTimeInterval(Self.credentialLifetime)
        devices[device.id] = device
        return .json(200, [
            "accessToken": device.accessToken,
            "accessTokenExpiresAt": Self.milliseconds(device.accessTokenExpiresAt),
            "sessionExpiresAt": Self.milliseconds(device.expiresAt),
        ])
    }

    private func mintBrowserSession(_ request: HTTPRequest) -> HTTPResponse {
        // Only a device mints one: a browser session cannot mint another.
        let id: String
        switch caller(request) {
        case .device(let device): id = device
        case .browser, .anonymous(problem: nil): return Self.error(401, "device_credential_required")
        case .anonymous(problem: let problem?): return Self.error(401, problem)
        }
        let value = "bbs_" + ProofCheck.random(bytes: 24)
        let expiresAt = Date().addingTimeInterval(Self.browserSessionLifetime)
        devices[id]?.browserSessions[value] = expiresAt
        return .json(200, [
            "credential": Self.credential("acc_" + ProofCheck.random(bytes: 9), expiresAt: expiresAt),
            "token": value,
            "cookieName": "bb_session_\(port)",
            "expiresAt": Self.milliseconds(expiresAt),
        ])
    }

    private func signOut(_ request: HTTPRequest) -> HTTPResponse {
        switch caller(request) {
        case .device(let id), .browser(let id):
            devices[id] = nil
            return .json(200, ["signedOut": true])
        case .anonymous(let problem):
            return refusal(problem)
        }
    }

    // MARK: - Who is asking

    private enum Caller {
        /// A device, by its access token and a proof bound to it.
        case device(String)
        /// One of a device's browser sessions, by its cookie.
        case browser(String)
        /// No one this server knows; with why a credential was not taken.
        case anonymous(problem: String?)
    }

    private func caller(_ request: HTTPRequest) -> Caller {
        if let token = Self.presentedToken(request) {
            guard let device = devices.values.first(where: { $0.accessToken == token }) else { return .anonymous(problem: nil) }
            guard device.accessTokenExpiresAt > Date() else { return .anonymous(problem: "access_token_expired") }
            guard checkProof(request, expectedThumbprint: device.thumbprint, accessToken: token) != nil else {
                return .anonymous(problem: "invalid_dpop_proof")
            }
            return .device(device.id)
        }
        let cookieName = "bb_session_\(port)="
        for cookie in (request.headers["cookie"] ?? "").split(separator: ";") {
            let cookie = cookie.trimmingCharacters(in: .whitespaces)
            guard cookie.hasPrefix(cookieName) else { continue }
            let value = String(cookie.dropFirst(cookieName.count))
            if let device = devices.values.first(where: { ($0.browserSessions[value] ?? .distantPast) > Date() }) {
                return .browser(device.id)
            }
        }
        return .anonymous(problem: nil)
    }

    private func refusal(_ problem: String?) -> HTTPResponse {
        Self.error(401, problem ?? "unauthenticated")
    }

    private static func presentedToken(_ request: HTTPRequest) -> String? {
        guard let authorization = request.headers["authorization"], authorization.hasPrefix("DPoP ") else { return nil }
        return String(authorization.dropFirst("DPoP ".count))
    }

    /// The thumbprint of the key that signed the request's proof, or nil
    /// when the proof is not good for this request.
    private func checkProof(_ request: HTTPRequest, expectedThumbprint: String?, accessToken: String?) -> String? {
        guard let host = request.headers["host"], let url = URL(string: "http://\(host)\(request.path)") else { return nil }
        return try? proofs.verify(
            proof: request.headers["dpop"], method: request.method, url: url,
            expectedThumbprint: expectedThumbprint, accessToken: accessToken, now: Date()
        ).get()
    }

    // MARK: - Shapes

    private static func makeAccessToken() -> String {
        "bbt_" + ProofCheck.random(bytes: 24) + "." + ProofCheck.random(bytes: 16)
    }

    private static func credential(_ id: String, expiresAt: Date) -> [String: Any] {
        ["id": id, "secureOnly": false, "deviceBound": true, "expiresAt": milliseconds(expiresAt)]
    }

    private static func milliseconds(_ date: Date) -> Double {
        (date.timeIntervalSince1970 * 1000).rounded()
    }

    /// bb's error answer: `{code, message}`.
    private static func error(_ status: Int, _ code: String) -> HTTPResponse {
        .json(status, ["code": code, "message": "The stand-in bb refused the request."])
    }
}
