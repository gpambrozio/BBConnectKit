import Foundation
import Testing
@testable import BBConnectKit

/// The redeem / renew / mint / sign-out client against scripted answers in
/// the shapes bb 0.52.0 sends (`packages/server-contract/src/api/access.ts`,
/// `apps/server/src/routes/access.ts`). Every proof the client sends is put
/// through `BBProofVerifier`, bb's own rules. Values are fake.
struct DeviceAccessClientTests {
    typealias F = DeviceFixtures

    static let health = #"{"ok":true,"serverId":"srv_test"}"#
    static let expiresMs = (F.now.timeIntervalSince1970 + 3600) * 1000
    static let sessionMs = (F.now.timeIntervalSince1970 + 30 * 86_400) * 1000

    static func credential(id: String = "acc_test", kind: String = "device", expiresAt: Double = sessionMs) -> String {
        #"{"id":"\#(id)","kind":"\#(kind)","label":"Duo · bb shell","origin":"http://127.0.0.1:48886","secureOnly":false,"createdAt":1,"lastUsedAt":1,"expiresAt":\#(expiresAt),"deviceBound":true,"current":true}"#
    }

    static let redeemed = #"{"kind":"device","credential":\#(credential()),"accessToken":"\#(F.token)","accessTokenExpiresAt":\#(expiresMs)}"#
    static let renewedToken = "bbt_renewed.mac"
    static let renewed = #"{"accessToken":"\#(renewedToken)","accessTokenExpiresAt":\#(expiresMs + 1000),"sessionExpiresAt":\#(sessionMs + 1000)}"#
    static let cookieValue = "bbs_" + String(repeating: "AbC-_9", count: 8)
    static let browserSession = #"{"credential":\#(credential(id: "acc_child", kind: "device-browser", expiresAt: expiresMs)),"token":"\#(cookieValue)","cookieName":"bb_session_48886","expiresAt":\#(expiresMs)}"#

    static func session(authenticated: Bool, via: String?, credentialId: String?, problem: String? = nil, requireSignIn: Bool = true) -> String {
        func json(_ value: String?) -> String { value.map { "\"\($0)\"" } ?? "null" }
        return #"{"authenticated":\#(authenticated),"via":\#(json(via)),"credentialId":\#(json(credentialId)),"problem":\#(json(problem)),"requireSignIn":\#(requireSignIn)}"#
    }

    static func redeem(_ http: ScriptedHTTPClient, code: String = "ABCDE-FGHJK", label: String = "Duo · bb shell") async throws(DeviceAccessError) -> DeviceAccess {
        try await DeviceAccessClient.redeem(
            code: code, origin: F.origin, label: label, http: http, makeKey: { SoftwareDeviceKey() }, now: { F.now }
        )
    }

    static func client(
        _ http: ScriptedHTTPClient,
        store: FakeDeviceAccessStore? = FakeDeviceAccessStore(),
        tokenExpiresAt: Date = F.now.addingTimeInterval(3600),
        renewedAt: Date = F.now
    ) throws -> (DeviceAccessClient, DeviceAccess) {
        let access = try F.access(tokenExpiresAt: tokenExpiresAt, renewedAt: renewedAt)
        return (try DeviceAccessClient(access: access, store: store, http: http, now: { F.now }), access)
    }

    static func result<T>(_ body: () async throws(DeviceAccessError) -> T) async -> Result<T, DeviceAccessError> {
        do throws(DeviceAccessError) {
            return .success(try await body())
        } catch {
            return .failure(error)
        }
    }

    // MARK: - Probe

    @Test("probe: no access routes is a bb without device sign-in")
    func probeOldBB() async throws {
        let http = ScriptedHTTPClient()
        #expect(try await DeviceAccessClient.probe(origin: F.origin, http: http) == .noDeviceSignIn)
        #expect(await http.paths == ["/api/v1/access/session"])
    }

    @Test("probe: a 0.52 server's session says whether a code is needed")
    func probeSession() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/session", Self.session(authenticated: false, via: nil, credentialId: nil))
        let probe = try await DeviceAccessClient.probe(origin: F.origin, http: http)
        #expect(probe == .session(AccessSession(authenticated: false, via: nil, credentialId: nil, problem: nil, requireSignIn: true)))
        let request = try #require(await http.requests.first)
        #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(request.value(forHTTPHeaderField: "DPoP") == nil)
    }

    @Test("probe: a server error is transient")
    func probeServerError() async {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/session", status: 503, "{}")
        let result = await Self.result { () throws(DeviceAccessError) in try await DeviceAccessClient.probe(origin: F.origin, http: http) }
        #expect(result == .failure(.refused(status: 503, code: nil)))
        #expect(DeviceAccessError.refused(status: 503, code: nil).isTransient)
    }

    // MARK: - Redeem

    @Test("redeem reads /health, then posts the code as a device with a proof from a new key")
    func redeemSends() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/health", Self.health)
        await http.answer("/api/v1/access/pairings/redeem", Self.redeemed)
        let access = try await Self.redeem(http, code: "  ABCDE-FGHJK\n")

        #expect(await http.paths == ["/health", "/api/v1/access/pairings/redeem"])
        let request = try #require(await http.requests.last)
        #expect(request.url?.absoluteString == "http://127.0.0.1:48886/api/v1/access/pairings/redeem")
        #expect(request.httpMethod == "POST")
        #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(request.value(forHTTPHeaderField: "Cookie") == nil)
        #expect(request.httpShouldHandleCookies == false)
        let body = try #require(request.httpBody.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: String] })
        #expect(body == ["kind": "device", "code": "ABCDE-FGHJK", "label": "Duo · bb shell"])

        var verifier = BBProofVerifier()
        let proof = try verifier.verify(request, expectedJkt: nil, accessToken: nil, now: F.now).get()
        #expect(proof.ath == nil)
        let key = try DeviceKeys.restore(access.key)
        #expect(proof.jkt == DPoP.thumbprint(key.publicKey))

        #expect(access.origin == F.origin)
        #expect(access.serverId == "srv_test")
        #expect(access.credentialId == "acc_test")
        #expect(access.accessToken == F.token)
        #expect(access.accessTokenExpiresAt == F.now.addingTimeInterval(3600))
        #expect(access.sessionExpiresAt == F.now.addingTimeInterval(30 * 86_400))
        #expect(access.renewedAt == F.now)
        #expect(access.label == "Duo · bb shell")
        #expect(!access.secureOnly)
    }

    @Test(
        "redeem maps bb's refusals",
        arguments: [
            (401, bbError("invalid_pairing_code"), DeviceAccessError.invalidCode),
            (429, bbError("pairing_rate_limited"), .rateLimited),
            (429, "{}", .rateLimited),
            (401, bbError("invalid_dpop_proof"), .keyRefused),
            (404, "{}", .notSupported),
            (400, bbError("invalid_request"), .refused(status: 400, code: "invalid_request")),
            (307, "", .refused(status: 307, code: nil)),
            (500, "oops", .refused(status: 500, code: nil)),
        ]
    )
    func redeemRefusals(status: Int, body: String, error: DeviceAccessError) async {
        let http = ScriptedHTTPClient()
        await http.answer("/health", Self.health)
        await http.answer("/api/v1/access/pairings/redeem", status: status, body)
        #expect(await Self.result { () throws(DeviceAccessError) in try await Self.redeem(http) } == .failure(error))
    }

    @Test("a refused proof is retried once with a fresh one; bb doesn't spend the code on it")
    func redeemRetriesProof() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/health", Self.health)
        await http.script("/api/v1/access/pairings/redeem", .json(401, bbError("invalid_dpop_proof")), .json(200, Self.redeemed))
        _ = try await Self.redeem(http)
        let requests = await http.requests.filter { $0.url?.path() == "/api/v1/access/pairings/redeem" }
        #expect(requests.count == 2)
        var verifier = BBProofVerifier()
        for request in requests {
            #expect(throws: Never.self) { try verifier.verify(request, expectedJkt: nil, accessToken: nil, now: F.now).get() }
        }
    }

    @Test("redeem refuses bad input before any request")
    func redeemInput() async {
        let http = ScriptedHTTPClient()
        for (code, label) in [("", "Duo · bb shell"), ("   ", "Duo · bb shell"), ("AB CD", "Duo · bb shell"), (String(repeating: "A", count: 65), "Duo · bb shell"), ("ABCDE", String(repeating: "x", count: 81))] {
            let result = await Self.result { () throws(DeviceAccessError) in try await Self.redeem(http, code: code, label: label) }
            guard case .failure(.invalidInput) = result else {
                Issue.record("accepted code \(code.count) chars, label \(label.count) chars")
                continue
            }
        }
        let wrongOrigin = await Self.result { () throws(DeviceAccessError) in
            try await DeviceAccessClient.redeem(code: "ABCDE", origin: "http://127.0.0.1:48886/path", label: "x", http: http, makeKey: { SoftwareDeviceKey() })
        }
        guard case .failure(.invalidInput) = wrongOrigin else { Issue.record("accepted a URL with a path"); return }
        #expect(await http.requests.isEmpty)
    }

    @Test("a server whose /health isn't bb's is found out before the code is spent")
    func redeemHealth() async {
        for body in [#"{"ok":true}"#, #"{"ok":false,"serverId":"srv"}"#, "<html>"] {
            let http = ScriptedHTTPClient()
            await http.answer("/health", body)
            let result = await Self.result { () throws(DeviceAccessError) in try await Self.redeem(http) }
            guard case .failure(.unreadableAnswer) = result else { Issue.record("accepted /health \(body)"); continue }
            #expect(await http.paths == ["/health"])
        }
    }

    @Test("a redeem answer that isn't a device sign-in is refused, naming the problem without the token")
    func redeemAnswerShape() async {
        let answers = [
            #"{"kind":"browser","credential":\#(Self.credential())}"#,
            #"{"kind":"device","credential":\#(Self.credential()),"accessToken":"bbs_not-a-device-token","accessTokenExpiresAt":1}"#,
            #"{"kind":"device","accessToken":"\#(F.token)"}"#,
        ]
        for answer in answers {
            let http = ScriptedHTTPClient()
            await http.answer("/health", Self.health)
            await http.answer("/api/v1/access/pairings/redeem", answer)
            let result = await Self.result { () throws(DeviceAccessError) in try await Self.redeem(http) }
            guard case .failure(let error) = result, case .unreadableAnswer = error else { Issue.record("accepted \(answer)"); continue }
            #expect(!error.message.contains("bbs_"))
            #expect(!error.message.contains(F.token))
        }
    }

    @Test("a transport failure's text is scrubbed of the code")
    func redeemScrubsCode() async {
        let http = ScriptedHTTPClient()
        await http.answer("/health", Self.health)
        await http.script("/api/v1/access/pairings/redeem", .failure(CredentialEchoingError(credential: "ABCDE-FGHJK")))
        let result = await Self.result { () throws(DeviceAccessError) in try await Self.redeem(http) }
        guard case .failure(let error) = result, case .unreachable = error else { Issue.record("not unreachable"); return }
        #expect(!error.message.contains("ABCDE-FGHJK"))
        #expect(error.isTransient)
    }

    // MARK: - Renew

    @Test("renew presents the token with a proof without ath, and stores what comes back")
    func renewSends() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        let store = FakeDeviceAccessStore()
        let (client, old) = try Self.client(http, store: store, renewedAt: F.now.addingTimeInterval(-3600))
        let renewed = try await client.renew()

        let request = try #require(await http.requests.first)
        #expect(request.httpMethod == "POST")
        #expect(request.value(forHTTPHeaderField: "Authorization") == "DPoP \(F.token)")
        var verifier = BBProofVerifier()
        let key = try DeviceKeys.restore(old.key)
        let proof = try verifier.verify(request, expectedJkt: DPoP.thumbprint(key.publicKey), accessToken: nil, now: F.now).get()
        #expect(proof.ath == nil)

        #expect(renewed.accessToken == Self.renewedToken)
        #expect(renewed.accessTokenExpiresAt == F.now.addingTimeInterval(3601))
        #expect(renewed.sessionExpiresAt == F.now.addingTimeInterval(30 * 86_400 + 1))
        #expect(renewed.renewedAt == F.now)
        #expect(renewed.key == old.key)
        #expect(renewed.credentialId == old.credentialId)
        #expect(await client.access == renewed)
        #expect(try store.load(origin: F.origin) == renewed)
    }

    @Test(
        "renew maps bb's refusals",
        arguments: [
            (401, bbError("unauthenticated"), DeviceAccessError.signedOut),
            (401, bbError("credential_requires_https"), .requiresHTTPS),
            (401, bbError("invalid_dpop_proof"), .keyRefused),
            (502, "", .refused(status: 502, code: nil)),
        ]
    )
    func renewRefusals(status: Int, body: String, error: DeviceAccessError) async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", status: status, body)
        let store = FakeDeviceAccessStore()
        let (client, _) = try Self.client(http, store: store)
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.renew() } == .failure(error))
        #expect(store.saveCount == 0)
        #expect(await client.isSignedOut == (error == .signedOut))
    }

    @Test("a renewal's refused proof is retried once with a fresh one")
    func renewRetriesProof() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/access/token", .json(401, bbError("invalid_dpop_proof")), .json(200, Self.renewed))
        let (client, _) = try Self.client(http)
        #expect(try await client.renew().accessToken == Self.renewedToken)
        #expect(await http.requests.count == 2)
        let proofs = await http.requests.map { $0.value(forHTTPHeaderField: "DPoP") }
        #expect(proofs[0] != proofs[1])
    }

    @Test("once signed out, the client makes no more requests")
    func signedOutIsFinal() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", status: 401, bbError("unauthenticated"))
        let (client, _) = try Self.client(http)
        _ = await Self.result { () throws(DeviceAccessError) in try await client.renew() }
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() } == .failure(.signedOut))
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.renew() } == .failure(.signedOut))
        #expect(await http.requests.count == 1)
    }

    @Test("two callers renewing at once share one renewal")
    func renewIsSingleFlight() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.setDelay(.milliseconds(100))
        let (client, _) = try Self.client(http)
        async let first = client.renew()
        async let second = client.renew()
        let (a, b) = try await (first, second)
        #expect(a == b)
        #expect(await http.requests.count == 1)
    }

    @Test("a renewal the Keychain didn't keep still counts in memory, and says so")
    func renewStorageFailure() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        let store = FakeDeviceAccessStore()
        store.failSave("disk full")
        let (client, _) = try Self.client(http, store: store)
        let result = await Self.result { () throws(DeviceAccessError) in try await client.renew() }
        guard case .failure(.storage(let message)) = result else { Issue.record("not a storage error"); return }
        // The store's error is named by its type and code; its own text
        // ("disk full") is not used.
        #expect(message == Self.notKept)
        #expect(await client.storageProblem == Self.notKept)
        #expect(await client.access.accessToken == Self.renewedToken)
    }

    /// What a renewal says when `FakeDeviceAccessStore` refuses to save.
    static let notKept = "The renewed sign-in for \(F.origin) was not kept: the store failed (Failure, code 1)."

    @Test(
        "a custom store's error that quotes the sign-in it was given reaches neither the error nor storageProblem",
        arguments: EchoingDeviceAccessStore.Shape.allCases
    )
    func storeFailureEchoesNothing(shape: EchoingDeviceAccessStore.Shape) async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        let access = try F.access()
        let client = try DeviceAccessClient(access: access, store: EchoingDeviceAccessStore(shape: shape), http: http, now: { F.now })

        let result = await Self.result { () throws(DeviceAccessError) in try await client.renew() }
        guard case .failure(let error) = result, case .storage(let detail) = error else {
            Issue.record("not a storage error")
            return
        }
        let problem = try #require(await client.storageProblem)
        let renewed = await client.access
        let row = String(decoding: try JSONEncoder().encode(renewed), as: UTF8.self)
        let secrets = [EchoingDeviceAccessStore.marker, Self.renewedToken, F.token, row, "could not write"]
        // Booleans only: a failure here must not print what leaked.
        let shown = everyRendering(of: error) + "\n" + problem
        let leaked = secrets.contains { shown.contains($0) }
        #expect(!leaked)
        // Both say the same thing, and what they say is the kit's own words.
        #expect(detail == problem)
        let named = problem.hasPrefix("The renewed sign-in for \(F.origin) was not kept: the store failed (")
        #expect(named)
        // The renewal itself worked.
        #expect(renewed.accessToken == Self.renewedToken)
    }

    /// A store's error as the documentation recommends one: the operation
    /// that failed and a code, and nothing of what was being stored.
    struct CodedStoreError: CustomNSError {
        let operation: String
        let errorCode: Int
    }

    @Test("each kind of custom store error is named by its type and code")
    func storeFailureNames() {
        #expect(storeFailureText(CodedStoreError(operation: "save", errorCode: 19)) == "the store failed (CodedStoreError, code 19).")
        #expect(storeFailureText(EchoingDeviceAccessStore.EchoedMessage(message: "x")) == "the store failed (EchoedMessage, code 1).")
        #expect(storeFailureText(NSError(domain: "SQLite", code: 19, userInfo: [NSLocalizedDescriptionKey: "x"])) == "the store failed (NSError, code 19).")
        // A system domain is named: the code means nothing without it.
        #expect(storeFailureText(CocoaError(.fileWriteOutOfSpace)) == "the store failed (NSCocoaErrorDomain, code 640).")
        #expect(storeFailureText(POSIXError(.ENOSPC)) == "the store failed (NSPOSIXErrorDomain, code 28).")
        #expect(storeFailureText(EchoingDeviceAccessStore.EchoedPayload.constraintFailed("x")) == "the store failed (EchoedPayload, code 0).")
    }

    @Test("the Keychain store's own error keeps its message: an OSStatus and what was being done")
    func keychainStoreFailureIsKept() async throws {
        struct LockedKeychainStore: DeviceAccessStore {
            static let failure = KeychainDeviceAccessStoreError.status(errSecInteractionNotAllowed, operation: .save)
            func loadAll() throws -> StoredDeviceAccesses { StoredDeviceAccesses() }
            func load(origin: String) throws -> DeviceAccess? { nil }
            func save(_ access: DeviceAccess) throws { throw Self.failure }
            func delete(origin: String) throws {}
        }
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        let client = try DeviceAccessClient(access: try F.access(), store: LockedKeychainStore(), http: http, now: { F.now })

        let result = await Self.result { () throws(DeviceAccessError) in try await client.renew() }
        let expected = "The renewed sign-in for \(F.origin) was not kept: \(LockedKeychainStore.failure.message)"
        #expect(expected.contains("Could not save a device sign-in in the Keychain"))
        #expect(expected.contains("(OSStatus \(errSecInteractionNotAllowed))"))
        #expect(result == .failure(.storage(expected)))
        #expect(await client.storageProblem == expected)
    }

    @Test("renewIfIdle renews a day after the last renewal, and not before (Q6)")
    func renewIfIdle() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        let (fresh, _) = try Self.client(http, renewedAt: F.now.addingTimeInterval(-3600))
        #expect(try await fresh.renewIfIdle() == false)
        #expect(await http.requests.isEmpty)
        let (idle, _) = try Self.client(http, renewedAt: F.now.addingTimeInterval(-86_400))
        #expect(try await idle.renewIfIdle() == true)
        #expect(await http.requests.count == 1)
        #expect(await idle.access.renewedAt == F.now)
    }

    // MARK: - Browser session

    @Test("mint sends the token with a proof bound to it, and gives back the cookie")
    func mintSends() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/device-browser-sessions", Self.browserSession)
        let (client, access) = try Self.client(http)
        let session = try await client.mintBrowserSession()

        let request = try #require(await http.requests.first)
        #expect(request.url?.absoluteString == "http://127.0.0.1:48886/api/v1/access/device-browser-sessions")
        #expect(request.httpMethod == "POST")
        #expect(request.value(forHTTPHeaderField: "Authorization") == "DPoP \(F.token)")
        #expect(request.value(forHTTPHeaderField: "Cookie") == nil)
        var verifier = BBProofVerifier()
        let key = try DeviceKeys.restore(access.key)
        #expect(throws: Never.self) {
            try verifier.verify(request, expectedJkt: DPoP.thumbprint(key.publicKey), accessToken: F.token, now: F.now).get()
        }

        #expect(session.cookieName == "bb_session_48886")
        #expect(session.value == Self.cookieValue)
        #expect(session.expiresAt == F.now.addingTimeInterval(3600))
        #expect(session.credentialId == "acc_child")
        #expect(!session.description.contains(Self.cookieValue))
        var dumped = ""
        dump(session, to: &dumped)
        #expect(!dumped.contains(Self.cookieValue))
    }

    @Test("a token with under 60 s left is renewed before the mint")
    func mintRenewsFirst() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.answer("/api/v1/access/device-browser-sessions", Self.browserSession)
        let (client, access) = try Self.client(http, tokenExpiresAt: F.now.addingTimeInterval(30))
        _ = try await client.mintBrowserSession()
        #expect(await http.paths == ["/api/v1/access/token", "/api/v1/access/device-browser-sessions"])
        let mint = try #require(await http.requests.last)
        #expect(mint.value(forHTTPHeaderField: "Authorization") == "DPoP \(Self.renewedToken)")
        var verifier = BBProofVerifier()
        let key = try DeviceKeys.restore(access.key)
        #expect(throws: Never.self) {
            try verifier.verify(mint, expectedJkt: DPoP.thumbprint(key.publicKey), accessToken: Self.renewedToken, now: F.now).get()
        }
    }

    @Test(
        "an expired token, or one an open server didn't take, renews and retries once",
        arguments: ["access_token_expired", "device_credential_required"]
    )
    func mintRenewsOnRefusal(code: String) async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.script("/api/v1/access/device-browser-sessions", .json(401, bbError(code)), .json(200, Self.browserSession))
        let (client, _) = try Self.client(http)
        _ = try await client.mintBrowserSession()
        #expect(await http.paths == ["/api/v1/access/device-browser-sessions", "/api/v1/access/token", "/api/v1/access/device-browser-sessions"])
    }

    @Test("a refused proof is retried once with a fresh proof; twice is the clock")
    func mintRetriesProof() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/access/device-browser-sessions", .json(401, bbError("invalid_dpop_proof")), .json(200, Self.browserSession))
        let (client, _) = try Self.client(http)
        _ = try await client.mintBrowserSession()
        let proofs = await http.requests.map { $0.value(forHTTPHeaderField: "DPoP") }
        #expect(proofs.count == 2 && proofs[0] != proofs[1])

        let refusing = ScriptedHTTPClient()
        await refusing.answer("/api/v1/access/device-browser-sessions", status: 401, bbError("invalid_dpop_proof"))
        let (other, _) = try Self.client(refusing)
        #expect(await Self.result { () throws(DeviceAccessError) in try await other.mintBrowserSession() } == .failure(.keyRefused))
        #expect(await refusing.requests.count == 2)
    }

    @Test("a revoked device is signed out")
    func mintSignedOut() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/device-browser-sessions", status: 401, bbError("unauthenticated"))
        let (client, _) = try Self.client(http)
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() } == .failure(.signedOut))
        #expect(await client.isSignedOut)
    }

    @Test("an open server that renews but still won't take the token is a refusal, not the clock")
    func mintDeviceRequiredTwice() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.answer("/api/v1/access/device-browser-sessions", status: 401, bbError("device_credential_required"))
        let (client, _) = try Self.client(http)
        #expect(
            await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() }
                == .failure(.refused(status: 401, code: "device_credential_required"))
        )
        #expect(await !client.isSignedOut)
    }

    @Test("a redirect is a refusal, never followed")
    func mintRedirect() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/device-browser-sessions", status: 307, "")
        let (client, _) = try Self.client(http)
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() } == .failure(.refused(status: 307, code: nil)))
        #expect(await http.requests.count == 1)
    }

    @Test("a session cookie that isn't bb's is refused, naming the field")
    func mintAnswerShape() async throws {
        let answers = [
            Self.browserSession.replacingOccurrences(of: "bb_session_48886", with: "other_cookie"),
            Self.browserSession.replacingOccurrences(of: Self.cookieValue, with: "bad;value"),
            Self.browserSession.replacingOccurrences(of: "\"expiresAt\":\(Self.expiresMs)}", with: "\"expiresAt\":1}"),
        ]
        for answer in answers {
            let http = ScriptedHTTPClient()
            await http.answer("/api/v1/access/device-browser-sessions", answer)
            let (client, _) = try Self.client(http)
            let result = await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() }
            guard case .failure(let error) = result, case .unreadableAnswer = error else { Issue.record("accepted an answer"); continue }
            #expect(!error.message.contains(Self.cookieValue))
        }
    }

    @Test("the cookie is HttpOnly on the host, and Secure only over https")
    func cookieProperties() throws {
        let session = try DeviceBrowserSession(cookieName: "bb_session_48886", value: Self.cookieValue, expiresAt: F.now, credentialId: "acc_child")
        let http = try #require(session.cookie(for: "http://127.0.0.1:48886"))
        #expect(http.name == "bb_session_48886")
        #expect(http.value == Self.cookieValue)
        #expect(http.domain == "127.0.0.1")
        #expect(http.path == "/")
        #expect(http.isHTTPOnly)
        #expect(!http.isSecure)
        #expect(http.expiresDate == F.now)
        let https = try #require(session.cookie(for: "https://mini.example.ts.net"))
        #expect(https.isSecure)
        #expect(https.domain == "mini.example.ts.net")
        #expect(session.cookie(for: "ftp://x") == nil)
    }

    // MARK: - Session and sign-out

    @Test("session() says whether bb takes the sign-in, renewing on an expired token")
    func sessionChecks() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.script(
            "/api/v1/access/session",
            .json(200, Self.session(authenticated: false, via: nil, credentialId: nil, problem: "access_token_expired")),
            .json(200, Self.session(authenticated: true, via: "credential", credentialId: "acc_test"))
        )
        let (client, _) = try Self.client(http)
        let session = try await client.session()
        #expect(session.isSignedIn(as: "acc_test"))
        #expect(!session.isSignedIn(as: "acc_other"))
        #expect(!AccessSession(authenticated: true, via: "open", credentialId: nil, problem: nil, requireSignIn: false).isSignedIn(as: "acc_test"))
        #expect(await http.paths == ["/api/v1/access/session", "/api/v1/access/token", "/api/v1/access/session"])
    }

    @Test("signOut posts with the device's token and proof, and the client is then signed out")
    func signOut() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/sign-out", #"{"signedOut":true}"#)
        let (client, access) = try Self.client(http)
        #expect(try await client.signOut())
        #expect(await client.isSignedOut)
        let request = try #require(await http.requests.first)
        #expect(request.httpMethod == "POST")
        var verifier = BBProofVerifier()
        let key = try DeviceKeys.restore(access.key)
        #expect(throws: Never.self) {
            try verifier.verify(request, expectedJkt: DPoP.thumbprint(key.publicKey), accessToken: F.token, now: F.now).get()
        }
        #expect(try await client.signOut())
        #expect(await http.requests.count == 1)
    }

    @Test("an open server's signedOut: false renews to find out, then tries once more")
    func signOutNotTaken() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.script("/api/v1/access/sign-out", .json(200, #"{"signedOut":false}"#), .json(200, #"{"signedOut":true}"#))
        let (client, _) = try Self.client(http)
        #expect(try await client.signOut())
        #expect(await http.paths == ["/api/v1/access/sign-out", "/api/v1/access/token", "/api/v1/access/sign-out"])
    }

    @Test("signing out a device bb already let go counts as signed out")
    func signOutAlreadyGone() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", status: 401, bbError("unauthenticated"))
        await http.answer("/api/v1/access/sign-out", #"{"signedOut":false}"#)
        let (client, _) = try Self.client(http)
        #expect(try await client.signOut())
        #expect(await client.isSignedOut)
    }

    @Test("an unreachable server is an error the caller can ignore (Q4: best effort)")
    func signOutUnreachable() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/access/sign-out", .failure(URLError(.notConnectedToInternet)))
        let (client, _) = try Self.client(http)
        let result = await Self.result { () throws(DeviceAccessError) in try await client.signOut() }
        guard case .failure(let error) = result else { Issue.record("signed out"); return }
        #expect(error.isTransient)
        #expect(await !client.isSignedOut)
        // Ended here all the same: the app forgets the host next (Q4).
        #expect(await !client.isActive)
    }

    // MARK: - An older in-page browser session (Q8)

    static let oldCookie = "bbs_" + String(repeating: "old", count: 10)

    static func signOutOld(_ http: ScriptedHTTPClient) async throws(DeviceAccessError) -> BrowserSignOutOutcome {
        try await DeviceAccessClient.signOutBrowserSession(
            cookieName: "bb_session_48886", value: oldCookie, origin: F.origin, keeping: "acc_test", http: http
        )
    }

    @Test("an older browser session is checked, then signed out with its own cookie")
    func browserSignOut() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/session", Self.session(authenticated: true, via: "credential", credentialId: "acc_browser"))
        await http.answer("/api/v1/access/sign-out", #"{"signedOut":true}"#)
        #expect(try await Self.signOutOld(http) == .signedOut)
        #expect(await http.paths == ["/api/v1/access/session", "/api/v1/access/sign-out"])
        for request in await http.requests {
            #expect(request.value(forHTTPHeaderField: "Cookie") == "bb_session_48886=\(Self.oldCookie)")
            #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
            #expect(request.value(forHTTPHeaderField: "DPoP") == nil)
        }
    }

    @Test("the device's own browser session is never signed out: that would sign the device out")
    func browserSignOutOwnDevice() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/session", Self.session(authenticated: true, via: "credential", credentialId: "acc_test"))
        #expect(try await Self.signOutOld(http) == .thisDevice)
        #expect(await http.paths == ["/api/v1/access/session"])
    }

    @Test("a cookie bb doesn't take as a sign-in is left alone", arguments: [("open", true), ("none", false)])
    func browserSignOutNotSignedIn(via: String, authenticated: Bool) async throws {
        let http = ScriptedHTTPClient()
        await http.answer(
            "/api/v1/access/session",
            Self.session(authenticated: authenticated, via: via == "none" ? nil : via, credentialId: nil, requireSignIn: !authenticated)
        )
        #expect(try await Self.signOutOld(http) == .notSignedIn)
        #expect(await http.paths == ["/api/v1/access/session"])
    }

    @Test("bb saying nothing was signed out is reported")
    func browserSignOutNotSignedOut() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/session", Self.session(authenticated: true, via: "credential", credentialId: "acc_browser"))
        await http.answer("/api/v1/access/sign-out", #"{"signedOut":false}"#)
        #expect(try await Self.signOutOld(http) == .notSignedOut)
    }

    @Test("a cookie that isn't bb's is refused before any request")
    func browserSignOutBadCookie() async {
        let http = ScriptedHTTPClient()
        for (name, value) in [("session", Self.oldCookie), ("bb_session_x", Self.oldCookie), ("bb_session_48886", "a;b"), ("bb_session_48886", "")] {
            let result = await Self.result { () throws(DeviceAccessError) in
                try await DeviceAccessClient.signOutBrowserSession(cookieName: name, value: value, origin: F.origin, keeping: "acc_test", http: http)
            }
            guard case .failure(.invalidInput) = result else { Issue.record("accepted \(name)"); continue }
        }
        #expect(await http.requests.isEmpty)
    }

    // MARK: - Races, storage and scrubbing (review pass 1)

    @Test("a renewal that comes back after a sign-out neither brings the sign-in back nor stores it")
    func renewalAfterSignOut() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.setDelay(.milliseconds(300), for: "/api/v1/access/token")
        await http.answer("/api/v1/access/sign-out", #"{"signedOut":true}"#)
        let store = FakeDeviceAccessStore()
        let (client, old) = try Self.client(http, store: store, renewedAt: F.now.addingTimeInterval(-86_400))
        async let idle = Self.result { () throws(DeviceAccessError) in try await client.renewIfIdle() }
        try await Task.sleep(for: .milliseconds(50))
        #expect(try await client.signOut())
        #expect(await idle == .failure(.signedOut))
        #expect(store.saveCount == 0)
        #expect(await client.access == old)
    }

    @Test("callers sharing a renewal that fails all get its failure, from one request")
    func sharedRenewalFailure() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", status: 401, bbError("unauthenticated"))
        await http.setDelay(.milliseconds(100))
        let (client, _) = try Self.client(http)
        async let first = Self.result { () throws(DeviceAccessError) in try await client.renew() }
        async let second = Self.result { () throws(DeviceAccessError) in try await client.renew() }
        let (a, b) = await (first, second)
        #expect(a == .failure(.signedOut))
        #expect(b == .failure(.signedOut))
        #expect(await http.requests.count == 1)
    }

    @Test("a renewal the Keychain didn't keep doesn't stop the request it was for")
    func storageFailureDoesNotBlockTheMint() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", Self.renewed)
        await http.answer("/api/v1/access/device-browser-sessions", Self.browserSession)
        let store = FakeDeviceAccessStore()
        store.failSave("disk full")
        let (client, _) = try Self.client(http, store: store, tokenExpiresAt: F.now.addingTimeInterval(30))
        _ = try await client.mintBrowserSession()
        #expect(await client.storageProblem == Self.notKept)
        let mint = try #require(await http.requests.last)
        #expect(mint.value(forHTTPHeaderField: "Authorization") == "DPoP \(Self.renewedToken)")
        store.failSave(nil)
        try await client.renew()
        #expect(await client.storageProblem == nil)
    }

    @Test("unauthenticated about something other than the device is never read as the device signed out")
    func unauthenticatedElsewhere() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/session", status: 401, bbError("unauthenticated"))
        #expect(
            await Self.result { () throws(DeviceAccessError) in try await DeviceAccessClient.probe(origin: F.origin, http: http) }
                == .failure(.refused(status: 401, code: "unauthenticated"))
        )
        let gone = ScriptedHTTPClient()
        await gone.answer("/api/v1/access/session", Self.session(authenticated: true, via: "credential", credentialId: "acc_browser"))
        await gone.answer("/api/v1/access/sign-out", status: 401, bbError("unauthenticated"))
        #expect(try await Self.signOutOld(gone) == .notSignedIn)
    }

    @Test("transport failures are scrubbed of the token and of the cookie")
    func transportFailuresAreScrubbed() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/access/token", .failure(CredentialEchoingError(credential: F.token)))
        await http.script("/api/v1/access/device-browser-sessions", .failure(CredentialEchoingError(credential: F.token)))
        let (client, _) = try Self.client(http)
        for result in [
            await Self.result { () throws(DeviceAccessError) in try await client.renew() },
            await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() }.map { _ in try! F.access() },
        ] {
            guard case .failure(let error) = result, case .unreachable = error else { Issue.record("not unreachable"); continue }
            #expect(!error.message.contains(F.token))
        }
        let cookie = ScriptedHTTPClient()
        await cookie.script("/api/v1/access/session", .failure(CredentialEchoingError(credential: Self.oldCookie)))
        let result = await Self.result { () throws(DeviceAccessError) in try await Self.signOutOld(cookie) }
        guard case .failure(let error) = result, case .unreachable = error else { Issue.record("not unreachable"); return }
        #expect(!error.message.contains(Self.oldCookie))
    }

    @Test("an IPv6 host signs in like any other")
    func ipv6Origin() async throws {
        let origin = "http://[::1]:38886"
        #expect(DeviceAccess.origin(of: try #require(URL(string: "http://[::1]:38886/threads"))) == origin)
        #expect(DeviceAccess.origin(of: try #require(URL(string: "http://[FE80::1]"))) == "http://[fe80::1]")
        let http = ScriptedHTTPClient()
        await http.answer("/health", Self.health)
        await http.answer("/api/v1/access/pairings/redeem", Self.redeemed)
        let access = try await DeviceAccessClient.redeem(
            code: "ABCDE-FGHJK", origin: origin, label: "Duo · bb shell", http: http, makeKey: { SoftwareDeviceKey() }, now: { F.now }
        )
        #expect(access.origin == origin)
        let request = try #require(await http.requests.last)
        #expect(request.url?.absoluteString == "http://[::1]:38886/api/v1/access/pairings/redeem")
        var verifier = BBProofVerifier()
        #expect(throws: Never.self) { try verifier.verify(request, expectedJkt: nil, accessToken: nil, now: F.now).get() }
    }


    // MARK: - Forgetting (review pass 1 of #26)

    static let tokenPath = "/api/v1/access/token"

    @Test("a sign-out bb never heard still ends the client: a renewal that comes back later stores nothing")
    func failedSignOutThenLateRenewal() async throws {
        let http = ScriptedHTTPClient()
        await http.answer(Self.tokenPath, Self.renewed)
        await http.hold(Self.tokenPath)
        await http.script("/api/v1/access/sign-out", .failure(URLError(.notConnectedToInternet)))
        let old = try F.access(renewedAt: F.now.addingTimeInterval(-86_400))
        let store = FakeDeviceAccessStore([old])
        let client = try DeviceAccessClient(access: old, store: store, http: http, now: { F.now })

        // The daily renewal goes out and waits at the barrier.
        let caller = Task { await Self.result { () throws(DeviceAccessError) in try await client.renewIfIdle() } }
        await http.held(Self.tokenPath)

        // Forget: the sign-out can't reach bb (Q4: best effort), and the app
        // removes the sign-in anyway.
        let signOut = await Self.result { () throws(DeviceAccessError) in try await client.signOut() }
        guard case .failure(let error) = signOut else { Issue.record("signed out"); return }
        #expect(error.isTransient)
        try store.delete(origin: old.origin)
        caller.cancel()

        await http.release(Self.tokenPath)
        #expect(await caller.value == .failure(.signedOut))
        #expect(try store.loadAll().accesses.isEmpty)
        #expect(store.saveCount == 0)
        #expect(await client.access == old)
        #expect(await !client.isActive)
        #expect(await !client.isSignedOut)

        // Nothing more goes out.
        let sent = await http.requests.count
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() }.map { _ in true } == .failure(.signedOut))
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.renew() }.map { _ in true } == .failure(.signedOut))
        #expect(await http.requests.count == sent)
    }

    @Test("forget() drops a renewal still out, and never overwrites the sign-in that replaced it")
    func forgetDropsALateRenewal() async throws {
        let http = ScriptedHTTPClient()
        await http.answer(Self.tokenPath, Self.renewed)
        await http.hold(Self.tokenPath)
        let old = try F.access()
        let store = FakeDeviceAccessStore([old])
        let client = try DeviceAccessClient(access: old, store: store, http: http, now: { F.now })

        let caller = Task { await Self.result { () throws(DeviceAccessError) in try await client.renew() } }
        await http.held(Self.tokenPath)
        await client.forget()
        #expect(await !client.isActive)
        try store.delete(origin: old.origin)
        // A new sign-in at the same origin, kept by another client.
        let replacement = try F.access(token: "bbt_replacement.mac")
        try store.save(replacement)

        await http.release(Self.tokenPath)
        #expect(await caller.value == .failure(.signedOut))
        let kept = try store.load(origin: old.origin)
        #expect(kept == replacement)
        #expect(await client.access == old)
    }

    @Test("forget() drops a request's answer that comes back after it")
    func forgetDropsALateAnswer() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/device-browser-sessions", Self.browserSession)
        await http.hold("/api/v1/access/device-browser-sessions")
        let (client, _) = try Self.client(http)

        let mint = Task { await Self.result { () throws(DeviceAccessError) in try await client.mintBrowserSession() }.map { _ in true } }
        await http.held("/api/v1/access/device-browser-sessions")
        await client.forget()
        await http.release("/api/v1/access/device-browser-sessions")
        #expect(await mint.value == .failure(.signedOut))
    }

    @Test("a forgotten client sends nothing, and can no longer say bb signed it out")
    func forgottenSendsNothing() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/sign-out", #"{"signedOut":true}"#)
        let (client, _) = try Self.client(http)
        await client.forget()
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.session() }.map { _ in true } == .failure(.signedOut))
        #expect(await Self.result { () throws(DeviceAccessError) in try await client.renewIfIdle(interval: 0) } == .failure(.signedOut))
        #expect(try await !client.signOut())
        #expect(await http.requests.isEmpty)
    }

    @Test("no error message carries a token, a cookie or a code")
    func messagesCarryNoSecrets() {
        let errors: [DeviceAccessError] = [
            .invalidCode, .rateLimited, .keyRefused, .signedOut, .requiresHTTPS, .notSupported,
            .unreachable("offline"), .refused(status: 418, code: "teapot"), .unreadableAnswer("token is not cookie-safe"),
        ]
        for error in errors {
            #expect(!error.message.contains("bbt_"))
            #expect(!error.message.contains("bbs_"))
            #expect(!error.message.isEmpty)
        }
        #expect(DeviceAccessError.signedOut.isSignedOut)
        #expect(!DeviceAccessError.invalidCode.isTransient)
        #expect(DeviceAccessError.refused(status: 503, code: nil).isTransient)
    }

    @Test("only a code of bb's shape is read from an error answer")
    func errorCodeShape() {
        #expect(DeviceAccessClient.errorCode(Data(bbError("invalid_dpop_proof").utf8)) == "invalid_dpop_proof")
        #expect(DeviceAccessClient.errorCode(Data(#"{"code":"bbt_secret.Token"}"#.utf8)) == nil)
        #expect(DeviceAccessClient.errorCode(Data("not json".utf8)) == nil)
    }
}

/// The production client's redirect refusal, for a device call: a 307 from
/// the server comes back as the answer, and nothing is sent to its Location.
/// (`RedirectRefusalTests` checks the client itself, with its own stub.)
struct DeviceAccessRedirectTests {
    @Test("a device sign-in through URLSessionHTTPClient never follows a redirect")
    func redeemIsNotRedirected() async {
        let configuration = URLSessionHTTPClient.defaultConfiguration()
        configuration.protocolClasses = [DeviceRedirectStub.self]
        let http = URLSessionHTTPClient(configuration: configuration)
        let result = await DeviceAccessClientTests.result { () throws(DeviceAccessError) in
            try await DeviceAccessClient.redeem(
                code: "ABCDE-FGHJK", origin: "https://\(DeviceRedirectStub.serverHost)", label: "Duo · bb shell",
                http: http, makeKey: { SoftwareDeviceKey() }
            )
        }
        #expect(result == .failure(.refused(status: 307, code: nil)))
        #expect(DeviceRedirectStub.requestedHosts == [DeviceRedirectStub.serverHost])
    }
}

/// Answers every request to `serverHost` with a 307 to `elsewhere.test`, as
/// `RedirectingStubProtocol` does, with its own record.
final class DeviceRedirectStub: URLProtocol, @unchecked Sendable {
    static let serverHost = "bb-device.test"
    private static let lock = NSLock()
    nonisolated(unsafe) private static var hosts: [String] = []

    static var requestedHosts: [String] { lock.withLock { hosts } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let client, let url = request.url, let host = url.host() else { return }
        Self.lock.withLock { Self.hosts.append(host) }
        let status = host == Self.serverHost ? 307 : 200
        guard let target = URL(string: "https://elsewhere.test/steal"),
              let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Location": target.absoluteString])
        else { return }
        if status == 307 {
            var redirect = URLRequest(url: target)
            redirect.allHTTPHeaderFields = request.allHTTPHeaderFields
            client.urlProtocol(self, wasRedirectedTo: redirect, redirectResponse: response)
        }
        client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client.urlProtocol(self, didLoad: Data(#"{"ok":true,"serverId":"srv"}"#.utf8))
        client.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
