import Foundation
import Testing
@testable import BBConnectKit

/// `DeviceAccessClient.send`: an app's own request, signed in as the device.
/// It goes through the same signing and retries as the client's own calls,
/// so each proof is put through `BBProofVerifier`, bb's own rules. Values
/// are fake.
struct DeviceAccessClientSendTests {
    typealias F = DeviceFixtures
    typealias C = DeviceAccessClientTests

    /// bb answers its thread list as a top-level array.
    static let threads = "[]"

    @Test("a request carries the token and a proof bound to it, and returns bb's answer as it came")
    func sends() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/threads", Self.threads)
        let (client, access) = try C.client(http)

        let (data, response) = try await client.send(path: "/api/v1/threads")

        #expect(response.statusCode == 200)
        #expect(String(decoding: data, as: UTF8.self) == Self.threads)
        let request = try #require(await http.requests.first)
        #expect(await http.requests.count == 1)
        #expect(request.url?.absoluteString == "http://127.0.0.1:48886/api/v1/threads")
        #expect(request.httpMethod == "GET")
        #expect(request.value(forHTTPHeaderField: "Authorization") == "DPoP \(F.token)")
        #expect(request.value(forHTTPHeaderField: "Accept") == "application/json")
        #expect(request.value(forHTTPHeaderField: "Content-Type") == nil)
        #expect(request.value(forHTTPHeaderField: "Cookie") == nil)
        #expect(request.httpShouldHandleCookies == false)
        #expect(request.httpBody == nil)
        var verifier = BBProofVerifier()
        let key = try DeviceKeys.restore(access.key)
        let proof = try verifier.verify(request, expectedJkt: DPoP.thumbprint(key.publicKey), accessToken: F.token, now: F.now).get()
        #expect(proof.ath == DPoP.accessTokenHash(F.token))
    }

    @Test("the method, query and body are the caller's; the proof names the URL without its query")
    func methodQueryAndBody() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/threads/a%20b", status: 201, "{}")
        let (client, access) = try C.client(http)
        let body = Data(#"{"title":"x"}"#.utf8)

        let (_, response) = try await client.send(
            "post", path: "/api/v1/threads/a b",
            queryItems: [URLQueryItem(name: "q", value: "x&y=z"), URLQueryItem(name: "limit", value: "20")],
            body: body
        )

        #expect(response.statusCode == 201)
        let request = try #require(await http.requests.first)
        #expect(request.url?.absoluteString == "http://127.0.0.1:48886/api/v1/threads/a%20b?q=x%26y%3Dz&limit=20")
        #expect(request.httpBody == body)
        #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/json")
        var verifier = BBProofVerifier()
        let key = try DeviceKeys.restore(access.key)
        #expect(throws: Never.self) {
            try verifier.verify(request, expectedJkt: DPoP.thumbprint(key.publicKey), accessToken: F.token, now: F.now).get()
        }
        let payload = try #require(request.value(forHTTPHeaderField: "DPoP")?.split(separator: ".").dropFirst().first)
        let claims = try #require(base64URLDecoded(String(payload)).flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] })
        #expect(claims["htm"] as? String == "POST")
        #expect(claims["htu"] as? String == "http://127.0.0.1:48886/api/v1/threads/a%20b")
    }

    @Test("a body's content type can be the caller's")
    func contentType() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/upload", "{}")
        let (client, _) = try C.client(http)
        _ = try await client.send("PUT", path: "/api/v1/upload", body: Data("hello".utf8), contentType: "text/plain")
        let request = try #require(await http.requests.first)
        #expect(request.value(forHTTPHeaderField: "Content-Type") == "text/plain")
    }

    @Test("an answer that is not a 2xx is the caller's to read", arguments: [400, 403, 404, 500, 307])
    func otherStatusesAreReturned(status: Int) async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/threads", status: status, bbError("some_refusal"))
        let (client, _) = try C.client(http)
        let (data, response) = try await client.send(path: "/api/v1/threads")
        #expect(response.statusCode == status)
        #expect(DeviceAccessClient.errorCode(data) == "some_refusal")
        #expect(await http.requests.count == 1)
        #expect(await client.isActive)
    }

    @Test("a 401 bb gives no known code for is returned, not retried")
    func unknown401IsReturned() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/threads", status: 401, bbError("something_else"))
        let (client, _) = try C.client(http)
        let (_, response) = try await client.send(path: "/api/v1/threads")
        #expect(response.statusCode == 401)
        #expect(await http.paths == ["/api/v1/threads"])
        #expect(await client.isActive)
    }

    @Test("a token with under 60 s left is renewed before the request, which carries the new one")
    func renewsFirst() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", C.renewed)
        await http.answer("/api/v1/threads", Self.threads)
        let store = FakeDeviceAccessStore()
        let (client, _) = try C.client(http, store: store, tokenExpiresAt: F.now.addingTimeInterval(59))

        _ = try await client.send(path: "/api/v1/threads")

        #expect(await http.paths == ["/api/v1/access/token", "/api/v1/threads"])
        let request = try #require(await http.requests.last)
        #expect(request.value(forHTTPHeaderField: "Authorization") == "DPoP \(C.renewedToken)")
        #expect(store.saveCount == 1)
    }

    @Test("an expired token renews and the request is retried once, with a new proof")
    func expiredTokenRetries() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/threads", .json(401, bbError("access_token_expired")), .json(200, Self.threads))
        await http.answer("/api/v1/access/token", C.renewed)
        let (client, access) = try C.client(http)

        let (_, response) = try await client.send(path: "/api/v1/threads")

        #expect(response.statusCode == 200)
        #expect(await http.paths == ["/api/v1/threads", "/api/v1/access/token", "/api/v1/threads"])
        let requests = await http.requests
        #expect(requests[2].value(forHTTPHeaderField: "Authorization") == "DPoP \(C.renewedToken)")
        // bb keeps every proof it has seen: the retry's must be a new one.
        var verifier = BBProofVerifier()
        let jkt = DPoP.thumbprint(try DeviceKeys.restore(access.key).publicKey)
        #expect(throws: Never.self) { try verifier.verify(requests[0], expectedJkt: jkt, accessToken: F.token, now: F.now).get() }
        #expect(throws: Never.self) { try verifier.verify(requests[2], expectedJkt: jkt, accessToken: C.renewedToken, now: F.now).get() }
    }

    @Test("a refused proof is retried once with a fresh one, then returned")
    func refusedProofRetriesOnce() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/threads", status: 401, bbError("invalid_dpop_proof"))
        let (client, _) = try C.client(http)
        let (data, response) = try await client.send(path: "/api/v1/threads")
        #expect(response.statusCode == 401)
        #expect(DeviceAccessClient.errorCode(data) == "invalid_dpop_proof")
        let requests = await http.requests
        #expect(requests.count == 2)
        #expect(requests[0].value(forHTTPHeaderField: "DPoP") != requests[1].value(forHTTPHeaderField: "DPoP"))
    }

    @Test("bb saying the device is signed out ends the client")
    func unauthenticatedSignsOut() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/threads", status: 401, bbError("unauthenticated"))
        let (client, _) = try C.client(http)
        let first = await C.result { () throws(DeviceAccessError) in try await client.send(path: "/api/v1/threads").1.statusCode }
        #expect(first == .failure(.signedOut))
        #expect(await client.isSignedOut)
        // Nothing more is sent.
        let second = await C.result { () throws(DeviceAccessError) in try await client.send(path: "/api/v1/threads").1.statusCode }
        #expect(second == .failure(.signedOut))
        #expect(await http.requests.count == 1)
    }

    @Test("a forgotten client sends nothing")
    func forgottenSendsNothing() async throws {
        let http = ScriptedHTTPClient()
        let (client, _) = try C.client(http)
        await client.forget()
        let result = await C.result { () throws(DeviceAccessError) in try await client.send(path: "/api/v1/threads").1.statusCode }
        #expect(result == .failure(.signedOut))
        #expect(await http.requests.isEmpty)
    }

    @Test("a path that does not start with / is refused before any request", arguments: ["", "api/v1/threads", "http://evil.example/", "@evil.example/x"])
    func relativePathIsRefused(path: String) async throws {
        let http = ScriptedHTTPClient()
        let (client, _) = try C.client(http)
        let result = await C.result { () throws(DeviceAccessError) in try await client.send(path: path).1.statusCode }
        #expect(result == .failure(.invalidInput("A request's path must start with /.")))
        #expect(await http.requests.isEmpty)
    }

    @Test(
        "whatever the path holds, the token and proof go to the signed-in server only",
        arguments: ["//evil.example/steal", "/@evil.example", "/a?b=c#d", "/...//evil.example", "/\\evil.example"]
    )
    func staysOnTheServer(path: String) async throws {
        let http = ScriptedHTTPClient()
        let (client, _) = try C.client(http)
        _ = try await client.send(path: path)
        let url = try #require(await http.requests.first?.url)
        #expect(DeviceAccess.origin(of: url) == F.origin)
        #expect(url.user() == nil)
        #expect(url.query() == nil)
        #expect(url.fragment() == nil)
    }

    @Test("a transport failure is unreachable, named by its kind and not by its words")
    func transportFailureIsNamedByKind() async throws {
        let http = ScriptedHTTPClient()
        await http.script(
            "/api/v1/threads",
            .failure(CredentialEchoingError(credential: F.token)), .failure(URLError(.timedOut)),
            .failure(NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED)))
        )
        let (client, _) = try C.client(http)
        var results: [Result<Int, DeviceAccessError>] = []
        for _ in 0..<3 {
            results.append(await C.result { () throws(DeviceAccessError) in try await client.send(path: "/api/v1/threads").1.statusCode })
        }
        #expect(results == [
            .failure(.unreachable(credentialEchoingFailureText)),
            .failure(.unreachable("The request timed out.")),
            .failure(.unreachable("The connection failed: Connection refused.")),
        ])
    }

    @Test(
        "a transport that quotes the request it was sending leaves none of it in the error",
        arguments: RequestEchoingHTTPClient.Shape.allCases
    )
    func echoedRequestStaysOutOfTheError(shape: RequestEchoingHTTPClient.Shape) async throws {
        let http = RequestEchoingHTTPClient(shape)
        let access = try F.access()
        let client = try DeviceAccessClient(access: access, store: FakeDeviceAccessStore(), http: http, now: { F.now })

        let result = await C.result { () throws(DeviceAccessError) in
            try await client.send(
                "POST", path: "/api/v1/private-path-value",
                queryItems: [URLQueryItem(name: "private-query-name", value: "private-query-value")],
                body: Data(#"{"note":"private-body-value"}"#.utf8)
            ).1.statusCode
        }

        guard case .failure(let error) = result, case .unreachable = error else {
            Issue.record("not unreachable")
            return
        }
        // The request as the transport saw it: its proof is made per request,
        // so it is read from there.
        let request = try #require(await http.requests.first)
        let proof = try #require(request.value(forHTTPHeaderField: "DPoP"))
        let authorization = try #require(request.value(forHTTPHeaderField: "Authorization"))
        let privateFields = [
            proof, authorization, F.token, "private-path-value", "private-query-name", "private-query-value",
            "private-body-value", "reset while sending", F.origin,
        ] + proof.split(separator: ".").map(String.init)
        // Booleans only: a failure here must not print what leaked.
        let shown = everyRendering(of: error)
        let leaked = privateFields.contains { shown.contains($0) }
        #expect(!leaked)
        #expect(error.isTransient)
    }

    @Test("a write waiting on a renewal is not sent once the client is forgotten, even after the renewal succeeded")
    func forgottenBetweenRenewalAndWrite() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", C.renewed)
        await http.answer("/api/v1/threads", status: 201, "{}")
        let store = FakeDeviceAccessStore()
        let (client, _) = try C.client(http, store: store, tokenExpiresAt: F.now.addingTimeInterval(59))
        // The client is forgotten the moment its renewal is stored: after
        // the renewal has succeeded, before the write waiting on it runs.
        store.onSave { client.forgetOnItsOwnActor() }

        let result = await C.result { () throws(DeviceAccessError) in
            try await client.send("POST", path: "/api/v1/threads", body: Data(#"{"title":"x"}"#.utf8)).1.statusCode
        }

        #expect(result == .failure(.signedOut))
        // The renewal went out and was stored; the write never left.
        #expect(await http.paths == ["/api/v1/access/token"])
        #expect(store.saveCount == 1)
        #expect(await client.isForgotten)
    }

    @Test("a client forgotten while a refused request renews sends no retry")
    func forgottenBetweenRenewalAndRetry() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/threads", .json(401, bbError("access_token_expired")), .json(201, "{}"))
        await http.answer("/api/v1/access/token", C.renewed)
        let store = FakeDeviceAccessStore()
        let (client, _) = try C.client(http, store: store)
        store.onSave { client.forgetOnItsOwnActor() }

        let result = await C.result { () throws(DeviceAccessError) in
            try await client.send("POST", path: "/api/v1/threads", body: Data("{}".utf8)).1.statusCode
        }

        #expect(result == .failure(.signedOut))
        #expect(await http.paths == ["/api/v1/threads", "/api/v1/access/token"])
    }

    // The two tests above forget the client while the renewal is still
    // finishing, so `renew()` itself refuses and the write never gets as far
    // as an attempt. These two forget it after the renewal has returned,
    // successfully, to whoever waited: the attempt's own check is then the
    // only thing between a forgotten client and a signed request.

    @Test("a write whose renewal has returned is not signed or sent once the client is forgotten")
    func forgottenAfterRenewalReturned() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", C.renewed)
        await http.answer("/api/v1/threads", status: 201, "{}")
        let (client, access) = try C.client(http)
        let url = try DeviceAccessClient.url(origin: access.origin, path: "/api/v1/threads")

        // The renewal the write waited for returns a sign-in...
        try await client.renew()
        // ...and the client is forgotten before the write's attempt runs.
        await client.forget()
        let result = await C.result { () throws(DeviceAccessError) in
            try await client.signedAttempt("POST", url: url, body: Data("{}".utf8), contentType: "application/json").response.statusCode
        }

        #expect(result == .failure(.signedOut))
        #expect(await http.paths == ["/api/v1/access/token"])
    }

    @Test("a retry whose renewal has returned is not signed or sent once the client is forgotten")
    func forgottenAfterRenewalReturnedBeforeRetry() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/threads", .json(401, bbError("access_token_expired")), .json(201, "{}"))
        await http.answer("/api/v1/access/token", C.renewed)
        let (client, access) = try C.client(http)
        let url = try DeviceAccessClient.url(origin: access.origin, path: "/api/v1/threads")
        let body = Data("{}".utf8)

        // The first attempt is refused for its token, and the renewal that
        // follows returns a sign-in.
        let refused = try await client.signedAttempt("POST", url: url, body: body, contentType: "application/json")
        #expect(refused.response.statusCode == 401)
        try await client.renew()
        // The client is forgotten before the retry's attempt runs.
        await client.forget()
        let result = await C.result { () throws(DeviceAccessError) in
            try await client.signedAttempt("POST", url: url, body: body, contentType: "application/json").response.statusCode
        }

        #expect(result == .failure(.signedOut))
        #expect(await http.paths == ["/api/v1/threads", "/api/v1/access/token"])
    }

    @Test("a renewal that succeeded hands its sign-in to no one once the client is forgotten: not to its caller, not to a later one")
    func forgottenThenRenewed() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", C.renewed)
        let store = FakeDeviceAccessStore()
        let (client, _) = try C.client(http, store: store)

        // The client is forgotten the moment its renewal is stored, and a
        // second renewal is asked for straight after. The finished renewal
        // is still the client's current one until the first caller runs
        // again, so the second call can find it there to join.
        let late = LateTask<Result<DeviceAccess, DeviceAccessError>>()
        store.onSave {
            client.forgetOnItsOwnActor()
            late.start { await C.result { () throws(DeviceAccessError) in try await client.renew() } }
        }

        let first = await C.result { () throws(DeviceAccessError) in try await client.renew() }
        let second = try #require(await late.value)

        #expect(first == .failure(.signedOut))
        #expect(second == .failure(.signedOut))
        // One renewal went out and was stored before the client was
        // forgotten; the second call made no request.
        #expect(await http.paths == ["/api/v1/access/token"])
        #expect(store.saveCount == 1)
    }

    @Test("callers sharing a renewal get no sign-in when the client is forgotten as it finishes")
    func forgottenAsSharedRenewalFinishes() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/access/token", C.renewed)
        await http.setDelay(.milliseconds(100))
        let store = FakeDeviceAccessStore()
        let (client, _) = try C.client(http, store: store)
        store.onSave { client.forgetOnItsOwnActor() }

        async let first = C.result { () throws(DeviceAccessError) in try await client.renew() }
        async let second = C.result { () throws(DeviceAccessError) in try await client.renew() }
        let (a, b) = await (first, second)

        #expect(a == .failure(.signedOut))
        #expect(b == .failure(.signedOut))
        #expect(await http.paths == ["/api/v1/access/token"])
        #expect(store.saveCount == 1)
    }

    @Test(
        "a path with a . or .. segment is refused before any request: bb would resolve it and refuse the proof",
        arguments: ["/api/./v1/threads", "/api/../v1/threads", "/.", "/..", "/api/v1/..", "/./api", "/..//evil.example", "/a/b/../../c"]
    )
    func dotSegmentsAreRefused(path: String) async throws {
        let http = ScriptedHTTPClient()
        let (client, _) = try C.client(http)
        let result = await C.result { () throws(DeviceAccessError) in try await client.send(path: path).1.statusCode }
        #expect(result == .failure(.invalidInput("A request's path must not have . or .. segments.")))
        #expect(await http.requests.isEmpty)
    }

    /// Each expected URL is written out, as `new URL(…).toString()` gives it
    /// with the query and fragment dropped: that is what bb compares a
    /// proof's `htu` with (`normalizeDpopHtu` in bb 0.52.0's
    /// `apps/server/src/services/access/dpop.ts`). Not computed with the
    /// kit's own `DPoP.htu`, which would only show the kit agrees with itself.
    @Test("the URL sent is the URL the proof names, as bb will read it", arguments: [
        ("/api/v1/threads", "http://127.0.0.1:48886/api/v1/threads"),
        ("/api/v1/threads/a b", "http://127.0.0.1:48886/api/v1/threads/a%20b"),
        ("/.well-known/x", "http://127.0.0.1:48886/.well-known/x"),
        ("/a/...", "http://127.0.0.1:48886/a/..."),
        ("/a/..b/.c/d.", "http://127.0.0.1:48886/a/..b/.c/d."),
        ("/a//b/", "http://127.0.0.1:48886/a//b/"),
        ("/caf\u{E9}", "http://127.0.0.1:48886/caf%C3%A9"),
        ("/100%/%2e/x", "http://127.0.0.1:48886/100%25/%252e/x"),
        ("/a?b#c", "http://127.0.0.1:48886/a%3Fb%23c"),
    ] as [(String, String)])
    func sentURLIsTheProofsURL(path: String, expected: String) async throws {
        let http = ScriptedHTTPClient()
        let (client, _) = try C.client(http)
        _ = try await client.send(path: path, queryItems: [URLQueryItem(name: "q", value: "C++")])
        let request = try #require(await http.requests.first)
        #expect(request.url?.absoluteString == expected + "?q=C%2B%2B")
        let payload = try #require(request.value(forHTTPHeaderField: "DPoP")?.split(separator: ".").dropFirst().first)
        let claims = try #require(base64URLDecoded(String(payload)).flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] })
        #expect(claims["htu"] as? String == expected)
    }

    @Test("a query reads back as it was given, a plus included, by a server that reads it as form data")
    func queryRoundTrips() async throws {
        let http = ScriptedHTTPClient()
        let (client, _) = try C.client(http)
        _ = try await client.send(path: "/api/v1/search", queryItems: FormQuery.awkwardItems)
        let query = try #require(await http.requests.first?.url?.query(percentEncoded: true))
        #expect(!query.contains("+"))
        #expect(FormQuery.parse(query) == FormQuery.awkwardItems)
    }

    @Test("an IPv6 server's requests are signed for its address as bb reads it")
    func ipv6() async throws {
        let http = ScriptedHTTPClient()
        await http.answer("/api/v1/threads", Self.threads)
        let access = try F.access(origin: "http://[::1]:48886")
        let client = try DeviceAccessClient(access: access, store: nil, http: http, now: { F.now })
        _ = try await client.send(path: "/api/v1/threads", queryItems: [URLQueryItem(name: "limit", value: "1")])
        let request = try #require(await http.requests.first)
        #expect(request.url?.absoluteString == "http://[::1]:48886/api/v1/threads?limit=1")
        var verifier = BBProofVerifier()
        let jkt = DPoP.thumbprint(try DeviceKeys.restore(access.key).publicKey)
        #expect(throws: Never.self) { try verifier.verify(request, expectedJkt: jkt, accessToken: F.token, now: F.now).get() }
    }
}

extension DeviceAccessClient {
    /// Forgets the client from code that is already running on the client's
    /// own actor without being isolated to it: a store's `save`, which a
    /// renewal calls as its last step. The forgetting then happens at that
    /// exact point, with no scheduling in between: after the renewal has
    /// succeeded and been stored, and before anything waiting on it runs.
    /// Traps when called from anywhere else.
    nonisolated func forgetOnItsOwnActor() {
        assumeIsolated { $0.forget() }
    }
}

/// A task started from synchronous code, for a test to wait for.
final class LateTask<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Value, Never>?

    func start(_ operation: @escaping @Sendable () async -> Value) {
        let task = Task { await operation() }
        lock.withLock { self.task = task }
    }

    /// The task's result, or nil when it was never started.
    var value: Value? {
        get async {
            guard let task = lock.withLock({ self.task }) else { return nil }
            return await task.value
        }
    }
}
