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

    static let threads = #"{"threads":[]}"#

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
        arguments: ["//evil.example/steal", "/@evil.example", "/a?b=c#d", "/..//evil.example", "/\\evil.example"]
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

    @Test("a transport failure is unreachable, scrubbed of the token")
    func transportFailureIsScrubbed() async throws {
        let http = ScriptedHTTPClient()
        await http.script("/api/v1/threads", .failure(CredentialEchoingError(credential: F.token)))
        let (client, _) = try C.client(http)
        let result = await C.result { () throws(DeviceAccessError) in try await client.send(path: "/api/v1/threads").1.statusCode }
        #expect(result == .failure(.unreachable("connection reset while sending <redacted>")))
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
