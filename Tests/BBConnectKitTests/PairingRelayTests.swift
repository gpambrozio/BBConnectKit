import Foundation
import Testing
@testable import BBConnectKit

/// A pairing's own requests through the relay: the machine header on a URL
/// that is always the paired server's.
struct PairingRelayTests {
    private static func pairing() throws -> Pairing {
        try Pairing(
            serverURL: try #require(URL(string: "https://mini.getbb.app")), handle: "mini",
            machineId: "mach-test", credential: "cred-test"
        )
    }

    @Test("the relay's header is x-bb-connect-machine, under either name")
    func headerName() throws {
        #expect(Pairing.credentialHeader == "x-bb-connect-machine")
        #expect(ConnectHealth.credentialHeader == Pairing.credentialHeader)
        let headers = try Self.pairing().relayHeaders
        #expect(headers == ["x-bb-connect-machine": "cred-test"])
    }

    @Test("a relay request goes to the paired server with the credential and no cookies")
    func request() throws {
        let request = try #require(try Self.pairing().relayRequest(path: "/api/v1/threads"))
        #expect(request.url?.absoluteString == "https://mini.getbb.app/api/v1/threads")
        #expect(request.httpMethod == "GET")
        #expect(request.value(forHTTPHeaderField: "x-bb-connect-machine") == "cred-test")
        #expect(request.value(forHTTPHeaderField: "Cookie") == nil)
        #expect(request.httpShouldHandleCookies == false)
    }

    @Test("the method and the query are the caller's, encoded")
    func methodAndQuery() throws {
        let request = try #require(try Self.pairing().relayRequest(
            path: "/api/v1/threads/a b", method: "POST",
            queryItems: [URLQueryItem(name: "q", value: "x&y=z"), URLQueryItem(name: "limit", value: "20")]
        ))
        #expect(request.httpMethod == "POST")
        #expect(request.url?.absoluteString == "https://mini.getbb.app/api/v1/threads/a%20b?q=x%26y%3Dz&limit=20")
    }

    @Test("a query reads back as it was given, a plus included, by a server that reads it as form data")
    func queryRoundTrips() throws {
        let items = FormQuery.awkwardItems
        let request = try #require(try Self.pairing().relayRequest(path: "/api/v1/search", queryItems: items))
        let query = try #require(request.url?.query(percentEncoded: true))
        #expect(!query.contains("+"))
        #expect(FormQuery.parse(query) == items)
        #expect(try #require(Self.pairing().relayRequest(path: "/x", queryItems: [URLQueryItem(name: "q", value: "C++")])).url?.absoluteString
            == "https://mini.getbb.app/x?q=C%2B%2B")
    }

    @Test(
        "whatever the path holds, the request stays on the paired server",
        arguments: ["//evil.example/steal", "/@evil.example", "/a?b=c#d", "/..//evil.example", "/\\evil.example"]
    )
    func staysOnTheServer(path: String) throws {
        let request = try #require(try Self.pairing().relayRequest(path: path))
        let url = try #require(request.url)
        #expect(url.scheme == "https")
        #expect(url.host() == "mini.getbb.app")
        #expect(url.port == nil)
        #expect(url.user() == nil)
        #expect(url.query() == nil)
        #expect(url.fragment() == nil)
    }

    @Test("a path that does not start with / is no request", arguments: ["", "api/v1/threads", "https://evil.example/", "@evil.example/"])
    func relativePathIsRefused(path: String) throws {
        #expect(try Self.pairing().relayRequest(path: path) == nil)
    }
}
