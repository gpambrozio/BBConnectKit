import Foundation
import Testing
@testable import BBConnectKit

/// The production client's own promises: one shared instance, a
/// configuration that keeps nothing, and a session that is let go with its
/// client.
struct URLSessionHTTPClientTests {
    @Test("the default configuration stores nothing: no cookies, no cache, bounded waits")
    func defaultConfiguration() {
        let configuration = URLSessionHTTPClient.defaultConfiguration()
        #expect(configuration.httpCookieStorage == nil)
        #expect(configuration.httpShouldSetCookies == false)
        #expect(configuration.httpCookieAcceptPolicy == .never)
        #expect(configuration.requestCachePolicy == .reloadIgnoringLocalCacheData)
        // No cache to write to either: the policy alone only stops reads,
        // and an ephemeral configuration comes with a memory cache.
        #expect(URLSessionConfiguration.ephemeral.urlCache != nil)
        #expect(configuration.urlCache == nil)
        #expect(configuration.timeoutIntervalForRequest == 10)
        #expect(configuration.timeoutIntervalForResource == 30)
        // A new object each time: changing one changes no client.
        configuration.timeoutIntervalForRequest = 99
        #expect(URLSessionHTTPClient.defaultConfiguration().timeoutIntervalForRequest == 10)
    }

    @Test("the shared client is one client")
    func shared() {
        #expect(URLSessionHTTPClient.shared.redirectRefusal === URLSessionHTTPClient.shared.redirectRefusal)
    }

    @Test("a client answers through its own configuration, and copies share one session")
    func sendsAndCopies() async throws {
        let configuration = URLSessionHTTPClient.defaultConfiguration()
        configuration.protocolClasses = [AnsweringStubProtocol.self]
        let client = URLSessionHTTPClient(configuration: configuration)
        let copy = client
        #expect(client.redirectRefusal === copy.redirectRefusal)
        let (data, response) = try await copy.send(URLRequest(url: try #require(URL(string: "https://elsewhere.test/ok"))))
        #expect(response.statusCode == 200)
        #expect(data == Data("answered".utf8))
    }

    @Test("a client that is dropped lets its session go, delegate and all")
    func droppedClientInvalidatesItsSession() async throws {
        weak var delegate: RedirectRefusal?
        do {
            let configuration = URLSessionHTTPClient.defaultConfiguration()
            configuration.protocolClasses = [AnsweringStubProtocol.self]
            let client = URLSessionHTTPClient(configuration: configuration)
            delegate = client.redirectRefusal
            _ = try await client.send(URLRequest(url: try #require(URL(string: "https://elsewhere.test/ok"))))
            #expect(delegate != nil)
        }
        // A session keeps its delegate until it is invalidated, which
        // happens off this task once the last copy of the client is gone.
        for _ in 0..<200 where delegate != nil {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(delegate == nil)
    }
}

/// Answers every request 200, without touching the network.
final class AnsweringStubProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let client, let url = request.url,
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)
        else { return }
        client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client.urlProtocol(self, didLoad: Data("answered".utf8))
        client.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
