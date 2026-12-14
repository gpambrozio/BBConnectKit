import Foundation

/// One HTTP round trip.
///
/// Everything in BBConnectKit that talks to getbb.app or to a bb server takes
/// an `HTTPClient`, so an app can hand in its own transport and tests can
/// answer from a table instead of the network.
///
/// A conforming client **must not follow redirects**: the requests it is
/// given carry credentials (a pairing's machine credential, a device's
/// access token and proof), and a followed redirect would carry them to
/// whatever host the `Location` names. Hand the 3xx back as the answer;
/// every caller here treats it as a refusal. It should not store or send
/// cookies either. ``URLSessionHTTPClient`` does both.
public protocol HTTPClient: Sendable {
    /// Sends `request` and returns the answer's body and head, whatever its
    /// status. Throws only when no answer arrived.
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// The `URLSession` client BBConnectKit uses by default.
///
/// - **Ephemeral, and no cache**: nothing is written to disk, and no answer
///   is kept in a cache or read from one.
/// - **No cookies**: none are stored and none are sent, so every request
///   carries exactly the headers its caller set.
/// - **No redirects**: a 3xx is handed back as the answer, never followed
///   (see ``HTTPClient``).
/// - **Bounded**: 10 s between bytes and 30 s for a request as a whole, so a
///   server that trickles its answer cannot hold a request open.
///
/// ``shared`` is the one every call in the kit defaults to. Make your own
/// with ``init(configuration:)`` to change the timeouts or the proxy
/// settings; start from ``defaultConfiguration()`` to keep the rest.
public struct URLSessionHTTPClient: HTTPClient {
    /// The client every call in BBConnectKit uses unless given another.
    public static let shared = URLSessionHTTPClient()

    private let box: SessionBox

    /// A client with ``defaultConfiguration()``.
    public init() {
        self.init(configuration: Self.defaultConfiguration())
    }

    /// A client with a configuration of your own. Start from
    /// ``defaultConfiguration()`` and change what you need: a configuration
    /// that stores cookies or answers from a cache gives up what the default
    /// one promises. Redirects are refused whatever the configuration.
    public init(configuration: URLSessionConfiguration) {
        box = SessionBox(configuration: configuration)
    }

    /// The configuration ``init()`` uses: ephemeral, no cache, no cookies
    /// stored or sent, a 10 s request timeout and a 30 s resource timeout.
    /// Each call returns a new object, so changing it changes no client.
    public static func defaultConfiguration() -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 10
        configuration.timeoutIntervalForResource = 30
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        // No cache at all. The policy above only stops reads: an ephemeral
        // configuration still has a memory cache, and `shared` lives as long
        // as the process, so an answer could outlive the sign-in it was for.
        configuration.urlCache = nil
        // No cookie store. The relay's desktop session is minted over this
        // client and belongs on one `/ws` upgrade only; a `Set-Cookie` that
        // came with it must not be kept and replayed on every later request.
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        return configuration
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        // The box, and so the session, stays alive until the answer is in.
        let box = box
        defer { withExtendedLifetime(box) {} }
        let (data, response) = try await box.session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        return (data, http)
    }

    /// The session's delegate, which the session keeps alive until it is
    /// invalidated: tests watch it to see a dropped client let go.
    var redirectRefusal: RedirectRefusal { box.delegate }
}

/// Owns a client's `URLSession`. A session keeps its delegate, and itself,
/// alive until it is invalidated, so the last copy of a client going away
/// invalidates it (requests already out still finish).
private final class SessionBox: Sendable {
    let session: URLSession
    let delegate: RedirectRefusal

    init(configuration: URLSessionConfiguration) {
        delegate = RedirectRefusal()
        session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }
}

/// Declines every redirect, so `URLSession` returns the 3xx itself. Stateless,
/// so `Sendable` as checked, not `@unchecked`.
final class RedirectRefusal: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
