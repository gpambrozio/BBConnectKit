import Foundation
import BBConnectKit

/// An HTTP client whose every request fails before an answer arrives, as a
/// relay that cannot be reached does. It records the requests, so a test can
/// still check what would have been sent.
actor TransportFailureHTTPClient: HTTPClient {
    private let error: any Error
    private(set) var requests: [URLRequest] = []

    init(_ error: any Error) {
        self.error = error
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        throw error
    }
}

/// A transport failure that names the credential it was sent with, so a test
/// can show that no text built around the failure carries it.
struct CredentialEchoingError: MessageError {
    let credential: String
    var message: String { "connection reset while sending \(credential)" }
}

/// What the kit says about a `CredentialEchoingError`: its type, and none of
/// its words.
let credentialEchoingFailureText = "The request failed (CredentialEchoingError, code 1)."

/// An HTTP client that fails every request with an error quoting all of it —
/// the URL with its query, every header, the body — as a diagnostic
/// transport might. It keeps the requests, so a test can name what must not
/// come back out.
actor RequestEchoingHTTPClient: HTTPClient {
    /// How the failure carries the request's text.
    enum Shape: Sendable, CaseIterable {
        /// A Swift error whose message is the text.
        case messageError
        /// A URL loading error with the text as its localized description.
        case urlError
        /// A POSIX error with the text as its localized description.
        case posixError
        /// An error of some other domain, with the text in its `userInfo`.
        case otherDomain
    }

    struct Echo: MessageError {
        let message: String
    }

    private let shape: Shape
    private(set) var requests: [URLRequest] = []

    init(_ shape: Shape) {
        self.shape = shape
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let headers = (request.allHTTPHeaderFields ?? [:]).map { "\($0.key): \($0.value)" }.sorted().joined(separator: "; ")
        let body = request.httpBody.map { String(decoding: $0, as: UTF8.self) } ?? ""
        let text = "reset while sending \(request.httpMethod ?? "") \(request.url?.absoluteString ?? "") [\(headers)] \(body)"
        let userInfo: [String: Any] = [
            NSLocalizedDescriptionKey: text, NSLocalizedFailureReasonErrorKey: text, NSDebugDescriptionErrorKey: text,
        ]
        switch shape {
        case .messageError: throw Echo(message: text)
        case .urlError: throw URLError(.networkConnectionLost, userInfo: userInfo)
        case .posixError: throw NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNRESET), userInfo: userInfo)
        case .otherDomain: throw NSError(domain: text, code: 7, userInfo: userInfo)
        }
    }
}

/// Everything about `error` that an app could show or log.
func everyRendering(of error: any Error) -> String {
    var dumped = ""
    dump(error, to: &dumped)
    return [
        errorText(error), error.localizedDescription, (error as NSError).localizedDescription,
        String(describing: error), String(reflecting: error), dumped,
    ].joined(separator: "\n")
}
