import Foundation
import BBConnectKit

/// An HTTP client that answers each path from a script: a queue of answers
/// per path, taken in order, the last one repeating. It records every
/// request, so a test can check what was sent, and how often. A path with no
/// script answers 404.
actor ScriptedHTTPClient: HTTPClient {
    enum Answer: Sendable {
        case json(Int, String)
        case failure(any Error & Sendable)
    }

    private var scripts: [String: [Answer]] = [:]
    private(set) var requests: [URLRequest] = []
    /// How long each answer takes, so concurrent callers overlap; per path
    /// when one is given.
    private var delay: Duration = .zero
    private var delays: [String: Duration] = [:]

    func script(_ path: String, _ answers: Answer...) {
        scripts[path] = answers
    }

    func answer(_ path: String, status: Int = 200, _ body: String) {
        scripts[path] = [.json(status, body)]
    }

    func setDelay(_ delay: Duration, for path: String? = nil) {
        if let path { delays[path] = delay } else { self.delay = delay }
    }

    var paths: [String] { requests.compactMap { $0.url?.path() } }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let path = request.url?.path() ?? ""
        let wait = delays[path] ?? delay
        if wait > .zero { try await Task.sleep(for: wait) }
        var queue = scripts[path] ?? [.json(404, #"{"code":"not_found","message":"Not found"}"#)]
        let answer = queue.count > 1 ? queue.removeFirst() : queue[0]
        scripts[path] = queue
        switch answer {
        case .failure(let error):
            throw error
        case .json(let status, let body):
            guard let url = request.url,
                  let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["content-type": "application/json"])
            else { throw URLError(.badURL) }
            return (Data(body.utf8), response)
        }
    }
}

/// bb's error answer.
func bbError(_ code: String) -> String {
    #"{"code":"\#(code)","message":"refused"}"#
}
