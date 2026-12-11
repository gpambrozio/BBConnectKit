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

    // A barrier: requests to a held path wait, whatever their caller does
    // (cancelled or not), until the test releases them.
    private var heldPaths: Set<String> = []
    private var waiting: [String: [CheckedContinuation<Void, Never>]] = [:]
    private var arrivals: [String: [CheckedContinuation<Void, Never>]] = [:]

    func hold(_ path: String) {
        heldPaths.insert(path)
    }

    /// Returns once a request to the held `path` is waiting.
    func held(_ path: String) async {
        if waiting[path]?.isEmpty == false { return }
        await withCheckedContinuation { arrivals[path, default: []].append($0) }
    }

    func release(_ path: String) {
        heldPaths.remove(path)
        for request in waiting.removeValue(forKey: path) ?? [] { request.resume() }
    }

    var paths: [String] { requests.compactMap { $0.url?.path() } }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let path = request.url?.path() ?? ""
        if heldPaths.contains(path) {
            await withCheckedContinuation { request in
                waiting[path, default: []].append(request)
                for arrival in arrivals.removeValue(forKey: path) ?? [] { arrival.resume() }
            }
        }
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
