import Foundation

/// One request as the loopback server read it.
struct HTTPRequest: Sendable {
    var method: String
    /// The request target as sent: path and query.
    var target: String
    /// Header names lowercased.
    var headers: [String: String]
    var body: Data

    var path: String { target.split(separator: "?", maxSplits: 1).first.map(String.init) ?? target }
}

struct HTTPResponse: Sendable {
    var status: Int
    var body: Data

    static func json(_ status: Int = 200, _ object: [String: Any]) -> HTTPResponse {
        let body = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
        return HTTPResponse(status: status, body: body)
    }

    /// An answer whose body is a top-level JSON array.
    static func json(_ status: Int = 200, array: [Any]) -> HTTPResponse {
        let body = (try? JSONSerialization.data(withJSONObject: array, options: [.sortedKeys])) ?? Data("[]".utf8)
        return HTTPResponse(status: status, body: body)
    }
}

/// A tiny HTTP/1.1 server for the demo: plain BSD sockets, bound to
/// 127.0.0.1 only, on a port the system picks, one request per connection.
/// It exists so the example can show BBConnectKit talking over a real
/// `URLSession` without a real bb. Not for anything else.
final class LoopbackHTTPServer: @unchecked Sendable {
    struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    let port: UInt16
    private let listener: Int32
    private let handler: @Sendable (HTTPRequest) -> HTTPResponse
    private let lock = NSLock()
    private var stopped = false

    init(handler: @escaping @Sendable (HTTPRequest) -> HTTPResponse) throws {
        self.handler = handler
        (listener, port) = try Self.listenOnLoopback()

        let thread = Thread { [self] in acceptLoop() }
        thread.name = "StandInBB loopback server"
        thread.start()
    }

    /// A listening socket on 127.0.0.1 and the port the system gave it.
    private static func listenOnLoopback() throws -> (socket: Int32, port: UInt16) {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        guard listener >= 0 else { throw Failure(description: "socket: \(String(cString: strerror(errno)))") }
        var yes: Int32 = 1
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0 // any free port
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1")) // loopback only
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(listener, 16) == 0 else {
            let reason = String(cString: strerror(errno))
            close(listener)
            throw Failure(description: "bind/listen on 127.0.0.1: \(reason)")
        }
        var actual = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &actual) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listener, $0, &length) }
        }
        guard named == 0 else {
            let reason = String(cString: strerror(errno))
            close(listener)
            throw Failure(description: "getsockname: \(reason)")
        }
        return (listener, UInt16(bigEndian: actual.sin_port))
    }

    /// Stops accepting. A request being answered still finishes.
    func stop() {
        lock.withLock { stopped = true }
        // `accept` does not wake when its socket is closed from another
        // thread, so knock once.
        let knock = socket(AF_INET, SOCK_STREAM, 0)
        if knock >= 0 {
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = port.bigEndian
            address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            _ = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(knock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            close(knock)
        }
    }

    private func acceptLoop() {
        while true {
            let client = accept(listener, nil, nil)
            if lock.withLock({ stopped }) {
                if client >= 0 { close(client) }
                close(listener)
                return
            }
            guard client >= 0 else { continue }
            serve(client)
            close(client)
        }
    }

    private func serve(_ client: Int32) {
        var yes: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        guard let request = read(client) else {
            write(client, HTTPResponse.json(400, ["code": "bad_request", "message": "Not an HTTP request"]))
            return
        }
        write(client, handler(request))
    }

    /// Reads one request: the head up to the blank line, then
    /// `Content-Length` bytes of body. Nil for anything that is not that.
    private func read(_ client: Int32) -> HTTPRequest? {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 8192)
        let separator = Data("\r\n\r\n".utf8)
        var headEnd: Data.Index?
        while headEnd == nil {
            let count = recv(client, &chunk, chunk.count, 0)
            guard count > 0, buffer.count < 1_000_000 else { return nil }
            buffer.append(contentsOf: chunk[0..<count])
            headEnd = buffer.range(of: separator)?.lowerBound
        }
        guard let headEnd, let head = String(data: buffer[..<headEnd], encoding: .utf8) else { return nil }
        var lines = head.components(separatedBy: "\r\n")
        let requestLine = lines.removeFirst().split(separator: " ")
        guard requestLine.count == 3 else { return nil }
        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            headers[line[..<colon].lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        let length = headers["content-length"].flatMap { Int($0) } ?? 0
        guard (0...1_000_000).contains(length) else { return nil }
        var body = Data(buffer[(headEnd + separator.count)...])
        while body.count < length {
            let count = recv(client, &chunk, chunk.count, 0)
            guard count > 0 else { return nil }
            body.append(contentsOf: chunk[0..<count])
        }
        return HTTPRequest(method: String(requestLine[0]), target: String(requestLine[1]), headers: headers, body: body.prefix(length))
    }

    private func write(_ client: Int32, _ response: HTTPResponse) {
        let head = "HTTP/1.1 \(response.status) \(HTTPURLResponse.localizedString(forStatusCode: response.status))\r\n"
            + "Content-Type: application/json\r\n"
            + "Content-Length: \(response.body.count)\r\n"
            + "Cache-Control: no-store\r\n"
            + "Connection: close\r\n\r\n"
        var bytes = Array(head.utf8) + Array(response.body)
        var sent = 0
        while sent < bytes.count {
            let count = bytes.withUnsafeMutableBytes { send(client, $0.baseAddress! + sent, $0.count - sent, 0) }
            guard count > 0 else { return }
            sent += count
        }
    }
}
