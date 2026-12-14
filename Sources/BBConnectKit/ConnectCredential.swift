import Foundation

/// This device's pairing with one remote bb, as redeemed from a machine code
/// (``ConnectPairing/redeem(code:deviceName:http:)``).
///
/// ``credential`` is a password: it is what the getbb.app relay accepts, in
/// the `x-bb-connect-machine` header, in front of a server whose API runs
/// commands. Keep it in memory and in the Keychain (``KeychainPairingStore``)
/// and nowhere else. Every rendering of a pairing — `description`,
/// `debugDescription`, `dump`, a `Mirror` — shows the other fields and
/// redacts it, so a pairing that ends up in a log line, an error, or a test
/// failure does not carry it along. `Codable` is for the Keychain item alone.
///
/// A pairing is valid by construction, whether built or decoded: its server
/// is `https://<handle>.getbb.app`, and its machine id and credential are
/// header-safe tokens. A stored item is never trusted to be what the app
/// wrote, since the credential it holds is sent to whatever server it names.
public struct Pairing: Codable, Equatable, Sendable {
    /// `https://<handle>.getbb.app`, the server's address through the relay.
    public let serverURL: URL
    /// The server's DNS label under getbb.app, lowercased, which names it to
    /// the user and keys its stored item.
    public let handle: String
    /// This device's id in the getbb.app dashboard. Not a secret.
    public let machineId: String
    /// The machine credential: a password. Never log or display it.
    public let credential: String

    /// The longest machine id or credential accepted. Far above anything
    /// getbb.app mints; it bounds what goes into a request header.
    public static let maxTokenLength = 4096

    /// A pairing from its parts, checked: throws naming the first field that
    /// is not what a pairing can hold (never its value).
    ///
    /// - Parameters:
    ///   - serverURL: Exactly `https://<handle>.getbb.app`: no port, path,
    ///     query or credentials.
    ///   - handle: `serverURL`'s label under getbb.app, lowercased.
    ///   - machineId: A header-safe token (``isHeaderToken(_:)``).
    ///   - credential: A header-safe token (``isHeaderToken(_:)``).
    public init(serverURL: URL, handle: String, machineId: String, credential: String) throws(PairingValidationError) {
        guard ConnectPairing.handle(forServerURL: serverURL.absoluteString) == handle else { throw .serverURL }
        guard Self.isHeaderToken(machineId) else { throw .machineId }
        guard Self.isHeaderToken(credential) else { throw .credential }
        self.serverURL = serverURL
        self.handle = handle
        self.machineId = machineId
        self.credential = credential
    }

    /// Decodes a stored pairing through the same checks as
    /// ``init(serverURL:handle:machineId:credential:)``. A failure is a
    /// `DecodingError` that names the field, never its value.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        do {
            try self.init(
                serverURL: container.decode(URL.self, forKey: .serverURL),
                handle: container.decode(String.self, forKey: .handle),
                machineId: container.decode(String.self, forKey: .machineId),
                credential: container.decode(String.self, forKey: .credential)
            )
        } catch let error as PairingValidationError {
            // The message names the field, never its value.
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: error.message))
        }
    }

    /// Whether `value` is one to ``maxTokenLength`` visible ASCII characters:
    /// no space, tab, CR, LF, or anything outside ASCII, so the value cannot
    /// split or corrupt the header it is sent in. Public so an app can hold
    /// its own header secrets to the same rule.
    public static func isHeaderToken(_ value: String) -> Bool {
        let bytes = value.utf8
        return (1...maxTokenLength).contains(bytes.count) && bytes.allSatisfy { (0x21...0x7E).contains($0) }
    }

    /// What every rendering shows in place of a credential
    /// (``Redaction/placeholder``). Public so an app can redact its own
    /// secrets the same way.
    public static let redacted = Redaction.placeholder
}

// MARK: - Requests through the relay

public extension Pairing {
    /// The header the getbb.app relay takes a pairing's credential in, on
    /// every HTTP request to the paired server: `x-bb-connect-machine`. A
    /// WebSocket upgrade needs a desktop session instead
    /// (``ConnectSession/dialHeaders(pairing:http:)``).
    static let credentialHeader = "x-bb-connect-machine"

    /// The headers that sign a request to this pairing's server in through
    /// the relay: ``credentialHeader`` with the ``credential``. The value is
    /// a password: send it only to ``serverURL``, never follow a redirect
    /// with it, and never log it.
    var relayHeaders: [String: String] {
        [Self.credentialHeader: credential]
    }

    /// A request to `path` on this pairing's server through the relay,
    /// carrying the credential (``relayHeaders``) and no cookies.
    ///
    /// Send it with an ``HTTPClient`` that does not follow redirects, such
    /// as ``URLSessionHTTPClient``: the request carries the credential, and
    /// a followed redirect would carry it elsewhere.
    ///
    /// ```swift
    /// if let request = pairing.relayRequest(path: "/api/v1/threads", queryItems: [
    ///     URLQueryItem(name: "limit", value: "20"),
    /// ]) {
    ///     let (data, response) = try await URLSessionHTTPClient.shared.send(request)
    /// }
    /// ```
    ///
    /// - Parameters:
    ///   - path: The absolute path on the server, starting with `/`, not
    ///     percent-encoded.
    ///   - method: The HTTP method. `GET` by default.
    ///   - queryItems: The query, if any, not percent-encoded. A literal `+`
    ///     is sent as `%2B`, so bb reads it as a plus and not as a space.
    /// - Returns: The request, or nil when `path` does not start with `/`.
    func relayRequest(path: String, method: String = "GET", queryItems: [URLQueryItem] = []) -> URLRequest? {
        guard path.hasPrefix("/"), var components = URLComponents(url: serverURL, resolvingAgainstBaseURL: false) else {
            return nil
        }
        components.path = path
        components.setQuery(queryItems)
        // The origin never moves, whatever the path holds.
        guard let url = components.url, url.host() == serverURL.host(), url.scheme == serverURL.scheme, url.port == nil else {
            return nil
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        request.setValue(credential, forHTTPHeaderField: Self.credentialHeader)
        return request
    }
}

/// Which field made a pairing invalid. Messages name the field only.
public enum PairingValidationError: MessageError, Equatable, Sendable {
    /// The server is not `https://<handle>.getbb.app`, or does not match the handle.
    case serverURL
    /// The machine id is not a header-safe token.
    case machineId
    /// The credential is not a header-safe token.
    case credential

    public var message: String {
        switch self {
        case .serverURL: "A bb Connect pairing's server must be https://<handle>.getbb.app."
        case .machineId: "A bb Connect pairing's machine id must be 1 to 4096 visible ASCII characters."
        case .credential: "A bb Connect pairing's credential must be 1 to 4096 visible ASCII characters."
        }
    }
}

extension Pairing: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The pairing with its credential redacted.
    public var description: String {
        "Pairing(serverURL: \(serverURL.absoluteString), handle: \(handle), machineId: \(machineId), credential: \(Self.redacted))"
    }

    /// The same as ``description``: the credential is redacted here too.
    public var debugDescription: String { description }

    /// A mirror whose `credential` child is redacted, so `dump` and test
    /// failures do not show it.
    public var customMirror: Mirror {
        Mirror(self, children: [
            "serverURL": serverURL,
            "handle": handle,
            "machineId": machineId,
            "credential": Self.redacted,
        ], displayStyle: .struct)
    }
}

/// What a ``PairingStore`` holds: every pairing it could read, sorted by
/// handle, and the handle of every item it could not. An unreadable item
/// never hides the others; it is named so the app can offer to forget it.
public struct StoredPairings: Equatable, Sendable {
    /// Every pairing that could be read, sorted by handle.
    public var pairings: [Pairing]
    /// The handle of every stored item that does not read as a pairing for
    /// that handle, sorted.
    public var unreadableHandles: [String]

    /// What a store holds; empty by default.
    public init(pairings: [Pairing] = [], unreadableHandles: [String] = []) {
        self.pairings = pairings
        self.unreadableHandles = unreadableHandles
    }
}

/// Where pairings are kept between launches: one per handle, so a device can
/// be paired with several bbs.
///
/// ``KeychainPairingStore`` is the one to use in an app. The protocol is the
/// seam for everything above it: conform an in-memory type to test without
/// the Keychain. Methods are synchronous and may block on the Keychain, so
/// call them off the main actor when that matters.
public protocol PairingStore: Sendable {
    /// Every stored pairing, and the handle of every item that could not be read.
    func loadAll() throws -> StoredPairings
    /// The pairing stored under `handle` (compared without case), or nil
    /// when there is none or it does not read as a pairing. Defaults to
    /// searching ``loadAll()``.
    func load(handle: String) throws -> Pairing?
    /// Stores `pairing` under its handle, replacing any earlier pairing with
    /// the same handle and leaving the others alone.
    func save(_ pairing: Pairing) throws
    /// Removes the pairing stored under `handle`. Removing one that is not
    /// there is not an error.
    func delete(handle: String) throws
    /// The handle of every stored item, readable or not, without reading what
    /// any of them holds: what removing them all needs, so an item whose
    /// secret this app may no longer read can still be removed. Defaults to
    /// the handles ``loadAll()`` names.
    func handles() throws -> [String]
}

public extension PairingStore {
    /// The handles ``loadAll()`` names: the readable pairings', then the
    /// unreadable items'.
    func handles() throws -> [String] {
        let stored = try loadAll()
        return stored.pairings.map(\.handle) + stored.unreadableHandles
    }

    /// The pairing ``loadAll()`` has under `handle`, or nil.
    func load(handle: String) throws -> Pairing? {
        let wanted = handle.lowercased()
        return try loadAll().pairings.first { $0.handle.lowercased() == wanted }
    }
}
