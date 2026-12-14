import Foundation
import Security

/// What a ``DeviceAccessStore`` holds: every device sign-in it could read,
/// sorted by origin, and the account of every item it could not. An
/// unreadable item never hides the others; it is named so the app can offer
/// to forget it.
public struct StoredDeviceAccesses: Equatable, Sendable {
    /// Every sign-in that could be read, sorted by origin.
    public var accesses: [DeviceAccess]
    /// The origin of every stored item that does not read as a sign-in for
    /// that origin, sorted.
    public var unreadableOrigins: [String]

    /// What a store holds; empty by default.
    public init(accesses: [DeviceAccess] = [], unreadableOrigins: [String] = []) {
        self.accesses = accesses
        self.unreadableOrigins = unreadableOrigins
    }
}

/// Where device sign-ins are kept between launches: one per origin.
///
/// ``KeychainDeviceAccessStore`` is the one to use in an app. The protocol
/// is the seam for everything above it: conform an in-memory type to test
/// without the Keychain. A ``DeviceAccessClient`` writes every renewed
/// sign-in to the store it was given. Methods are synchronous and may block
/// on the Keychain.
///
/// A store is handed the sign-in itself, token and key, so what its `save`
/// throws is not trusted with words: when a client's renewal is not kept,
/// ``DeviceAccessError/storage(_:)`` and
/// ``DeviceAccessClient/storageProblem`` name your error by its type (or a
/// system error domain) and its code only.
///
/// Treat such an error the same way in your own code: do not log or show
/// its text, or the text of the database or coder error underneath it,
/// which can quote the row it rejected, with the token and, for a software
/// key, the private key. Have your store throw an error of its own that
/// says which operation failed and carries a code, as
/// ``KeychainDeviceAccessStoreError/status(_:operation:)`` does, and log
/// that. The code shown in ``DeviceAccessClient/storageProblem`` is your
/// error's `errorCode` when it conforms to `CustomNSError`; for an enum
/// without one, it is the index of the case.
public protocol DeviceAccessStore: Sendable {
    /// Every stored sign-in, and the origin of every item that could not be read.
    func loadAll() throws -> StoredDeviceAccesses
    /// The sign-in stored for `origin`, or nil. An unreadable item reads as nil.
    func load(origin: String) throws -> DeviceAccess?
    /// Stores `access` under its origin, replacing any earlier one for that
    /// origin and leaving the others alone.
    func save(_ access: DeviceAccess) throws
    /// Removes the sign-in stored for `origin`. Removing one that is not
    /// there is not an error.
    func delete(origin: String) throws
}

/// Why the Keychain did not keep or give back a device sign-in. Messages
/// name the `OSStatus` and never an item's data, which holds the key and the
/// token.
public enum KeychainDeviceAccessStoreError: MessageError, Equatable, Sendable {
    /// The Keychain refused: its `OSStatus`, and what was being done.
    case status(OSStatus, operation: KeychainOperation)
    /// The sign-in could not be encoded to be stored.
    case unencodable

    public var message: String {
        switch self {
        case .status(let status, let operation):
            let text = SecCopyErrorMessageString(status, nil) as String? ?? "unknown error"
            return "Could not \(operation.rawValue) a device sign-in in the Keychain: \(text) (OSStatus \(status))"
        case .unencodable:
            return "Could not prepare a device sign-in for the Keychain."
        }
    }
}

/// Device sign-ins in the Keychain: generic-password items, one per origin.
/// The service is the app's, the account is the origin
/// (`scheme://host[:port]`), and the data is the JSON-encoded
/// ``DeviceAccess``: the device key (a Secure Enclave blob, or a software
/// key's scalar) and the access token.
///
/// Items are `AfterFirstUnlockThisDeviceOnly`: never synced, never restored
/// to another device, readable in the background once the device has been
/// unlocked. Where they live, with or without an access group, is as
/// ``KeychainPairingStore`` describes.
///
/// A loaded item is decoded through ``DeviceAccess``'s validating decoder
/// and must name the origin it is stored under, so an item naming another
/// server is reported as unreadable, never trusted: its token and proofs
/// would be sent to whatever origin it names.
public struct KeychainDeviceAccessStore: DeviceAccessStore {
    /// The generic-password service every item is kept under. Use one that
    /// is your app's own, such as `<bundle id>.devices`, and not the one
    /// its pairings use.
    public let service: String
    /// The Keychain access group, or nil for the app's default.
    public let accessGroup: String?
    private let items: KeychainItems

    /// A store over the items of `service`. Making one touches nothing.
    ///
    /// - Parameters:
    ///   - service: The generic-password service, your app's own.
    ///   - accessGroup: A Keychain access group from the app's
    ///     `keychain-access-groups` entitlement, with its team prefix; nil
    ///     for the app's default group.
    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
        items = KeychainItems(service: service, accessGroup: accessGroup)
    }

    public func loadAll() throws -> StoredDeviceAccesses {
        var stored = StoredDeviceAccesses()
        for account in try keychain({ () throws(KeychainStatus) in try items.accounts() }) {
            switch try read(account: account) {
            case .missing: continue // Gone since it was listed: nothing to report.
            case .access(let access): stored.accesses.append(access)
            case .unreadable: stored.unreadableOrigins.append(account)
            }
        }
        stored.accesses.sort { $0.origin < $1.origin }
        stored.unreadableOrigins.sort()
        return stored
    }

    public func load(origin: String) throws -> DeviceAccess? {
        if case .access(let access) = try read(account: origin) { return access }
        return nil
    }

    private enum Item {
        case missing
        /// An item that does not read as a sign-in for its account.
        case unreadable
        case access(DeviceAccess)
    }

    private func read(account: String) throws -> Item {
        guard let data = try keychain({ () throws(KeychainStatus) in try items.data(account: account) }) else { return .missing }
        // The decoder's own error is dropped: it can quote the data.
        guard let access = try? JSONDecoder().decode(DeviceAccess.self, from: data), access.origin == account else {
            return .unreadable
        }
        return .access(access)
    }

    /// Stores `access` under its origin, replacing any item already there:
    /// the old item is deleted and a new one added, never updated in place.
    public func save(_ access: DeviceAccess) throws {
        guard let data = try? JSONEncoder().encode(access) else { throw KeychainDeviceAccessStoreError.unencodable }
        try keychain { () throws(KeychainStatus) in
            try items.replace(account: access.origin, data: data, label: "bb device sign-in for \(access.origin)")
        }
    }

    public func delete(origin: String) throws {
        try keychain { () throws(KeychainStatus) in try items.delete(account: origin) }
    }

    private func keychain<T>(_ call: () throws(KeychainStatus) -> T) throws(KeychainDeviceAccessStoreError) -> T {
        do {
            return try call()
        } catch {
            throw .status(error.status, operation: error.operation)
        }
    }
}

/// What to say about a store that did not keep a sign-in.
///
/// ``KeychainDeviceAccessStoreError`` is the kit's own and says what it
/// says: an `OSStatus`, the system's sentence for it, and what was being
/// done. Any other error is a custom store's, and that store was handed the
/// sign-in to save, token and key: a database or a coder can quote what it
/// was given in its error. So such an error is named by its code and by its
/// type, or by its domain when that is one of the system's, and its own
/// text is not used.
func storeFailureText(_ error: any Error) -> String {
    if let error = error as? KeychainDeviceAccessStoreError { return error.message }
    let nsError = error as NSError
    let systemDomains = [NSCocoaErrorDomain, NSPOSIXErrorDomain, NSOSStatusErrorDomain]
    let kind = systemDomains.contains(nsError.domain) ? nsError.domain : String(describing: type(of: error))
    return "the store failed (\(kind), code \(nsError.code))."
}
