import Foundation
import Security

/// What a store holds: every device sign-in it could read, sorted by origin,
/// and the account of every item it could not. An unreadable item never
/// hides the others; it is named so the app can offer to forget it.
public struct StoredDeviceAccesses: Equatable, Sendable {
    public var accesses: [DeviceAccess]
    public var unreadableOrigins: [String]

    public init(accesses: [DeviceAccess] = [], unreadableOrigins: [String] = []) {
        self.accesses = accesses
        self.unreadableOrigins = unreadableOrigins
    }
}

/// Where device sign-ins are kept between launches: one per origin.
/// Injected, so everything above it is tested without the Keychain.
public protocol DeviceAccessStore: Sendable {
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
    case status(OSStatus, operation: KeychainPairingStoreError.Operation)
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

/// Device sign-ins as generic-password items, one per origin: the service is
/// the app's (bb shell: `com.gpambrozio.bbshell.devices`), the account is the
/// origin (`scheme://host[:port]`, so bb shell's host id is `direct:` +
/// account), and the data is the JSON-encoded `DeviceAccess`. Items are
/// `AfterFirstUnlockThisDeviceOnly`: never synced, never restored to another
/// device. Where they live, with or without an access group, is
/// `KeychainItems`'s.
///
/// A loaded item is decoded through `DeviceAccess`'s validating decoder and
/// must name the origin it is stored under, so an item naming another server
/// is reported as unreadable, never trusted: its token and proofs would be
/// sent to whatever origin it names.
public struct KeychainDeviceAccessStore: DeviceAccessStore {
    public let service: String
    public let accessGroup: String?
    private let items: KeychainItems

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
            throw .status(error.status, operation: KeychainPairingStoreError.Operation(error.operation))
        }
    }
}
