import Foundation
import Security

/// Why the Keychain did not keep or give back a pairing. Messages name the
/// `OSStatus` and never an item's data, which holds the credential.
public enum KeychainPairingStoreError: MessageError, Equatable, Sendable {
    public enum Operation: String, Sendable {
        case load = "read"
        case save
        case delete = "remove"
    }

    case status(OSStatus, operation: Operation)
    /// The pairing could not be encoded to be stored.
    case unencodable

    public var message: String {
        switch self {
        case .status(let status, let operation):
            let text = SecCopyErrorMessageString(status, nil) as String? ?? "unknown error"
            return "Could not \(operation.rawValue) a bb Connect pairing in the Keychain: \(text) (OSStatus \(status))"
        case .unencodable:
            return "Could not prepare a bb Connect pairing for the Keychain."
        }
    }
}

/// Pairings as generic-password items, one per handle: the service is the
/// app's, the account is the handle, and the data is the JSON-encoded
/// `Pairing`.
///
/// **Access group.** With an `accessGroup`, items are written to and read
/// from that group in the data protection keychain, so an app and its
/// extensions (or two apps of one team) can share them; the group must be in
/// the app's `keychain-access-groups` entitlement, with its team prefix.
/// Without one, items go to the app's default group: on iOS that is the data
/// protection keychain too; on macOS it is the login (file-based) keychain,
/// which an unsigned build can use. The file-based keychain ignores
/// `kSecAttrAccessible`, so there an item is not limited to this device (it
/// is never synced, but Migration Assistant carries it to a new Mac).
/// `AfterFirstUnlockThisDeviceOnly` is always requested.
///
/// A loaded item is decoded through `Pairing`'s validating decoder and must
/// name the handle it is stored under, so an item naming a server outside
/// getbb.app, or another handle, is reported as unreadable, never trusted:
/// the credential it holds is sent to whatever server it names.
public struct KeychainPairingStore: PairingStore {
    public let service: String
    public let accessGroup: String?

    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func loadAll() throws -> StoredPairings {
        var stored = StoredPairings()
        for account in try accounts() {
            // Gone since it was listed: nothing to report.
            guard let data = try data(account: account) else { continue }
            // The decoder's own error is dropped: it can quote the data.
            if let pairing = try? JSONDecoder().decode(Pairing.self, from: data),
               pairing.handle == account.lowercased() {
                stored.pairings.append(pairing)
            } else {
                stored.unreadableHandles.append(account)
            }
        }
        stored.pairings.sort { $0.handle < $1.handle }
        stored.unreadableHandles.sort()
        return stored
    }

    /// Every account of this store. Attributes only: the file-based
    /// keychain refuses (`errSecParam`) to return data for more than one item.
    private func accounts() throws -> [String] {
        var query = baseQuery
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: break
        case errSecItemNotFound: return []
        default: throw KeychainPairingStoreError.status(status, operation: .load)
        }
        return (result as? [[String: Any]] ?? []).compactMap { $0[kSecAttrAccount as String] as? String }
    }

    /// The data of the item under `account`, or nil if it went away since
    /// `accounts()` listed it.
    private func data(account: String) throws -> Data? {
        var query = itemQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data ?? Data()
        case errSecItemNotFound: return nil
        default: throw KeychainPairingStoreError.status(status, operation: .load)
        }
    }

    /// Adds the item for `pairing.handle`. If one is already there it is
    /// deleted and the add retried, never updated in place: an update keeps
    /// the existing item's access list, and an item this store did not create
    /// may let another program read the credential. The cost is that a failed
    /// second add leaves no pairing for that handle, which the thrown error
    /// names.
    public func save(_ pairing: Pairing) throws {
        guard let data = try? JSONEncoder().encode(pairing) else {
            throw KeychainPairingStoreError.unencodable
        }
        var add = itemQuery(account: pairing.handle)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrLabel as String] = "bb Connect pairing with \(pairing.handle)"
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            try delete(handle: pairing.handle)
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw KeychainPairingStoreError.status(status, operation: .save)
        }
    }

    public func delete(handle: String) throws {
        let status = SecItemDelete(itemQuery(account: handle) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainPairingStoreError.status(status, operation: .delete)
        }
    }

    /// Moves a pairing kept the old way, as the only item of `service` under
    /// the fixed account `account` (bb shell's spike and bb-menubar both used
    /// `"pairing"`), into this store under its handle, then deletes the old
    /// item. Returns the moved pairing, or nil when there was none. An old
    /// item that does not read as a pairing is deleted and nil returned: it
    /// could never be used, and pairing again replaces it.
    @discardableResult
    public func migrateSingleAccountItem(service legacyService: String, account: String = "pairing") throws -> Pairing? {
        let legacy: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: legacyService,
            kSecAttrAccount as String: account,
        ]
        var query = legacy
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: break
        case errSecItemNotFound: return nil
        default: throw KeychainPairingStoreError.status(status, operation: .load)
        }
        let pairing = (result as? Data).flatMap { try? JSONDecoder().decode(Pairing.self, from: $0) }
        if let pairing { try save(pairing) }
        let deleted = SecItemDelete(legacy as CFDictionary)
        guard deleted == errSecSuccess || deleted == errSecItemNotFound else {
            throw KeychainPairingStoreError.status(deleted, operation: .delete)
        }
        return pairing
    }

    /// Every item of this store: the service, plus the access group and the
    /// data protection keychain when there is a group.
    private var baseQuery: [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }

    private func itemQuery(account: String) -> [String: Any] {
        var query = baseQuery
        query[kSecAttrAccount as String] = account
        return query
    }
}
