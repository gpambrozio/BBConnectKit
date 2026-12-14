import Foundation
import Security

/// Generic-password items of one service, optionally in an access group: what
/// `KeychainPairingStore` and `KeychainDeviceAccessStore` share. Each store
/// decides what an item's data is and turns a failed `OSStatus` into its own
/// error, so a message names what was being kept.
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
struct KeychainItems: Sendable {
    let service: String
    let accessGroup: String?

    /// Every account of this service. Attributes only: the file-based
    /// keychain refuses (`errSecParam`) to return data for more than one item.
    func accounts() throws(KeychainStatus) -> [String] {
        var query = baseQuery
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: break
        case errSecItemNotFound: return []
        default: throw KeychainStatus(status: status, operation: .load)
        }
        return (result as? [[String: Any]] ?? []).compactMap { $0[kSecAttrAccount as String] as? String }
    }

    /// The data of the item under `account`, or nil if there is none (it may
    /// have gone away since `accounts()` listed it).
    func data(account: String) throws(KeychainStatus) -> Data? {
        var query = itemQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data ?? Data()
        case errSecItemNotFound: return nil
        default: throw KeychainStatus(status: status, operation: .load)
        }
    }

    /// Adds the item for `account`. If one is already there it is deleted
    /// and the add retried, never updated in place: an update keeps the
    /// existing item's access list, and an item this store did not create may
    /// let another program read the secret. The cost is that a failed second
    /// add leaves no item for that account, which the thrown error names.
    func replace(account: String, data: Data, label: String) throws(KeychainStatus) {
        var add = itemQuery(account: account)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrLabel as String] = label
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            try delete(account: account)
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw KeychainStatus(status: status, operation: .save) }
    }

    /// Removing an item that is not there is not an error.
    func delete(account: String) throws(KeychainStatus) {
        let status = SecItemDelete(itemQuery(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStatus(status: status, operation: .delete)
        }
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

/// One item found by `KeychainItems.found(service:account:)`: a persistent
/// reference, through which it alone is read and deleted, and the access
/// group it is in, if the Keychain names one.
struct FoundItem: Sendable {
    let reference: Data
    let accessGroup: String?
}

extension KeychainItems {
    /// Every generic password of `service` under `account`, wherever this
    /// app may read it: no access group is given, so on iOS that is every
    /// group the app has, and on macOS it is the file-based keychain.
    /// Attributes and references only, never data.
    static func found(service: String, account: String) throws(KeychainStatus) -> [FoundItem] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecReturnPersistentRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: break
        case errSecItemNotFound: return []
        default: throw KeychainStatus(status: status, operation: .load)
        }
        return (result as? [[String: Any]] ?? []).compactMap { attributes in
            guard let reference = attributes[kSecValuePersistentRef as String] as? Data else { return nil }
            return FoundItem(reference: reference, accessGroup: attributes[kSecAttrAccessGroup as String] as? String)
        }
    }

    /// The data of the item `reference` names, or nil if it is gone.
    static func data(of item: FoundItem) throws(KeychainStatus) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecValuePersistentRef as String: item.reference,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data ?? Data()
        case errSecItemNotFound: return nil
        default: throw KeychainStatus(status: status, operation: .load)
        }
    }

    /// Deletes the item `reference` names and no other. Deleting one that
    /// is gone is not an error.
    static func delete(_ item: FoundItem) throws(KeychainStatus) {
        let status = SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecValuePersistentRef as String: item.reference,
        ] as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStatus(status: status, operation: .delete)
        }
    }
}

/// A Keychain call that did not succeed, and what it was for.
struct KeychainStatus: Error, Equatable, Sendable {
    let status: OSStatus
    let operation: KeychainOperation
}

/// What a Keychain store was doing when the Keychain refused: the
/// `operation` of ``KeychainPairingStoreError/status(_:operation:)`` and
/// ``KeychainDeviceAccessStoreError/status(_:operation:)``. The raw value is
/// the verb the error's message uses.
public enum KeychainOperation: String, Sendable {
    /// Reading or listing items.
    case load = "read"
    /// Adding or replacing an item.
    case save
    /// Removing an item.
    case delete = "remove"
}
