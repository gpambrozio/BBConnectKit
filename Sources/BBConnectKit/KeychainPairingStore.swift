import Foundation
import Security

/// Why the Keychain did not keep or give back a pairing. Messages name the
/// `OSStatus` and never an item's data, which holds the credential.
public enum KeychainPairingStoreError: MessageError, Equatable, Sendable {
    public enum Operation: String, Sendable {
        case load = "read"
        case save
        case delete = "remove"

        init(_ operation: KeychainStatus.Operation) {
            switch operation {
            case .load: self = .load
            case .save: self = .save
            case .delete: self = .delete
            }
        }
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
/// `Pairing`. Where items live, with or without an access group, is
/// `KeychainItems`'s.
///
/// A loaded item is decoded through `Pairing`'s validating decoder and must
/// name the handle it is stored under, so an item naming a server outside
/// getbb.app, or another handle, is reported as unreadable, never trusted:
/// the credential it holds is sent to whatever server it names.
public struct KeychainPairingStore: PairingStore {
    public let service: String
    public let accessGroup: String?
    private let items: KeychainItems

    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
        items = KeychainItems(service: service, accessGroup: accessGroup)
    }

    public func loadAll() throws -> StoredPairings {
        var stored = StoredPairings()
        for account in try keychain({ () throws(KeychainStatus) in try items.accounts() }) {
            // Gone since it was listed: nothing to report.
            guard let data = try keychain({ () throws(KeychainStatus) in try items.data(account: account) }) else { continue }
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

    /// Replaces any item for `pairing.handle` (`KeychainItems.replace`: never
    /// updated in place).
    public func save(_ pairing: Pairing) throws {
        guard let data = try? JSONEncoder().encode(pairing) else {
            throw KeychainPairingStoreError.unencodable
        }
        try keychain { () throws(KeychainStatus) in
            try items.replace(account: pairing.handle, data: data, label: "bb Connect pairing with \(pairing.handle)")
        }
    }

    public func delete(handle: String) throws {
        try keychain { () throws(KeychainStatus) in try items.delete(account: handle) }
    }

    /// Runs one Keychain call, naming a failure as this store's error.
    private func keychain<T>(_ call: () throws(KeychainStatus) -> T) throws(KeychainPairingStoreError) -> T {
        do {
            return try call()
        } catch {
            throw .status(error.status, operation: KeychainPairingStoreError.Operation(error.operation))
        }
    }

    /// Moves a pairing kept the old way, as the only item of `service` under
    /// the fixed account `account` (bb shell's spike and bb-menubar both used
    /// `"pairing"`), into this store under its handle, then deletes the old
    /// item. Returns the moved pairing, or nil when there was none. An old
    /// item that does not read as a pairing is deleted and nil returned: it
    /// could never be used, and pairing again replaces it.
    ///
    /// The old item may be in this store's own service (bb-menubar keeps
    /// `br.eng.gustavo.bb-menubar.connect` and moves from its fixed account
    /// to one per handle). Then an old item whose pairing's handle is the old
    /// account name already is this store's item for that handle, and is
    /// left where it is: saving it and then deleting the old item would
    /// delete the pairing. Only without an access group, where the old and
    /// the new item are one and the same.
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
        if let pairing, legacyService == service, accessGroup == nil, pairing.handle == account {
            return pairing
        }
        if let pairing { try save(pairing) }
        let deleted = SecItemDelete(legacy as CFDictionary)
        guard deleted == errSecSuccess || deleted == errSecItemNotFound else {
            throw KeychainPairingStoreError.status(deleted, operation: .delete)
        }
        return pairing
    }
}
