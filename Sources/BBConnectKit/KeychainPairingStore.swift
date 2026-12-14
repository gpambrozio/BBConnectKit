import Foundation
import Security

/// Why the Keychain did not keep or give back a pairing. Messages name the
/// `OSStatus` and never an item's data, which holds the credential.
public enum KeychainPairingStoreError: MessageError, Equatable, Sendable {
    /// What the store was doing (``KeychainOperation``, under the name it
    /// had when it was nested here).
    public typealias Operation = KeychainOperation

    /// The Keychain refused: its `OSStatus`, and what was being done. On
    /// iOS, `errSecMissingEntitlement` (-34018) means the access group is
    /// not in the app's `keychain-access-groups` entitlement.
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

/// Pairings in the Keychain: generic-password items, one per handle. The
/// service is the app's, the account is the handle, and the data is the
/// JSON-encoded ``Pairing``.
///
/// ```swift
/// let store = KeychainPairingStore(service: "com.example.myapp.pairings")
/// try store.save(pairing)
/// let stored = try store.loadAll()   // .pairings, .unreadableHandles
/// ```
///
/// **Where items live.** With an `accessGroup`, items are written to and
/// read from that group in the data protection keychain, so an app and its
/// extensions (or two apps of one team) can share them; the group must be in
/// the app's `keychain-access-groups` entitlement, with its team prefix.
/// Without one, items go to the app's default group: on iOS that is the data
/// protection keychain too; on macOS it is the login (file-based) keychain,
/// which an unsigned build can use. `AfterFirstUnlockThisDeviceOnly` is
/// always requested, so items are never synced and never restored to
/// another device; the file-based keychain ignores that attribute (an item
/// there is not synced either, but Migration Assistant carries it to a new
/// Mac).
///
/// **What is trusted.** A loaded item is decoded through ``Pairing``'s
/// validating decoder and must name the handle it is stored under, so an
/// item naming a server outside getbb.app, or another handle, is reported as
/// unreadable, never trusted: the credential it holds is sent to whatever
/// server it names. An item is replaced by deleting and adding, never
/// updated in place, so it never inherits another item's access list.
public struct KeychainPairingStore: PairingStore {
    /// The generic-password service every item is kept under. Use one that
    /// is your app's own, such as `<bundle id>.pairings`.
    public let service: String
    /// The Keychain access group, or nil for the app's default.
    public let accessGroup: String?
    private let items: KeychainItems

    /// A store over the items of `service`. Making one touches nothing.
    ///
    /// - Parameters:
    ///   - service: The generic-password service, your app's own.
    ///   - accessGroup: A Keychain access group from the app's
    ///     `keychain-access-groups` entitlement, with its team prefix, to
    ///     share items between an app and its extensions; nil for the app's
    ///     default group.
    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
        items = KeychainItems(service: service, accessGroup: accessGroup)
    }

    /// The pairing stored under `handle` (compared without case), or nil
    /// when there is none or the item does not read as a pairing for that
    /// handle. Only that item's data is read: the others are listed by
    /// their attributes alone.
    public func load(handle: String) throws -> Pairing? {
        let wanted = handle.lowercased()
        let accounts = try keychain { () throws(KeychainStatus) in try items.accounts() }
        guard let account = accounts.first(where: { $0.lowercased() == wanted }),
              let data = try keychain({ () throws(KeychainStatus) in try items.data(account: account) })
        else { return nil }
        // The decoder's own error is dropped: it can quote the data.
        guard let pairing = try? JSONDecoder().decode(Pairing.self, from: data), pairing.handle == wanted else { return nil }
        return pairing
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

    /// Stores `pairing` under its handle, replacing any item already there:
    /// the old item is deleted and a new one added, never updated in place.
    /// If the second add fails no item is left for that handle, which the
    /// thrown error names.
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

    /// Every item's account, from attributes alone: no item's data is read,
    /// so this works for an item whose secret the Keychain would not give
    /// this app.
    public func handles() throws -> [String] {
        try keychain { () throws(KeychainStatus) in try items.accounts() }.sorted()
    }

    /// Runs one Keychain call, naming a failure as this store's error.
    private func keychain<T>(_ call: () throws(KeychainStatus) -> T) throws(KeychainPairingStoreError) -> T {
        do {
            return try call()
        } catch {
            throw .status(error.status, operation: error.operation)
        }
    }

    /// Moves a pairing kept the old way, as one item of `service` under a
    /// fixed account, into this store under its handle, then deletes the old
    /// item. For an app that used to keep a single pairing and now keeps one
    /// per handle; an app that always used this store never needs it. Returns the pairing the old account holds: the one moved, or one
    /// left where it is (below); nil when there is none or it does not read
    /// as a pairing. Running it again finds nothing more to do.
    ///
    /// Only within one access group: this store's (`accessGroup`; with none,
    /// the items with no group, which is every item of macOS's file-based
    /// keychain). An old item anywhere else — another group, or any group at
    /// all for an iOS store without one, whose writes go to a default group
    /// it cannot name — is a `KeychainMigrationConflict`, thrown before
    /// anything is read, written or deleted: every old item stays where it
    /// is. Moving across groups could pick between two credentials for one
    /// handle, or leave the only copy readable by the group being retired.
    /// So is more than one old item, even within the store's group (on macOS
    /// a second file-based keychain in the search list can hold one too).
    /// A conflict is thrown again at every call while the old items remain.
    ///
    /// Each old item is found, read and deleted through its persistent
    /// reference, so no other item is touched.
    ///
    /// The old item may be where this store keeps its own: the same service,
    /// for an app moving from a fixed account to one per handle within its
    /// own service. There an item under `account` that names `account` as
    /// its handle is already this store's item for that server, and one that
    /// does not read as a pairing may be too; either stays, as `loadAll` reads
    /// it. Anywhere else an old item that does not read as a pairing is
    /// deleted: it could never be used, and pairing again replaces it.
    ///
    /// - Parameters:
    ///   - legacyService: The service the old item is under.
    ///   - account: The old item's fixed account, `"pairing"` by default.
    /// - Throws: ``KeychainMigrationConflict`` when the old items cannot be
    ///   moved without guessing, or ``KeychainPairingStoreError``.
    @discardableResult
    public func migrateSingleAccountItem(service legacyService: String, account: String = "pairing") throws -> Pairing? {
        let found = try keychain({ () throws(KeychainStatus) in try KeychainItems.found(service: legacyService, account: account) })
        if let conflict = migrationConflict(service: legacyService, account: account, groups: found.map(\.accessGroup)) {
            throw conflict
        }
        var moved: Pairing?
        var kept: Pairing?
        for item in found {
            // Gone since it was listed: nothing to move.
            guard let data = try keychain({ () throws(KeychainStatus) in try KeychainItems.data(of: item) }) else { continue }
            // The decoder's own error is dropped: it can quote the data.
            let pairing = try? JSONDecoder().decode(Pairing.self, from: data)
            switch migrationStep(legacyService: legacyService, account: account, pairing: pairing) {
            case .keep:
                kept = kept ?? pairing
                continue
            case .move:
                if let pairing {
                    try save(pairing)
                    moved = moved ?? pairing
                }
            case .drop:
                break
            }
            try keychain { () throws(KeychainStatus) in try KeychainItems.delete(item) }
        }
        return moved ?? kept
    }

    /// What `migrateSingleAccountItem` does with one old item.
    enum MigrationStep: Equatable {
        /// It is this store's own item: left alone.
        case keep
        /// Saved under its handle, then deleted.
        case move
        /// Deleted: it is not a pairing, and not this store's.
        case drop
    }

    /// Why the old items found, one per access group listed, cannot be moved
    /// without guessing; nil when they can. More than one is never moved,
    /// even within one group: on macOS a second file-based keychain in the
    /// search list (an imported login keychain) can hold its own item with the
    /// same service and account, and no group to tell them apart.
    func migrationConflict(service legacyService: String, account: String, groups: [String?]) -> KeychainMigrationConflict? {
        if groups.count > 1 {
            return KeychainMigrationConflict(
                service: legacyService, account: account, groups: groups, destination: accessGroup, reason: .several
            )
        }
        if groups.contains(where: { !isDestination(group: $0) }) {
            return KeychainMigrationConflict(
                service: legacyService, account: account, groups: groups, destination: accessGroup, reason: .otherGroup
            )
        }
        return nil
    }

    /// Whether an old item in `group` is where this store writes: its
    /// access group exactly, and no group when it has none.
    func isDestination(group: String?) -> Bool {
        group == accessGroup
    }

    /// The step for an old item of `legacyService` under `account`, in this
    /// store's access group, that reads as `pairing` (nil when it does not).
    func migrationStep(legacyService: String, account: String, pairing: Pairing?) -> MigrationStep {
        let inStore = legacyService == service
        guard let pairing else { return inStore ? .keep : .drop }
        return inStore && pairing.handle == account.lowercased() ? .keep : .move
    }
}

/// The items kept the old way cannot be moved without guessing, so
/// ``KeychainPairingStore/migrateSingleAccountItem(service:account:)`` left
/// every one where it is. Names the groups, never an item's data. Pairing
/// again does not remove the old items, and the migration finds them again
/// at every call: deleting them, or not asking again, is the app's call.
public struct KeychainMigrationConflict: MessageError, Equatable, Sendable {
    /// Why the old items could not be moved.
    public enum Reason: Equatable, Sendable {
        /// An old item is in another access group than the store writes to.
        case otherGroup
        /// More than one old item answers to the service and account.
        case several
    }

    /// The service the old items are under.
    public let service: String
    /// The old items' fixed account.
    public let account: String
    /// The access group of each old item found; nil for an item with none.
    public let groups: [String?]
    /// The group the store writes to; nil when it names none.
    public let destination: String?
    /// Why the old items could not be moved.
    public let reason: Reason

    public var message: String {
        let found = groups.map { $0 ?? "no access group" }.joined(separator: ", ")
        let what = switch reason {
        case .otherGroup:
            "is in another Keychain access group (\(found)) than this app keeps pairings in (\(destination ?? "no access group"))"
        case .several:
            "is in the Keychain \(groups.count) times (access groups: \(found)), and nothing says which to keep"
        }
        return "A bb Connect pairing kept the old way (\(service), account \(account)) \(what), so it was left where it is. "
            + "Pair again to use bb Connect."
    }
}
