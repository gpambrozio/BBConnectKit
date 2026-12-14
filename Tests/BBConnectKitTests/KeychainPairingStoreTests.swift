import Foundation
import Security
import Testing
@testable import BBConnectKit

/// Whether this test process may use the Keychain. A test bundle run on its
/// own in the iOS simulator has no application identifier, and every call
/// answers `errSecMissingEntitlement`; there the real-Keychain tests are left
/// to bb shell's hosted tests (`BBShellTests/HostedKeychainTests`), which run
/// the same contract inside the app, with its access group.
enum KeychainAvailability {
    static let usable: Bool = {
        let probe: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.gpambrozio.bbconnectkit.probe.\(UUID().uuidString)",
            kSecAttrAccount as String: "probe",
        ]
        return SecItemCopyMatching(probe as CFDictionary, nil) != errSecMissingEntitlement
    }()
}

/// The store contract, run against the fake and against the real Keychain.
/// Each Keychain test uses its own service name, never an app's, and deletes
/// its items before it returns. The access-group path needs the
/// `keychain-access-groups` entitlement, so it is tested in the app's own
/// (hosted) tests, not here.
@Suite(.serialized)
struct KeychainPairingStoreTests {
    static func pairing(_ handle: String) throws -> Pairing {
        try Pairing(
            serverURL: try #require(URL(string: "https://\(handle).getbb.app")),
            handle: handle,
            machineId: "m-\(handle)",
            credential: "cred-test-\(handle)"
        )
    }

    static func testService() -> String {
        "com.gpambrozio.bbconnectkit.test.\(UUID().uuidString)"
    }

    /// Empty; save two; replace one; delete one; delete again.
    static func exerciseContract(_ store: any PairingStore) throws {
        #expect(try store.loadAll() == StoredPairings())
        let mini = try pairing("mini")
        let studio = try pairing("studio")
        try store.save(studio)
        try store.save(mini)
        #expect(try store.loadAll().pairings == [mini, studio])
        #expect(try store.handles().sorted() == ["mini", "studio"])
        #expect(try store.load(handle: "studio") == studio)
        #expect(try store.load(handle: "Studio") == studio)
        #expect(try store.load(handle: "nowhere") == nil)

        let newMini = try Pairing(
            serverURL: mini.serverURL, handle: "mini", machineId: "m-mini-2", credential: "cred-test-mini-2"
        )
        try store.save(newMini)
        #expect(try store.loadAll().pairings == [newMini, studio])

        try store.delete(handle: "mini")
        #expect(try store.loadAll().pairings == [studio])
        #expect(try store.load(handle: "mini") == nil)
        // Forgetting what is already gone is not an error.
        try store.delete(handle: "mini")
        try store.delete(handle: "studio")
        #expect(try store.loadAll() == StoredPairings())
    }

    /// Deletes every item of `service`, whatever its account.
    private static func clean(_ service: String) {
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ] as CFDictionary)
    }

    @Test("the fake keeps the store contract")
    func fakeKeepsContract() throws {
        try Self.exerciseContract(FakePairingStore())
    }

    @Test("the Keychain store keeps the store contract", .enabled(if: KeychainAvailability.usable))
    func keychainKeepsContract() throws {
        let service = Self.testService()
        defer { Self.clean(service) }
        try Self.exerciseContract(KeychainPairingStore(service: service))
    }

    @Test("each pairing is one generic password whose account is its handle", .enabled(if: KeychainAvailability.usable))
    func keychainItemAttributes() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try store.save(Self.pairing("mini"))
        try store.save(Self.pairing("studio"))
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]
        var result: CFTypeRef?
        #expect(SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess)
        let items = try #require(result as? [[String: Any]])
        #expect(Set(items.compactMap { $0[kSecAttrAccount as String] as? String }) == ["mini", "studio"])
    }

    /// Puts `data` in an item directly, as something other than the store
    /// might have.
    private static func plant(_ data: String, service: String, account: String) throws {
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(data.utf8),
        ]
        try #require(SecItemAdd(add as CFDictionary, nil) == errSecSuccess)
    }

    @Test("an item that does not decode is named by its handle and does not hide the others", .enabled(if: KeychainAvailability.usable))
    func keychainUnreadableItem() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try store.save(Self.pairing("studio"))
        try Self.plant(#"{"credential":"cred-test-garbled""#, service: service, account: "mini")
        let stored = try store.loadAll()
        #expect(stored.pairings == [try Self.pairing("studio")])
        #expect(stored.unreadableHandles == ["mini"])
        #expect(try store.handles() == ["mini", "studio"])
        // Forgetting it removes it.
        try store.delete(handle: "mini")
        #expect(try store.loadAll().unreadableHandles.isEmpty)
    }

    @Test("an item written from outside is read like one the store wrote", .enabled(if: KeychainAvailability.usable))
    func keychainPlantedGoodItem() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try Self.plant(
            #"{"serverURL":"https://mini.getbb.app","handle":"mini","machineId":"m-mini","credential":"cred-test-mini"}"#,
            service: service, account: "mini"
        )
        #expect(try store.loadAll().pairings == [try Self.pairing("mini")])
    }

    @Test("one pairing is loaded by its handle, whatever its neighbours hold", .enabled(if: KeychainAvailability.usable))
    func keychainLoadsOneHandle() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try store.save(Self.pairing("studio"))
        try Self.plant(#"{"credential":"cred-test-garbled""#, service: service, account: "mini")
        try Self.plant(
            #"{"serverURL":"https://air.getbb.app","handle":"air","machineId":"m-air","credential":"cred-test-air"}"#,
            service: service, account: "Air"
        )
        try Self.plant(
            #"{"serverURL":"https://mini.getbb.app","handle":"mini","machineId":"m-mini","credential":"cred-test-mini"}"#,
            service: service, account: "other"
        )
        #expect(try store.load(handle: "studio") == Self.pairing("studio"))
        // An account in another case is the same handle, as `loadAll` reads it.
        #expect(try store.load(handle: "air") == Self.pairing("air"))
        #expect(try store.loadAll().pairings.map(\.handle) == ["air", "studio"])
        // Unreadable, stored under another handle's account, or not there: nil, never an error.
        #expect(try store.load(handle: "mini") == nil)
        #expect(try store.load(handle: "other") == nil)
        #expect(try store.load(handle: "nowhere") == nil)
    }

    @Test("an item naming a server outside getbb.app is unreadable, not trusted", .enabled(if: KeychainAvailability.usable))
    func keychainPlantedForeignServer() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try Self.plant(
            #"{"serverURL":"https://evil.example","handle":"mini","machineId":"m-mini","credential":"cred-test-mini"}"#,
            service: service, account: "mini"
        )
        #expect(try store.loadAll() == StoredPairings(unreadableHandles: ["mini"]))
    }

    @Test("an item stored under another handle's account is unreadable, not trusted", .enabled(if: KeychainAvailability.usable))
    func keychainPlantedMismatchedAccount() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try Self.plant(
            #"{"serverURL":"https://mini.getbb.app","handle":"mini","machineId":"m-mini","credential":"cred-test-mini"}"#,
            service: service, account: "studio"
        )
        #expect(try store.loadAll() == StoredPairings(unreadableHandles: ["studio"]))
    }

    @Test("saving over an item already there leaves only the new pairing", .enabled(if: KeychainAvailability.usable))
    func keychainSaveReplacesExistingItem() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try Self.plant("not a pairing", service: service, account: "studio")
        let pairing = try Self.pairing("studio")
        try store.save(pairing)
        #expect(try store.loadAll() == StoredPairings(pairings: [pairing]))
    }

    @Test("a single-account item moves to its handle, and the old item is gone", .enabled(if: KeychainAvailability.usable))
    func migratesSingleAccountItem() throws {
        let legacyService = Self.testService()
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer {
            Self.clean(legacyService)
            Self.clean(service)
        }
        try Self.plant(
            #"{"serverURL":"https://mini.getbb.app","handle":"mini","machineId":"m-mini","credential":"cred-test-mini"}"#,
            service: legacyService, account: "pairing"
        )
        #expect(try store.migrateSingleAccountItem(service: legacyService) == Self.pairing("mini"))
        #expect(try store.loadAll().pairings == [try Self.pairing("mini")])
        #expect(try KeychainPairingStore(service: legacyService).loadAll() == StoredPairings())
        // Nothing left to move.
        #expect(try store.migrateSingleAccountItem(service: legacyService) == nil)
    }

    @Test("a single-account item in the store's own service moves to its handle", .enabled(if: KeychainAvailability.usable))
    func migratesWithinOwnService() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try Self.plant(
            #"{"serverURL":"https://mini.getbb.app","handle":"mini","machineId":"m-mini","credential":"cred-test-mini"}"#,
            service: service, account: "pairing"
        )
        // Before the move, the old item reads as unreadable under its account.
        #expect(try store.loadAll() == StoredPairings(unreadableHandles: ["pairing"]))
        #expect(try store.migrateSingleAccountItem(service: service) == Self.pairing("mini"))
        #expect(try store.loadAll() == StoredPairings(pairings: [try Self.pairing("mini")]))
        #expect(try store.migrateSingleAccountItem(service: service) == nil)
        #expect(try store.loadAll() == StoredPairings(pairings: [try Self.pairing("mini")]))
    }

    /// A server whose handle is the old account's name: its item is already
    /// where the store keeps it, so moving it must not delete it.
    @Test("an item in the store's own service already under its handle stays", .enabled(if: KeychainAvailability.usable))
    func migrationKeepsItemAlreadyInPlace() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        let pairing = try Self.pairing("pairing")
        try store.save(pairing)
        #expect(try store.migrateSingleAccountItem(service: service) == pairing)
        #expect(try store.loadAll() == StoredPairings(pairings: [pairing]))
    }

    @Test("a server whose handle is the old account's name keeps its moved pairing when the move runs again", .enabled(if: KeychainAvailability.usable))
    func migrationTwiceKeepsPairingNamedLikeAccount() throws {
        let legacyService = Self.testService()
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer {
            Self.clean(legacyService)
            Self.clean(service)
        }
        let pairing = try Self.pairing("pairing")
        try Self.plant(
            #"{"serverURL":"https://pairing.getbb.app","handle":"pairing","machineId":"m-pairing","credential":"cred-test-pairing"}"#,
            service: legacyService, account: "pairing"
        )
        #expect(try store.migrateSingleAccountItem(service: legacyService) == pairing)
        #expect(try store.migrateSingleAccountItem(service: legacyService) == nil)
        #expect(try store.loadAll() == StoredPairings(pairings: [pairing]))
        #expect(try KeychainPairingStore(service: legacyService).loadAll() == StoredPairings())
    }

    /// In its own service, an unreadable item under the old account may be
    /// this store's damaged item for a server of that name: it stays, for
    /// `loadAll` to name, rather than vanishing.
    @Test("an unreadable item under the old account in the store's own service stays, named", .enabled(if: KeychainAvailability.usable))
    func migrationKeepsUnreadableItemInOwnService() throws {
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer { Self.clean(service) }
        try Self.plant("garbled", service: service, account: "pairing")
        #expect(try store.migrateSingleAccountItem(service: service) == nil)
        #expect(try store.loadAll() == StoredPairings(unreadableHandles: ["pairing"]))
    }

    /// An old item in the store's own service is its own when it names the
    /// old account as its handle, or cannot be read; anywhere else an
    /// unreadable one is dropped.
    @Test("each old item in the store's group is kept, moved or dropped by what it holds", arguments: [
        ("own", "pairing", KeychainPairingStore.MigrationStep.keep),
        ("own", nil, .keep),
        ("own", "mini", .move),
        ("legacy", "pairing", .move),
        ("legacy", "mini", .move),
        ("legacy", nil, .drop),
    ] as [(String, String?, KeychainPairingStore.MigrationStep)])
    func migrationSteps(legacy: String, handle: String?, expected: KeychainPairingStore.MigrationStep) throws {
        let store = KeychainPairingStore(service: "own", accessGroup: "TEAM.shared")
        let pairing = try handle.map(Self.pairing)
        #expect(store.migrationStep(legacyService: legacy, account: "pairing", pairing: pairing) == expected)
    }

    /// Only an item in exactly the group the store writes to is moved. An iOS
    /// store with no group writes to a default group it cannot name, so any
    /// grouped item is a conflict for it; on macOS the file-based keychain's
    /// items have no group. The access groups need an entitlement, so the
    /// Keychain side of this runs inside an app that has one:
    /// `HostedChecks/KeychainMigration/run.sh`.
    @Test("an old item is moved only from the group the store writes to", arguments: [
        ("TEAM.shared", "TEAM.shared", true),
        ("TEAM.shared", "TEAM.app", false),
        ("TEAM.shared", nil, false),
        (nil, nil, true),
        (nil, "TEAM.app", false),
    ] as [(String?, String?, Bool)])
    func migrationDestination(storeGroup: String?, itemGroup: String?, expected: Bool) {
        #expect(KeychainPairingStore(service: "own", accessGroup: storeGroup).isDestination(group: itemGroup) == expected)
    }

    /// The macOS side of the conflict: a store with an access group (the data
    /// protection keychain) and an old item in the file-based keychain, which
    /// has none. Nothing is read or written there, so no entitlement is needed.
    @Test("an old item in another group is a conflict, and stays", .enabled(if: KeychainAvailability.usable))
    func migrationConflictLeavesItem() throws {
        let legacyService = Self.testService()
        defer { Self.clean(legacyService) }
        try Self.plant(
            #"{"serverURL":"https://mini.getbb.app","handle":"mini","machineId":"m-mini","credential":"cred-test-mini"}"#,
            service: legacyService, account: "pairing"
        )
        let store = KeychainPairingStore(service: Self.testService(), accessGroup: "TEAM.shared")
        #expect(throws: KeychainMigrationConflict(
            service: legacyService, account: "pairing", groups: [nil], destination: "TEAM.shared", reason: .otherGroup
        )) { try store.migrateSingleAccountItem(service: legacyService) }
        #expect(try KeychainPairingStore(service: legacyService).loadAll() == StoredPairings(unreadableHandles: ["pairing"]))
    }

    /// On macOS an imported login keychain beside the active one can hold a
    /// second item for the same service and account, with no group either.
    /// The search list is the Mac's, so this is checked on what the listing
    /// found, before anything is read, written or deleted.
    @Test("more than one old item is a conflict, even in the store's own group", arguments: [
        (nil, [nil, nil] as [String?]),
        ("TEAM.shared", ["TEAM.shared", "TEAM.shared"]),
        ("TEAM.shared", ["TEAM.shared", "TEAM.app"]),
    ] as [(String?, [String?])])
    func migrationConflictForSeveral(storeGroup: String?, groups: [String?]) {
        let store = KeychainPairingStore(service: "own", accessGroup: storeGroup)
        #expect(store.migrationConflict(service: "legacy", account: "pairing", groups: groups)?.reason == .several)
    }

    @Test("one old item is moved from the store's group, and is a conflict from any other", arguments: [
        ("TEAM.shared", "TEAM.shared", nil),
        (nil, nil, nil),
        ("TEAM.shared", "TEAM.app", KeychainMigrationConflict.Reason.otherGroup),
        (nil, "TEAM.app", .otherGroup),
    ] as [(String?, String?, KeychainMigrationConflict.Reason?)])
    func migrationConflictForOne(storeGroup: String?, group: String?, expected: KeychainMigrationConflict.Reason?) {
        let store = KeychainPairingStore(service: "own", accessGroup: storeGroup)
        #expect(store.migrationConflict(service: "legacy", account: "pairing", groups: [group])?.reason == expected)
        #expect(store.migrationConflict(service: "legacy", account: "pairing", groups: []) == nil)
    }

    @Test("a conflict names the groups and the service, nothing else")
    func migrationConflictMessage() {
        let other = KeychainMigrationConflict(
            service: "old.service", account: "pairing", groups: ["TEAM.app"], destination: "TEAM.shared", reason: .otherGroup
        )
        #expect(other.message == "A bb Connect pairing kept the old way (old.service, account pairing) is in another "
            + "Keychain access group (TEAM.app) than this app keeps pairings in (TEAM.shared), "
            + "so it was left where it is. Pair again to use bb Connect.")
        let several = KeychainMigrationConflict(
            service: "old.service", account: "pairing", groups: [nil, nil], destination: nil, reason: .several
        )
        #expect(several.message == "A bb Connect pairing kept the old way (old.service, account pairing) is in the Keychain "
            + "2 times (access groups: no access group, no access group), and nothing says which to keep, "
            + "so it was left where it is. Pair again to use bb Connect.")
    }

    @Test("an unreadable single-account item is dropped, not moved", .enabled(if: KeychainAvailability.usable))
    func migrationDropsUnreadableItem() throws {
        let legacyService = Self.testService()
        let service = Self.testService()
        let store = KeychainPairingStore(service: service)
        defer {
            Self.clean(legacyService)
            Self.clean(service)
        }
        try Self.plant("garbled", service: legacyService, account: "pairing")
        #expect(try store.migrateSingleAccountItem(service: legacyService) == nil)
        #expect(try store.loadAll() == StoredPairings())
        #expect(try KeychainPairingStore(service: legacyService).loadAll() == StoredPairings())
    }

    @Test("a Keychain failure names its status, and nothing else")
    func statusMessage() {
        let message = KeychainPairingStoreError.status(errSecAuthFailed, operation: .save).message
        #expect(message.hasPrefix("Could not save a bb Connect pairing in the Keychain: "))
        #expect(message.hasSuffix("(OSStatus -25293)"))
    }
}
