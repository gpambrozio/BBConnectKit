import BBConnectKit
import Foundation

// The demo keeps what it pairs in memory, so running it leaves nothing in
// your Keychain. An app uses `KeychainPairingStore(service:)` and
// `KeychainDeviceAccessStore(service:)` instead; nothing else changes,
// because everything takes the protocols.

/// An in-memory `PairingStore`. The protocol is synchronous, so the state
/// is behind a lock rather than in an actor.
final class MemoryPairingStore: PairingStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [String: Pairing] = [:]

    func loadAll() throws -> StoredPairings {
        lock.withLock { StoredPairings(pairings: stored.values.sorted { $0.handle < $1.handle }) }
    }

    func save(_ pairing: Pairing) throws {
        lock.withLock { stored[pairing.handle] = pairing }
    }

    func delete(handle: String) throws {
        lock.withLock { stored[handle] = nil }
    }
}

/// An in-memory `DeviceAccessStore`.
final class MemoryDeviceAccessStore: DeviceAccessStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [String: DeviceAccess] = [:]

    func loadAll() throws -> StoredDeviceAccesses {
        lock.withLock { StoredDeviceAccesses(accesses: stored.values.sorted { $0.origin < $1.origin }) }
    }

    func load(origin: String) throws -> DeviceAccess? {
        lock.withLock { stored[origin] }
    }

    func save(_ access: DeviceAccess) throws {
        lock.withLock { stored[access.origin] = access }
    }

    func delete(origin: String) throws {
        lock.withLock { stored[origin] = nil }
    }
}
