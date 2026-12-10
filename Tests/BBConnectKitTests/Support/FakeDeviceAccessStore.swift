import Foundation
import BBConnectKit

/// An in-memory `DeviceAccessStore` that can be told to fail.
/// `DeviceAccessStoreTests` runs the same contract against this fake and the
/// real Keychain store, so the two cannot drift apart.
final class FakeDeviceAccessStore: DeviceAccessStore, @unchecked Sendable {
    struct Failure: MessageError, Equatable {
        let message: String
    }

    private let lock = NSLock()
    private var stored: [String: DeviceAccess] = [:]
    private var saveFailure: Failure?
    private(set) var saves = 0

    init(_ accesses: [DeviceAccess] = []) {
        for access in accesses { stored[access.origin] = access }
    }

    func failSave(_ message: String?) { lock.withLock { saveFailure = message.map(Failure.init) } }

    var saveCount: Int { lock.withLock { saves } }

    func loadAll() throws -> StoredDeviceAccesses {
        lock.withLock { StoredDeviceAccesses(accesses: stored.values.sorted { $0.origin < $1.origin }) }
    }

    func load(origin: String) throws -> DeviceAccess? {
        lock.withLock { stored[origin] }
    }

    func save(_ access: DeviceAccess) throws {
        try lock.withLock {
            if let saveFailure { throw saveFailure }
            saves += 1
            stored[access.origin] = access
        }
    }

    func delete(origin: String) throws {
        lock.withLock { stored[origin] = nil }
    }
}
