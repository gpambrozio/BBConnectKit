import Foundation
import BBConnectKit

/// An in-memory `PairingStore` that can be told to fail, so everything above
/// the Keychain is tested without it. `KeychainPairingStoreTests` runs the
/// same contract against this fake and the real store, so the two cannot
/// drift apart.
///
/// A class under a lock rather than an actor, because `PairingStore` is
/// synchronous.
final class FakePairingStore: PairingStore, @unchecked Sendable {
    struct Failure: MessageError, Equatable {
        let message: String
    }

    private let lock = NSLock()
    private var stored: [String: Pairing] = [:]
    private var unreadable: [String] = []
    private var saveFailure: Failure?

    init(_ pairings: [Pairing] = [], unreadable: [String] = []) {
        for pairing in pairings { stored[pairing.handle] = pairing }
        self.unreadable = unreadable
    }

    func failSave(_ message: String?) { lock.withLock { saveFailure = message.map(Failure.init) } }

    func loadAll() throws -> StoredPairings {
        lock.withLock {
            StoredPairings(pairings: stored.values.sorted { $0.handle < $1.handle }, unreadableHandles: unreadable.sorted())
        }
    }

    func save(_ pairing: Pairing) throws {
        try lock.withLock {
            if let saveFailure { throw saveFailure }
            stored[pairing.handle] = pairing
            unreadable.removeAll { $0 == pairing.handle }
        }
    }

    func delete(handle: String) throws {
        lock.withLock {
            stored[handle] = nil
            unreadable.removeAll { $0 == handle }
        }
    }
}
