import CryptoKit
import Foundation
import Testing
@testable import BBConnectKit

struct DeviceKeyTests {
    @Test("a software key comes back from what is stored, and signs r ‖ s")
    func softwareKeyRoundTrips() throws {
        let key = SoftwareDeviceKey()
        #expect(key.stored.kind == .software)
        let restored = try DeviceKeys.restore(key.stored)
        #expect(restored.publicKey.rawRepresentation == key.publicKey.rawRepresentation)
        let data = Data("signed".utf8)
        let signature = try restored.signature(for: data)
        #expect(signature.count == 64)
        #expect(key.publicKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: signature), for: data))
    }

    @Test("a Secure Enclave key comes back from its blob", .enabled(if: SecureEnclave.isAvailable))
    func secureEnclaveKeyRoundTrips() throws {
        let key = try SecureEnclaveDeviceKey()
        #expect(key.stored.kind == .secureEnclave)
        let restored = try DeviceKeys.restore(key.stored)
        #expect(restored.publicKey.rawRepresentation == key.publicKey.rawRepresentation)
        let data = Data("signed".utf8)
        #expect(key.publicKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: restored.signature(for: data)), for: data))
    }

    @Test("make picks the Secure Enclave where there is one, and software where told there isn't")
    func makePicksTheKind() throws {
        #expect(try DeviceKeys.make(secureEnclave: false).stored.kind == .software)
        if SecureEnclave.isAvailable {
            #expect(try DeviceKeys.make().stored.kind == .secureEnclave)
        } else {
            #expect(try DeviceKeys.make().stored.kind == .software)
        }
    }

    @Test("a stored key that isn't one throws, naming no key material")
    func badStoredKeyThrows() {
        #expect(throws: DeviceKeyError.self) { try DeviceKeys.restore(StoredDeviceKey(kind: .software, data: Data([1, 2, 3]))) }
        #expect(throws: DeviceKeyError.self) { try DeviceKeys.restore(StoredDeviceKey(kind: .secureEnclave, data: Data(repeating: 7, count: 40))) }
    }

    @Test("a key prints only its thumbprint")
    func keysAreRedacted() throws {
        var keys: [any DeviceSigningKey] = [SoftwareDeviceKey()]
        if SecureEnclave.isAvailable { keys.append(try SecureEnclaveDeviceKey()) }
        for key in keys {
            var dumped = ""
            dump(key, to: &dumped)
            for text in [String(describing: key), String(reflecting: key), dumped] {
                #expect(text.contains(DPoP.thumbprint(key.publicKey)))
                #expect(!text.contains(key.stored.data.base64EncodedString()))
                #expect(!text.contains("bytes"))
            }
        }
    }

    @Test("a stored key prints redacted")
    func storedKeyIsRedacted() {
        let stored = SoftwareDeviceKey().stored
        let secret = stored.data.base64EncodedString()
        var dumped = ""
        dump(stored, to: &dumped)
        for text in [stored.description, stored.debugDescription, String(reflecting: stored), "\(stored)", dumped] {
            #expect(!text.contains(secret))
            #expect(text.contains("<redacted>"))
        }
    }
}
