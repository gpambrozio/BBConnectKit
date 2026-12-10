import CryptoKit
import Foundation
import Security

/// The P-256 key a device signs its DPoP proofs with. bb binds a device
/// credential to the key's thumbprint at sign-in, so only this key can use
/// or renew it.
///
/// Two kinds behind one protocol: a Secure Enclave key, whose private half
/// never leaves the enclave, and a software key where there is no enclave
/// (the owner's answer to the spec's Q3).
public protocol DeviceSigningKey: Sendable {
    var publicKey: P256.Signing.PublicKey { get }
    /// An ES256 signature of `data` in IEEE P1363 form (`r ‖ s`, 64 bytes),
    /// as bb's verifier reads it (`dsaEncoding: "ieee-p1363"`).
    func signature(for data: Data) throws -> Data
    /// What is kept in the Keychain item to make the same key again.
    var stored: StoredDeviceKey { get }
}

/// A device key as kept in the Keychain item: for a Secure Enclave key its
/// `dataRepresentation`, a blob only this device's enclave can use; for a
/// software key its raw private scalar. Either is a secret: every rendering
/// redacts `data`.
public struct StoredDeviceKey: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case secureEnclave
        case software
    }

    public let kind: Kind
    public let data: Data

    public init(kind: Kind, data: Data) {
        self.kind = kind
        self.data = data
    }
}

extension StoredDeviceKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "StoredDeviceKey(kind: \(kind.rawValue), data: \(Pairing.redacted))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror {
        Mirror(self, children: ["kind": kind, "data": Pairing.redacted], displayStyle: .struct)
    }
}

/// Why a device key could not be made, restored or used. The message names
/// the step and the system's error, never key material.
public struct DeviceKeyError: MessageError, Equatable, Sendable {
    public let message: String
}

/// A Secure Enclave P-256 key, usable after the device's first unlock (as
/// the Keychain item that keeps its blob), with no biometric check: every
/// request is signed, so a prompt per request would not work.
public struct SecureEnclaveDeviceKey: DeviceSigningKey {
    private let key: SecureEnclave.P256.Signing.PrivateKey

    /// A new key in this device's enclave.
    public init() throws(DeviceKeyError) {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error
        ) else {
            let detail = error.map { "\($0.takeRetainedValue())" } ?? "unknown error"
            throw DeviceKeyError(message: "Could not describe the Secure Enclave key's access: \(detail)")
        }
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        } catch {
            throw DeviceKeyError(message: "Could not make a Secure Enclave key: \(errorText(error))")
        }
    }

    /// The key whose `dataRepresentation` is `data`. Only the enclave that
    /// made it can restore it.
    public init(dataRepresentation data: Data) throws(DeviceKeyError) {
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
        } catch {
            throw DeviceKeyError(message: "Could not restore this device's Secure Enclave key: \(errorText(error))")
        }
    }

    public var publicKey: P256.Signing.PublicKey { key.publicKey }

    public func signature(for data: Data) throws -> Data {
        try key.signature(for: data).rawRepresentation
    }

    public var stored: StoredDeviceKey { StoredDeviceKey(kind: .secureEnclave, data: key.dataRepresentation) }
}

/// A software P-256 key, for where there is no Secure Enclave. Its private
/// scalar is kept in the device's Keychain item, never anywhere else.
public struct SoftwareDeviceKey: DeviceSigningKey {
    private let key: P256.Signing.PrivateKey

    public init() {
        key = P256.Signing.PrivateKey()
    }

    public init(rawRepresentation data: Data) throws(DeviceKeyError) {
        do {
            key = try P256.Signing.PrivateKey(rawRepresentation: data)
        } catch {
            throw DeviceKeyError(message: "Could not restore this device's key: \(errorText(error))")
        }
    }

    public var publicKey: P256.Signing.PublicKey { key.publicKey }

    public func signature(for data: Data) throws -> Data {
        try key.signature(for: data).rawRepresentation
    }

    public var stored: StoredDeviceKey { StoredDeviceKey(kind: .software, data: key.rawRepresentation) }
}

extension SecureEnclaveDeviceKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "SecureEnclaveDeviceKey(thumbprint: \(DPoP.thumbprint(publicKey)))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror {
        Mirror(self, children: ["thumbprint": DPoP.thumbprint(publicKey)], displayStyle: .struct)
    }
}

extension SoftwareDeviceKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "SoftwareDeviceKey(thumbprint: \(DPoP.thumbprint(publicKey)))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror {
        Mirror(self, children: ["thumbprint": DPoP.thumbprint(publicKey)], displayStyle: .struct)
    }
}

public enum DeviceKeys {
    /// A new key: in the Secure Enclave when this device has one, else in
    /// software. A device that has an enclave but fails to make a key there
    /// throws rather than quietly falling back to a weaker key.
    public static func make(secureEnclave: Bool = SecureEnclave.isAvailable) throws(DeviceKeyError) -> any DeviceSigningKey {
        secureEnclave ? try SecureEnclaveDeviceKey() : SoftwareDeviceKey()
    }

    /// The key a Keychain item keeps.
    public static func restore(_ stored: StoredDeviceKey) throws(DeviceKeyError) -> any DeviceSigningKey {
        switch stored.kind {
        case .secureEnclave: try SecureEnclaveDeviceKey(dataRepresentation: stored.data)
        case .software: try SoftwareDeviceKey(rawRepresentation: stored.data)
        }
    }
}
