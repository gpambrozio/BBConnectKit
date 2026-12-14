import CryptoKit
import Foundation
import Security

/// The P-256 key a device signs its DPoP proofs with. bb binds a device
/// credential to the key's thumbprint at sign-in, so only this key can use
/// or renew it.
///
/// Two kinds behind one protocol: a Secure Enclave key
/// (``SecureEnclaveDeviceKey``), whose private half never leaves the
/// enclave, and a software key (``SoftwareDeviceKey``) where there is no
/// enclave. ``DeviceKeys/make(secureEnclave:)`` picks.
public protocol DeviceSigningKey: Sendable {
    /// The key's public half, which a proof carries as a JWK and bb binds
    /// the credential to.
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
    /// Where the private key lives.
    public enum Kind: String, Codable, Sendable {
        /// In this device's Secure Enclave.
        case secureEnclave
        /// In software: the Keychain item holds the private scalar.
        case software
    }

    /// Where the private key lives, and so what ``data`` is.
    public let kind: Kind
    /// The enclave's blob for the key, or a software key's private scalar.
    /// A secret either way.
    public let data: Data

    /// A stored key from its parts. ``DeviceSigningKey/stored`` is what
    /// makes one.
    public init(kind: Kind, data: Data) {
        self.kind = kind
        self.data = data
    }
}

extension StoredDeviceKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The key's kind, with its data redacted.
    public var description: String { "StoredDeviceKey(kind: \(kind.rawValue), data: \(Pairing.redacted))" }
    /// The same as ``description``: the data is redacted here too.
    public var debugDescription: String { description }
    /// A mirror whose `data` child is redacted.
    public var customMirror: Mirror {
        Mirror(self, children: ["kind": kind, "data": Pairing.redacted], displayStyle: .struct)
    }
}

/// Why a device key could not be made, restored or used. The message names
/// the step and the system's error, never key material.
public struct DeviceKeyError: MessageError, Equatable, Sendable {
    /// What failed, and the system's reason.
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

    /// The enclave's blob for this key: usable only by the enclave that made it.
    public var stored: StoredDeviceKey { StoredDeviceKey(kind: .secureEnclave, data: key.dataRepresentation) }
}

/// A software P-256 key, for where there is no Secure Enclave. Its private
/// scalar is kept in the device's Keychain item, never anywhere else.
public struct SoftwareDeviceKey: DeviceSigningKey {
    private let key: P256.Signing.PrivateKey

    /// A new random key.
    public init() {
        key = P256.Signing.PrivateKey()
    }

    /// The key whose private scalar is `data` (32 bytes).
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

    /// The key's private scalar: keep it in the Keychain item and nowhere else.
    public var stored: StoredDeviceKey { StoredDeviceKey(kind: .software, data: key.rawRepresentation) }
}

extension SecureEnclaveDeviceKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The key by its public thumbprint; never key material.
    public var description: String { "SecureEnclaveDeviceKey(thumbprint: \(DPoP.thumbprint(publicKey)))" }
    /// The same as ``description``.
    public var debugDescription: String { description }
    /// A mirror that shows the thumbprint alone.
    public var customMirror: Mirror {
        Mirror(self, children: ["thumbprint": DPoP.thumbprint(publicKey)], displayStyle: .struct)
    }
}

extension SoftwareDeviceKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The key by its public thumbprint; never key material.
    public var description: String { "SoftwareDeviceKey(thumbprint: \(DPoP.thumbprint(publicKey)))" }
    /// The same as ``description``.
    public var debugDescription: String { description }
    /// A mirror that shows the thumbprint alone.
    public var customMirror: Mirror {
        Mirror(self, children: ["thumbprint": DPoP.thumbprint(publicKey)], displayStyle: .struct)
    }
}

/// Making a device key, and getting one back from its stored form.
public enum DeviceKeys {
    /// A new key: in the Secure Enclave when this device has one (the iOS
    /// simulator and Apple-silicon Macs report one), else in software. A
    /// device that has an enclave but fails to make a key there throws
    /// rather than quietly falling back to a weaker key.
    public static func make(secureEnclave: Bool = SecureEnclave.isAvailable) throws(DeviceKeyError) -> any DeviceSigningKey {
        secureEnclave ? try SecureEnclaveDeviceKey() : SoftwareDeviceKey()
    }

    /// The key a stored sign-in keeps (``DeviceAccess/key``). An enclave key
    /// is restored only by the enclave that made it: a sign-in copied to
    /// another device does not work there.
    public static func restore(_ stored: StoredDeviceKey) throws(DeviceKeyError) -> any DeviceSigningKey {
        switch stored.kind {
        case .secureEnclave: try SecureEnclaveDeviceKey(dataRepresentation: stored.data)
        case .software: try SoftwareDeviceKey(rawRepresentation: stored.data)
        }
    }
}
