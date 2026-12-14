import Foundation
import BBConnectKit

/// A store whose `save` fails the way a database or a coder can: with an
/// error that quotes the sign-in it was given, token and key. Each shape is
/// a way an error carries text.
final class EchoingDeviceAccessStore: DeviceAccessStore {
    enum Shape: CaseIterable, Sendable {
        /// A `MessageError`, whose message `errorText` uses as it is.
        case messageError
        /// A Swift error whose description is the text.
        case describedError
        /// A Swift enum whose payload is the text.
        case payloadError
        /// A Cocoa error, whose `localizedDescription` `errorText` uses.
        case cocoaError
        /// An error in a domain of the store's own.
        case otherDomain
    }

    /// In every echoed text, next to the sign-in's own values.
    static let marker = "ECHOED-BY-THE-STORE"

    struct EchoedMessage: MessageError {
        let message: String
    }

    struct EchoedDescription: Error, CustomStringConvertible, CustomDebugStringConvertible {
        let description: String
        var debugDescription: String { description }
    }

    enum EchoedPayload: Error {
        case constraintFailed(String)
    }

    let shape: Shape

    init(shape: Shape) {
        self.shape = shape
    }

    func loadAll() throws -> StoredDeviceAccesses { StoredDeviceAccesses() }

    func load(origin: String) throws -> DeviceAccess? { nil }

    func save(_ access: DeviceAccess) throws {
        // The row as a store would write it, key and token included.
        let row = String(decoding: try JSONEncoder().encode(access), as: UTF8.self)
        let text = "\(Self.marker): could not write token \(access.accessToken) in row \(row)"
        let userInfo: [String: Any] = [
            NSLocalizedDescriptionKey: text, NSLocalizedFailureReasonErrorKey: text, NSDebugDescriptionErrorKey: text,
        ]
        switch shape {
        case .messageError: throw EchoedMessage(message: text)
        case .describedError: throw EchoedDescription(description: text)
        case .payloadError: throw EchoedPayload.constraintFailed(text)
        case .cocoaError: throw NSError(domain: NSCocoaErrorDomain, code: NSFileWriteUnknownError, userInfo: userInfo)
        case .otherDomain: throw NSError(domain: "SQLite", code: 19, userInfo: userInfo)
        }
    }

    func delete(origin: String) throws {}
}
