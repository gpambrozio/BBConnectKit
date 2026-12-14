import Foundation

/// Why a device sign-in call failed, mapped from bb's error `code` as bb's
/// own app maps it (`apps/mobile/src/lib/device-auth/direct-device-auth.ts`
/// at desktop-v0.52.0). Messages never carry a token, a cookie, a code or an
/// answer's body: only bb's error code, an HTTP status, or a field name.
public enum DeviceAccessError: MessageError, Equatable, Sendable {
    /// `invalid_pairing_code`: wrong, expired (10 min) or already used.
    case invalidCode
    /// `pairing_rate_limited` (429): 10 wrong codes in 5 minutes.
    case rateLimited
    /// `invalid_dpop_proof` even after a fresh proof: the proof was refused
    /// as out of time (the device's clock is more than 5 min off) or not from
    /// the credential's key.
    case keyRefused
    /// `unauthenticated` from a renewal, or from any call: bb no longer
    /// accepts this device's credential (revoked, or 30 days idle). Only a
    /// new code signs it in again.
    case signedOut
    /// `credential_requires_https`: made over HTTPS, refused over plain HTTP.
    case requiresHTTPS
    /// The access routes answered 404: a bb older than 0.52.0, which has no
    /// device sign-in.
    case notSupported
    /// No answer: the server could not be reached. The detail names the
    /// kind of failure, never the transport's own text.
    case unreachable(String)
    /// Any other refusal: the HTTP status and bb's error code, if any.
    case refused(status: Int, code: String?)
    /// An answer that is not what bb sends. The detail names the field.
    case unreadableAnswer(String)
    /// The device key could not be made, restored or used.
    case key(String)
    /// The store did not keep a renewed sign-in. The renewal itself worked:
    /// the sign-in in memory is current, and the stored one can still be
    /// renewed, since bb renews from an older token
    /// (``DeviceAccessClient/storageProblem``). The detail names the origin
    /// and the kind of failure: the Keychain's `OSStatus`, or a custom
    /// store's error type and code, never that error's own text.
    case storage(String)
    /// Something given to the call is unusable (an empty code, a label over
    /// 80 characters, a URL that is not an origin). The detail says which.
    case invalidInput(String)

    public var message: String {
        switch self {
        case .invalidCode: "That code is wrong, expired or already used. Make a new one and try again."
        case .rateLimited: "Too many wrong codes. Wait a few minutes, then try again."
        case .keyRefused: "The server refused this device's key. Check the device's clock, then try again."
        case .signedOut: "This bb no longer accepts this device's sign-in. Sign in again with a new code."
        case .requiresHTTPS:
            "This sign-in was made over HTTPS and is not accepted over plain HTTP. Use the HTTPS address, or sign in again on this address."
        case .notSupported: "This bb has no device sign-in. bb 0.52.0 and later have it."
        case .unreachable(let detail): "Could not reach the server: \(detail)"
        case .refused(let status, let code): "The server refused the request (HTTP \(status)\(code.map { ", \($0)" } ?? ""))."
        case .unreadableAnswer(let detail): "The server's answer could not be read: \(detail)"
        case .key(let detail): detail
        case .storage(let detail): detail
        case .invalidInput(let detail): detail
        }
    }

    /// bb no longer accepts the credential: offer Sign in again, never retry.
    public var isSignedOut: Bool { self == .signedOut }

    /// Worth trying again later with nothing changed: no answer, or a server
    /// error. A page stays as it is and the call backs off.
    public var isTransient: Bool {
        switch self {
        case .unreachable: true
        case .refused(let status, _): status >= 500 || status == 408
        default: false
        }
    }
}
