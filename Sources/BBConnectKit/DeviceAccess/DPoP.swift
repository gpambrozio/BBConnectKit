import CryptoKit
import Foundation

/// DPoP proofs (RFC 9449) as bb 0.52.0 checks them
/// (`apps/server/src/services/access/dpop.ts` at get-bb/bb desktop-v0.52.0):
///
/// - header `{typ: "dpop+jwt", alg: "ES256", jwk: {kty: "EC", crv: "P-256", x, y}}`, no `d`;
/// - payload `{htm, htu, jti, iat, ath?}`, `jti` at most 200 characters, `iat`
///   within 300 s of the server's clock and after the server started;
/// - an ES256 signature as raw `r ‖ s`;
/// - `htu` the request URL without query or fragment, `ws` read as `http`;
/// - `ath` the base64url SHA-256 of the access token, required whenever a
///   token is presented (a renewal presents none in the proof).
///
/// A proof is single-use (bb keeps every `jti` it has seen) and bound to its
/// method and URL, so one proof per request, made just before it is sent.
///
/// ``DeviceAccessClient`` makes every proof its requests need; these are the
/// parts, public for a verifier or a transport of your own.
public enum DPoP {
    /// The proof for one request. `url` is the request's own URL; `accessToken`
    /// is the token the request carries in `Authorization: DPoP`, or nil
    /// (a redeem, or a renewal, whose proof has no `ath`).
    ///
    /// - Parameters:
    ///   - key: The device key the credential is bound to.
    ///   - method: The request's HTTP method.
    ///   - url: The request's URL; its query and fragment are left out.
    ///   - accessToken: The token the request presents, hashed into `ath`.
    ///   - now: The proof's `iat`.
    ///   - jti: The proof's unique id; a new UUID by default.
    /// - Returns: The proof, a compact JWS, for the `DPoP` header.
    public static func proof(
        key: any DeviceSigningKey,
        method: String,
        url: URL,
        accessToken: String? = nil,
        now: Date = Date(),
        jti: String = UUID().uuidString
    ) throws(DeviceKeyError) -> String {
        guard let htu = htu(for: url) else {
            throw DeviceKeyError(message: "A DPoP proof needs an http or https URL.")
        }
        let header = Header(jwk: jwk(key.publicKey))
        let payload = Payload(
            htm: method.uppercased(),
            htu: htu,
            jti: jti,
            iat: Int(now.timeIntervalSince1970.rounded(.down)),
            ath: accessToken.map(accessTokenHash)
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let signingInput: String
        do {
            signingInput = try base64URL(encoder.encode(header)) + "." + base64URL(encoder.encode(payload))
        } catch {
            throw DeviceKeyError(message: "Could not encode a DPoP proof: \(errorText(error))")
        }
        let signature: Data
        do {
            signature = try key.signature(for: Data(signingInput.utf8))
        } catch {
            throw DeviceKeyError(message: "Could not sign a DPoP proof with this device's key: \(errorText(error))")
        }
        return signingInput + "." + base64URL(signature)
    }

    /// The URL a proof names, as bb normalizes it (`normalizeDpopHtu`, WHATWG
    /// URL rules): lowercase scheme, the host as WHATWG writes it
    /// (`WHATWGHost`: IP literals in their short form), the scheme's default
    /// port dropped, an empty path as `/`, no query, no fragment, `ws`/`wss`
    /// as `http`/`https`. Nil for any other scheme, a URL without a host, or
    /// a host WHATWG refuses.
    public static func htu(for url: URL) -> String? {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(),
              let host = components.host, !host.isEmpty,
              let whatwgHost = WHATWGHost.serialized(host)
        else { return nil }
        let normalizedScheme: String
        switch scheme {
        case "http", "ws": normalizedScheme = "http"
        case "https", "wss": normalizedScheme = "https"
        default: return nil
        }
        components.scheme = normalizedScheme
        components.host = whatwgHost
        if components.port == (normalizedScheme == "https" ? 443 : 80) { components.port = nil }
        if components.percentEncodedPath.isEmpty { components.percentEncodedPath = "/" }
        components.percentEncodedQuery = nil
        components.percentEncodedFragment = nil
        components.user = nil
        components.password = nil
        return components.string
    }

    /// The public key as the JWK members bb reads.
    public static func jwk(_ publicKey: P256.Signing.PublicKey) -> JWK {
        let raw = publicKey.rawRepresentation // x ‖ y, 32 bytes each
        return JWK(x: base64URL(raw.prefix(32)), y: base64URL(raw.suffix(32)))
    }

    /// The key's RFC 7638 thumbprint, as bb's `dpopJwkThumbprint`: the
    /// base64url SHA-256 of `{"crv","kty","x","y"}` in that order, no spaces.
    /// bb binds a device credential to it (`dpopJkt`).
    public static func thumbprint(_ publicKey: P256.Signing.PublicKey) -> String {
        let jwk = jwk(publicKey)
        // x and y are base64url, which needs no JSON escaping.
        let canonical = #"{"crv":"P-256","kty":"EC","x":"\#(jwk.x)","y":"\#(jwk.y)"}"#
        return base64URL(Data(SHA256.hash(data: Data(canonical.utf8))))
    }

    /// `ath`: the base64url SHA-256 of the access token.
    public static func accessTokenHash(_ accessToken: String) -> String {
        base64URL(Data(SHA256.hash(data: Data(accessToken.utf8))))
    }

    /// A P-256 public key as a JSON Web Key: the members bb reads, and no
    /// private `d`.
    public struct JWK: Codable, Equatable, Sendable {
        /// The key type, `EC`.
        public var kty = "EC"
        /// The curve, `P-256`.
        public var crv = "P-256"
        /// The x coordinate, base64url.
        public let x: String
        /// The y coordinate, base64url.
        public let y: String
    }

    struct Header: Codable, Equatable {
        var typ = "dpop+jwt"
        var alg = "ES256"
        let jwk: JWK
    }

    struct Payload: Codable, Equatable {
        let htm: String
        let htu: String
        let jti: String
        let iat: Int
        let ath: String?
    }
}

/// Base64url without padding (RFC 4648 §5), as JOSE uses.
func base64URL(_ data: some DataProtocol) -> String {
    Data(data).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

/// The bytes of base64url text, padded or not; nil if it is not base64url.
func base64URLDecoded(_ text: String) -> Data? {
    var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
    return Data(base64Encoded: base64)
}
