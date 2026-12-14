import BBConnectKit
import CryptoKit
import Foundation

/// A DPoP proof checked the way bb 0.52.0 checks one (`verifyDpopProof` in
/// bb's `apps/server/src/services/access/dpop.ts`): the header's shape, the
/// method and URL it names, the token it is bound to, its signature, its
/// time, and that it has not been seen before.
struct ProofCheck {
    enum Failure: String, Error {
        case missing, malformed, keyMismatch, requestMismatch, tokenMismatch, badSignature, outOfTime, replayed
    }

    /// How far a proof's time may be from the server's, in seconds.
    static let maxClockSkew = 300

    private var seen: Set<String> = []

    /// The thumbprint of the key that signed `proof`, when the proof is good
    /// for this request.
    ///
    /// - Parameters:
    ///   - expectedThumbprint: The key the credential is bound to; nil for a
    ///     redeem, which binds whatever key signed.
    ///   - accessToken: The token the request presents; nil for a redeem or
    ///     a renewal, whose proofs carry no `ath`.
    mutating func verify(
        proof: String?, method: String, url: URL, expectedThumbprint: String?, accessToken: String?, now: Date
    ) -> Result<String, Failure> {
        guard let proof, !proof.isEmpty else { return .failure(.missing) }
        let parts = proof.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              let header = Self.json(parts[0]), let payload = Self.json(parts[1]),
              header["typ"] as? String == "dpop+jwt", header["alg"] as? String == "ES256",
              let jwk = header["jwk"] as? [String: Any], jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
              let x = jwk["x"] as? String, let y = jwk["y"] as? String, jwk["d"] == nil,
              let htm = payload["htm"] as? String, let htu = payload["htu"] as? String,
              let jti = payload["jti"] as? String, (1...200).contains(jti.count),
              let iat = payload["iat"] as? Int
        else { return .failure(.malformed) }

        let canonical = #"{"crv":"P-256","kty":"EC","x":"\#(x)","y":"\#(y)"}"#
        let thumbprint = Self.base64URL(Data(SHA256.hash(data: Data(canonical.utf8))))
        if let expectedThumbprint, thumbprint != expectedThumbprint { return .failure(.keyMismatch) }
        guard htm.uppercased() == method.uppercased(), htu == DPoP.htu(for: url) else { return .failure(.requestMismatch) }
        if let accessToken, payload["ath"] as? String != DPoP.accessTokenHash(accessToken) { return .failure(.tokenMismatch) }
        guard let xData = Self.decode(x), let yData = Self.decode(y),
              let key = try? P256.Signing.PublicKey(rawRepresentation: xData + yData),
              let signatureData = Self.decode(parts[2]),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signatureData),
              key.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8))
        else { return .failure(.badSignature) }
        guard abs(Int(now.timeIntervalSince1970) - iat) <= Self.maxClockSkew else { return .failure(.outOfTime) }
        guard seen.insert(jti).inserted else { return .failure(.replayed) }
        return .success(thumbprint)
    }

    private static func json(_ segment: String) -> [String: Any]? {
        decode(segment).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func decode(_ text: String) -> Data? {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }

    /// Random text for a made-up token, id or code.
    static func random(bytes count: Int) -> String {
        base64URL(Data((0..<count).map { _ in UInt8.random(in: .min ... .max) }))
    }
}
