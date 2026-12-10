import CryptoKit
import Foundation
@testable import BBConnectKit

/// bb's DPoP check, `verifyDpopProof` in `apps/server/src/services/access/dpop.ts`
/// at get-bb/bb desktop-v0.52.0, in Swift and in the same order, plus the
/// replay cache bb keeps (`access-service.ts`). Tests run the client's
/// proofs through it, so they are held to the rules bb holds them to; the
/// opt-in live test runs them past bb itself.
struct BBProofVerifier {
    enum Failure: String, Error, Equatable {
        case missingProof = "missing_proof"
        case malformedProof = "malformed_proof"
        case keyMismatch = "key_mismatch"
        case requestMismatch = "request_mismatch"
        case tokenMismatch = "token_mismatch"
        case timeWindow = "time_window"
        case invalidSignature = "invalid_signature"
        case replay
    }

    struct Verified: Equatable, Sendable {
        let jkt: String
        let jti: String
        let iat: Int
        let ath: String?
    }

    static let maxClockSkew = 300

    private(set) var seenJTIs: Set<String> = []

    /// `request`'s `DPoP` header against its own method and URL, as bb reads
    /// them. `expectedJkt` is the key the credential is bound to (nil for a
    /// redeem, which binds whatever key signed); `accessToken` the token the
    /// request presents (nil for a redeem or a renewal).
    mutating func verify(
        _ request: URLRequest,
        expectedJkt: String?,
        accessToken: String?,
        now: Date,
        notBefore: Date = .distantPast
    ) -> Result<Verified, Failure> {
        guard let url = request.url, let method = request.httpMethod else { return .failure(.requestMismatch) }
        return verify(
            proof: request.value(forHTTPHeaderField: "DPoP"), method: method, url: url,
            expectedJkt: expectedJkt, accessToken: accessToken, now: now, notBefore: notBefore
        )
    }

    mutating func verify(
        proof: String?,
        method: String,
        url: URL,
        expectedJkt: String?,
        accessToken: String?,
        now: Date,
        notBefore: Date = .distantPast
    ) -> Result<Verified, Failure> {
        guard let proof = proof?.trimmingCharacters(in: .whitespaces), !proof.isEmpty else { return .failure(.missingProof) }
        let parts = proof.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty }) else { return .failure(.malformedProof) }
        guard let header = Self.json(parts[0]), let payload = Self.json(parts[1]),
              header["typ"] as? String == "dpop+jwt", header["alg"] as? String == "ES256",
              let jwk = header["jwk"] as? [String: Any], jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
              let x = jwk["x"] as? String, !x.isEmpty, let y = jwk["y"] as? String, !y.isEmpty, jwk["d"] == nil,
              let htm = payload["htm"] as? String, !htm.isEmpty,
              let htu = payload["htu"] as? String, !htu.isEmpty,
              let jti = payload["jti"] as? String, (1...200).contains(jti.count),
              let iat = payload["iat"] as? Int
        else { return .failure(.malformedProof) }
        let ath = payload["ath"] as? String

        let canonical = #"{"crv":"P-256","kty":"EC","x":"\#(x)","y":"\#(y)"}"#
        let jkt = base64URL(Data(SHA256.hash(data: Data(canonical.utf8))))
        if let expectedJkt, jkt != expectedJkt { return .failure(.keyMismatch) }
        guard htm.uppercased() == method.uppercased(), let expected = DPoP.htu(for: url), htu == expected else {
            return .failure(.requestMismatch)
        }
        if let accessToken, ath != DPoP.accessTokenHash(accessToken) { return .failure(.tokenMismatch) }
        guard let xData = base64URLDecoded(x), let yData = base64URLDecoded(y),
              let key = try? P256.Signing.PublicKey(rawRepresentation: xData + yData),
              let signatureData = base64URLDecoded(parts[2]),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signatureData),
              key.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8))
        else { return .failure(.invalidSignature) }
        let nowSeconds = Int(now.timeIntervalSince1970)
        guard abs(nowSeconds - iat) <= Self.maxClockSkew, Double(iat) >= notBefore.timeIntervalSince1970.rounded(.down) else {
            return .failure(.timeWindow)
        }
        guard seenJTIs.insert(jti).inserted else { return .failure(.replay) }
        return .success(Verified(jkt: jkt, jti: jti, iat: iat, ath: ath))
    }

    private static func json(_ segment: String) -> [String: Any]? {
        base64URLDecoded(segment).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }
}
