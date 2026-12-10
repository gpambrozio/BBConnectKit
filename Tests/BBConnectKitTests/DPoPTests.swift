import CryptoKit
import Foundation
import Testing
@testable import BBConnectKit

/// The proofs bb 0.52.0 takes (`dpop.ts` at get-bb/bb desktop-v0.52.0), checked
/// through `BBProofVerifier`, a Swift copy of bb's verifier. The live check
/// in the spec (and `LiveDeviceAccessTests`) refused a replayed proof, a
/// proof for another URL, one from another key and one 15 minutes old; the
/// same four are refused here, and the client's own proofs pass.
struct DPoPTests {
    /// The private scalar 0x01…0x20, a fixed key whose public half and
    /// thumbprint Node's crypto computed (bb's runtime, bb's
    /// `dpopJwkThumbprint` formula):
    ///
    ///     createECDH("prime256v1").setPrivateKey(d); sha256(JSON.stringify({crv, kty, x, y}))
    static let fixedKey: SoftwareDeviceKey = {
        // A valid scalar, so this cannot fail.
        try! SoftwareDeviceKey(rawRepresentation: Data((1...32).map(UInt8.init)))
    }()

    static let url = URL(string: "http://127.0.0.1:48886/api/v1/system/config")!
    static let now = Date(timeIntervalSince1970: 1_765_000_000)

    @Test("the fixed key's JWK and thumbprint are the ones Node computes")
    func thumbprintMatchesNode() {
        let jwk = DPoP.jwk(Self.fixedKey.publicKey)
        #expect(jwk.x == "UVw9brnjlrkE0_7Kf1T9zQzB6Ze_N13KUVrQpsO0A18")
        #expect(jwk.y == "RTa-OlDzGPv5pUdZAqIhUCvvDVfgjFOyzApW8X2fk1Q")
        #expect(DPoP.thumbprint(Self.fixedKey.publicKey) == "6UoWwDCkLjV0J-pQG8c0THxbVhBcpR0AZDift1Yl5DM")
    }

    @Test("ath is the base64url SHA-256 of the token, as Node computes it")
    func accessTokenHashMatchesNode() {
        #expect(DPoP.accessTokenHash("bbt_example.token") == "p1xk1YTdyQNbdT8v8W8a53aP1IS69XDGN10Kp5Z955E")
    }

    @Test("a proof has bb's header and payload, and nothing private")
    func proofShape() throws {
        let proof = try DPoP.proof(key: Self.fixedKey, method: "post", url: Self.url, accessToken: "bbt_x.y", now: Self.now, jti: "jti-1")
        let parts = proof.split(separator: ".").map(String.init)
        try #require(parts.count == 3)
        let header = try #require(base64URLDecoded(parts[0]).flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] })
        let payload = try #require(base64URLDecoded(parts[1]).flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] })
        #expect(header["typ"] as? String == "dpop+jwt")
        #expect(header["alg"] as? String == "ES256")
        let jwk = try #require(header["jwk"] as? [String: String])
        #expect(jwk == ["kty": "EC", "crv": "P-256", "x": DPoP.jwk(Self.fixedKey.publicKey).x, "y": DPoP.jwk(Self.fixedKey.publicKey).y])
        #expect(Set(payload.keys) == ["htm", "htu", "jti", "iat", "ath"])
        #expect(payload["htm"] as? String == "POST")
        #expect(payload["htu"] as? String == "http://127.0.0.1:48886/api/v1/system/config")
        #expect(payload["jti"] as? String == "jti-1")
        #expect(payload["iat"] as? Int == 1_765_000_000)
        #expect(payload["ath"] as? String == DPoP.accessTokenHash("bbt_x.y"))
        #expect(try #require(base64URLDecoded(parts[2])).count == 64)
    }

    @Test("a proof for a redeem or a renewal carries no ath")
    func noTokenNoAth() throws {
        let proof = try DPoP.proof(key: Self.fixedKey, method: "POST", url: Self.url, now: Self.now)
        let payload = try #require(base64URLDecoded(String(proof.split(separator: ".")[1])))
        let object = try #require(try JSONSerialization.jsonObject(with: payload) as? [String: Any])
        #expect(object["ath"] == nil)
    }

    @Test("every proof gets its own jti")
    func jtiIsUnique() throws {
        let proofs = try (0..<20).map { _ in try DPoP.proof(key: Self.fixedKey, method: "GET", url: Self.url, now: Self.now) }
        var verifier = BBProofVerifier()
        for proof in proofs {
            #expect(throws: Never.self) {
                try verifier.verify(proof: proof, method: "GET", url: Self.url, expectedJkt: nil, accessToken: nil, now: Self.now).get()
            }
        }
    }

    @Test(
        "htu is the request URL as bb normalizes it",
        arguments: [
            ("http://127.0.0.1:48886/api/v1/access/token?x=1#y", "http://127.0.0.1:48886/api/v1/access/token"),
            ("HTTPS://Mini.Example.TS.net:443/api/v1/access/token", "https://mini.example.ts.net/api/v1/access/token"),
            ("http://mini.local:80/health", "http://mini.local/health"),
            ("https://mini.local:8443/a", "https://mini.local:8443/a"),
            ("wss://mini.local/ws?wsTicket=t", "https://mini.local/ws"),
            ("ws://mini.local:38886/ws", "http://mini.local:38886/ws"),
            ("http://mini.local", "http://mini.local/"),
        ]
    )
    func htuNormalizes(url: String, htu: String) throws {
        #expect(DPoP.htu(for: try #require(URL(string: url))) == htu)
    }

    @Test("htu refuses anything but http(s) and ws(s)")
    func htuRefusesOtherSchemes() throws {
        #expect(DPoP.htu(for: try #require(URL(string: "ftp://mini.local/a"))) == nil)
        #expect(DPoP.htu(for: try #require(URL(string: "file:///etc/hosts"))) == nil)
        #expect(throws: DeviceKeyError.self) {
            try DPoP.proof(key: Self.fixedKey, method: "GET", url: try #require(URL(string: "ftp://mini.local/a")))
        }
    }

    // MARK: - The four refusals the live check saw

    @Test("the same proof sent twice is refused as a replay")
    func replayIsRefused() throws {
        let proof = try DPoP.proof(key: Self.fixedKey, method: "GET", url: Self.url, now: Self.now)
        var verifier = BBProofVerifier()
        _ = try verifier.verify(proof: proof, method: "GET", url: Self.url, expectedJkt: nil, accessToken: nil, now: Self.now).get()
        #expect(verifier.verify(proof: proof, method: "GET", url: Self.url, expectedJkt: nil, accessToken: nil, now: Self.now) == .failure(.replay))
    }

    @Test("a proof made for another address or method is refused")
    func otherAddressIsRefused() throws {
        let proof = try DPoP.proof(key: Self.fixedKey, method: "GET", url: try #require(URL(string: "http://127.0.0.1:48886/api/v1/projects")), now: Self.now)
        var verifier = BBProofVerifier()
        #expect(verifier.verify(proof: proof, method: "GET", url: Self.url, expectedJkt: nil, accessToken: nil, now: Self.now) == .failure(.requestMismatch))
        let other = try DPoP.proof(key: Self.fixedKey, method: "GET", url: try #require(URL(string: "http://192.168.1.2:48886/api/v1/system/config")), now: Self.now)
        #expect(verifier.verify(proof: other, method: "GET", url: Self.url, expectedJkt: nil, accessToken: nil, now: Self.now) == .failure(.requestMismatch))
        let post = try DPoP.proof(key: Self.fixedKey, method: "POST", url: Self.url, now: Self.now)
        #expect(verifier.verify(proof: post, method: "GET", url: Self.url, expectedJkt: nil, accessToken: nil, now: Self.now) == .failure(.requestMismatch))
    }

    @Test("a proof from another key is refused for a credential bound to this one")
    func otherKeyIsRefused() throws {
        let proof = try DPoP.proof(key: SoftwareDeviceKey(), method: "GET", url: Self.url, now: Self.now)
        var verifier = BBProofVerifier()
        #expect(
            verifier.verify(proof: proof, method: "GET", url: Self.url, expectedJkt: DPoP.thumbprint(Self.fixedKey.publicKey), accessToken: nil, now: Self.now)
                == .failure(.keyMismatch)
        )
    }

    @Test("a proof more than 5 minutes off the server's clock is refused; within 5 it is taken")
    func staleProofIsRefused() throws {
        var verifier = BBProofVerifier()
        for (offset, accepted) in [(-900.0, false), (-301, false), (-299, true), (299, true), (301, false)] {
            let proof = try DPoP.proof(key: Self.fixedKey, method: "GET", url: Self.url, now: Self.now.addingTimeInterval(offset))
            let result = verifier.verify(proof: proof, method: "GET", url: Self.url, expectedJkt: nil, accessToken: nil, now: Self.now)
            #expect(((try? result.get()) != nil) == accepted, "offset \(offset)")
        }
    }

    @Test("a proof whose ath names another token is refused")
    func otherTokenIsRefused() throws {
        let proof = try DPoP.proof(key: Self.fixedKey, method: "GET", url: Self.url, accessToken: "bbt_a.b", now: Self.now)
        var verifier = BBProofVerifier()
        #expect(verifier.verify(proof: proof, method: "GET", url: Self.url, expectedJkt: nil, accessToken: "bbt_c.d", now: Self.now) == .failure(.tokenMismatch))
    }

    @Test("a Secure Enclave key's proofs pass too", .enabled(if: SecureEnclave.isAvailable))
    func secureEnclaveProof() throws {
        let key = try SecureEnclaveDeviceKey()
        let proof = try DPoP.proof(key: key, method: "POST", url: Self.url, accessToken: "bbt_a.b", now: Self.now)
        var verifier = BBProofVerifier()
        let verified = try verifier.verify(
            proof: proof, method: "POST", url: Self.url, expectedJkt: DPoP.thumbprint(key.publicKey), accessToken: "bbt_a.b", now: Self.now
        ).get()
        #expect(verified.jkt == DPoP.thumbprint(key.publicKey))
    }
}
