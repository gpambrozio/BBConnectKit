import CryptoKit
import Foundation
import Testing
@testable import BBConnectKit

/// Against a throwaway bb 0.52.0 that requires sign-in. Opt-in, because it
/// needs that server and a fresh pairing code from it. Never point it at a
/// bb you use: it signs a device in and out, and signs out a browser session.
///
///     D=$(mktemp -d); mkdir -p $D/home $D/data && cd $D && npm init -y >/dev/null
///     npm install --cache $D/npm-cache bb-app@0.52.0
///     env -i PATH="$PATH" HOME=$D/home BB_DATA_DIR=$D/data BB_SERVER_PORT=48896 \
///       BB_HOST_DAEMON_PORT=48897 BB_SERVER_BIND_HOST=127.0.0.1 node node_modules/bb-app/dist/bb-server.js &
///     bbx() { env -i PATH="$PATH" HOME=$D/home BB_DATA_DIR=$D/data BB_SERVER_URL=http://127.0.0.1:48896 \
///       node $D/node_modules/bb-app/dist/bb.js "$@"; }
///     bbx settings experiment serverRoutes true && bbx access require-sign-in on
///     bbx access pair --json | node -e 'process.stdin.on("data",d=>process.stdout.write(JSON.parse(d).code))' > $D/code
///     BBCONNECTKIT_LIVE_ORIGIN=http://127.0.0.1:48896 BBCONNECTKIT_LIVE_CODE_FILE=$D/code \
///       swift test --filter LiveDeviceAccessTests
///
/// Then stop the server (by its port, after checking its cwd is `$D`) and
/// delete `$D`. The code is read from the file and never printed; no
/// expectation here mentions a token, a cookie or a code, so a failure
/// cannot quote one. Each step is what the spec's live check did by hand
/// (`firstmate/data/bb-shell-device-sign-in-spec`, section 3).
@Suite(.serialized)
struct LiveDeviceAccessTests {
    static let environment = ProcessInfo.processInfo.environment
    static var enabled: Bool { environment["BBCONNECTKIT_LIVE_ORIGIN"] != nil && environment["BBCONNECTKIT_LIVE_CODE_FILE"] != nil }

    @Test("device sign-in end to end against a throwaway bb 0.52.0", .enabled(if: enabled))
    func endToEnd() async throws {
        let origin = try #require(Self.environment["BBCONNECTKIT_LIVE_ORIGIN"])
        let codeFile = try #require(Self.environment["BBCONNECTKIT_LIVE_CODE_FILE"])
        let code = try String(contentsOfFile: codeFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let http = URLSessionHTTPClient()
        let live = Live(origin: origin, http: http)

        // Before: sign-in required, an anonymous caller is out.
        guard case .session(let before) = try await DeviceAccessClient.probe(origin: origin, http: http) else {
            Issue.record("No access routes: not a bb 0.52.0")
            return
        }
        try #require(before.requireSignIn, "Turn on the serverRoutes experiment and Require sign-in on the throwaway bb")
        #expect(!before.authenticated)
        let anonymous = try await live.call("GET", "/api/v1/system/config")
        #expect(anonymous.status == 401)

        // A redeem whose proof is 15 minutes old is refused, and the code isn't spent.
        let staleKey = SoftwareDeviceKey()
        var stale = DeviceAccessClient.request(
            "POST", try live.url(DeviceAccessClient.redeemPath),
            body: try JSONSerialization.data(withJSONObject: ["kind": "device", "code": code, "label": "stale"])
        )
        stale.setValue(
            try DPoP.proof(key: staleKey, method: "POST", url: try live.url(DeviceAccessClient.redeemPath), now: Date().addingTimeInterval(-900)),
            forHTTPHeaderField: "DPoP"
        )
        let staleAnswer = try await live.send(stale)
        #expect(staleAnswer == Live.Answer(status: 401, code: "invalid_dpop_proof"))

        // Redeem with this Mac's default key (the Secure Enclave where there is one).
        let access = try await DeviceAccessClient.redeem(
            code: code, origin: origin, label: DeviceAccess.label(deviceName: "live test", appName: "BBConnectKit"), http: http
        )
        #expect(access.key.kind == (SecureEnclave.isAvailable ? .secureEnclave : .software))
        #expect(!access.secureOnly)
        let ttl = access.accessTokenExpiresAt.timeIntervalSinceNow
        #expect(ttl > 55 * 60 && ttl <= 3600)
        #expect(access.sessionExpiresAt.timeIntervalSinceNow > 29 * 86_400)
        let store = FakeDeviceAccessStore()
        let client = try DeviceAccessClient(access: access, store: store, http: http)
        #expect(try await client.session().isSignedIn(as: access.credentialId))

        // The code is spent.
        let reuse = await DeviceAccessClientTests.result { () throws(DeviceAccessError) in
            try await DeviceAccessClient.redeem(code: code, origin: origin, label: "reuse", http: http)
        }
        #expect(reuse == .failure(.invalidCode))

        // bb's DPoP rules, live.
        let key = try DeviceKeys.restore(access.key)
        let config = try live.url("/api/v1/system/config")
        // Each answer is read into a local first: an expectation prints its
        // operands, and the headers hold the token.
        let refused = Live.Answer(status: 401, code: "invalid_dpop_proof")
        let bearer = try await live.call("GET", "/api/v1/system/config", headers: ["Authorization": "Bearer \(access.accessToken)"])
        #expect(bearer == refused, "the token as Bearer, without a proof")
        let proof = try DPoP.proof(key: key, method: "GET", url: config, accessToken: access.accessToken)
        let signed = ["Authorization": "DPoP \(access.accessToken)", "DPoP": proof]
        let first = try await live.call("GET", "/api/v1/system/config", headers: signed)
        #expect(first.status == 200)
        let replayed = try await live.call("GET", "/api/v1/system/config", headers: signed)
        #expect(replayed == refused, "replay")
        let elsewhere = try DPoP.proof(key: key, method: "GET", url: try live.url("/api/v1/projects"), accessToken: access.accessToken)
        let wrongURL = try await live.call("GET", "/api/v1/system/config", headers: ["Authorization": "DPoP \(access.accessToken)", "DPoP": elsewhere])
        #expect(wrongURL == refused, "proof for another URL")
        let otherToken = try DPoP.proof(key: key, method: "GET", url: config, accessToken: "bbt_other.token")
        let wrongToken = try await live.call("GET", "/api/v1/system/config", headers: ["Authorization": "DPoP \(access.accessToken)", "DPoP": otherToken])
        #expect(wrongToken == refused, "proof for another token")
        let otherKey = try DPoP.proof(key: SoftwareDeviceKey(), method: "POST", url: try live.url(DeviceAccessClient.tokenPath))
        let wrongKey = try await live.call("POST", DeviceAccessClient.tokenPath, headers: ["Authorization": "DPoP \(access.accessToken)", "DPoP": otherKey])
        #expect(wrongKey == refused, "renewal signed by another key")

        // The web view's session: a cookie that alone opens the API.
        let browser = try await client.mintBrowserSession()
        #expect(browser.cookieName == "bb_session_\(try #require(URL(string: origin)?.port))")
        let ttlBrowser = browser.expiresAt.timeIntervalSinceNow
        #expect(ttlBrowser > 55 * 60 && ttlBrowser <= 3600)
        let deviceCookie = ["Cookie": "\(browser.cookieName)=\(browser.value)"]
        let withCookie = try await live.call("GET", "/api/v1/system/config", headers: deviceCookie)
        #expect(withCookie.status == 200)

        // Renewal: a new token, stored, that works.
        let renewed = try await client.renew()
        let newToken = renewed.accessToken != access.accessToken
        #expect(newToken)
        #expect(store.saveCount == 1)
        #expect(try await client.session().isSignedIn(as: access.credentialId))

        // Q8: an older in-page browser session is signed out with its own
        // cookie; the device's own is left alone.
        let pairing = try await live.signedCall(client: client, key: key, "POST", "/api/v1/access/pairings")
        #expect(pairing.status == 200)
        let secondCode = try #require(pairing.json?["code"] as? String)
        var browserRedeem = DeviceAccessClient.request(
            "POST", try live.url(DeviceAccessClient.redeemPath),
            body: try JSONSerialization.data(withJSONObject: ["kind": "browser", "code": secondCode])
        )
        browserRedeem.setValue("Mozilla/5.0 (iPhone) Safari/605.1.15", forHTTPHeaderField: "User-Agent")
        let (_, redeemed) = try await http.send(browserRedeem)
        #expect(redeemed.statusCode == 200)
        let oldCookie = try #require(Live.cookieValue(named: browser.cookieName, in: redeemed))
        let own = try await DeviceAccessClient.signOutBrowserSession(
            cookieName: browser.cookieName, value: browser.value, origin: origin, keeping: access.credentialId, http: http
        )
        #expect(own == .thisDevice)
        let older = try await DeviceAccessClient.signOutBrowserSession(
            cookieName: browser.cookieName, value: oldCookie, origin: origin, keeping: access.credentialId, http: http
        )
        #expect(older == .signedOut)
        let oldAfter = try await live.call("GET", "/api/v1/system/config", headers: ["Cookie": "\(browser.cookieName)=\(oldCookie)"])
        #expect(oldAfter.status == 401)
        let ownAfter = try await live.call("GET", "/api/v1/system/config", headers: deviceCookie)
        #expect(ownAfter.status == 200, "the device's session outlived the other's sign-out")

        // Q4: signing out ends the device, its browser session, and renewal.
        #expect(try await client.signOut())
        let cookieAfterSignOut = try await live.call("GET", "/api/v1/system/config", headers: deviceCookie)
        #expect(cookieAfterSignOut.status == 401)
        let after = try DeviceAccessClient(access: renewed, store: nil, http: http)
        #expect(await DeviceAccessClientTests.result { () throws(DeviceAccessError) in try await after.renew() } == .failure(.signedOut))
    }
}

/// Raw calls to the live server, reporting status and bb's error code only.
private struct Live {
    struct Answer: Equatable, CustomStringConvertible {
        let status: Int
        let code: String?
        var description: String { "HTTP \(status) \(code ?? "-")" }
    }

    struct JSONAnswer {
        let status: Int
        let json: [String: Any]?
    }

    let origin: String
    let http: URLSessionHTTPClient

    func url(_ path: String) throws -> URL {
        try #require(URL(string: origin + path))
    }

    func call(_ method: String, _ path: String, headers: [String: String] = [:]) async throws -> Answer {
        var request = DeviceAccessClient.request(method, try url(path))
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        return try await send(request)
    }

    func send(_ request: URLRequest) async throws -> Answer {
        let (data, response) = try await http.send(request)
        return Answer(status: response.statusCode, code: DeviceAccessClient.errorCode(data))
    }

    /// A call as the device, with its current token and a fresh proof.
    func signedCall(client: DeviceAccessClient, key: any DeviceSigningKey, _ method: String, _ path: String) async throws -> JSONAnswer {
        let token = await client.access.accessToken
        let target = try url(path)
        var request = DeviceAccessClient.request(method, target)
        request.setValue("DPoP \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(try DPoP.proof(key: key, method: method, url: target, accessToken: token), forHTTPHeaderField: "DPoP")
        let (data, response) = try await http.send(request)
        return JSONAnswer(status: response.statusCode, json: try? JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    static func cookieValue(named name: String, in response: HTTPURLResponse) -> String? {
        guard let header = response.value(forHTTPHeaderField: "Set-Cookie") else { return nil }
        for part in header.split(separator: ",") {
            let pair = part.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
            if pair.hasPrefix(name + "=") { return String(pair.dropFirst(name.count + 1)) }
        }
        return nil
    }
}
