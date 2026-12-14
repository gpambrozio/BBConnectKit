import BBConnectKit
import Foundation

/// A stand-in for getbb.app and its relay, for the demo only.
///
/// bb Connect's apex is fixed in BBConnectKit — a machine code and the
/// credential it buys are never sent anywhere but getbb.app — so a demo
/// cannot point the kit at a local server. Instead this is an ``HTTPClient``
/// that answers in process: hand it to the kit's calls as `http`, and
/// nothing leaves the process. That is also how you test your own code.
///
/// It answers the four routes the kit uses, in the shapes getbb.app sends:
/// redeeming a machine code, minting a desktop session, listing the
/// account's servers, and one made-up API route on the paired server.
/// Every credential it hands out is random and worthless anywhere else.
public actor StandInRelay: HTTPClient {
    /// The paired server's name under getbb.app.
    public let handle: String

    private var codes: Set<String> = []
    private var spentCodes: Set<String> = []
    private var credentials: Set<String> = []
    private var deviceNames: [String] = []
    private var live = true
    private var log: [String] = []

    public init(handle: String = "studio") {
        self.handle = handle
    }

    /// What bb's QR code carries for a new one-time machine code:
    /// `{code, serverUrl, apex, expiresAt}`.
    public func makeMachineCodePayload() -> String {
        let code = "mc_" + ProofCheck.random(bytes: 12)
        codes.insert(code)
        let expiresAt = Int(Date().addingTimeInterval(600).timeIntervalSince1970 * 1000)
        return #"{"code":"\#(code)","serverUrl":"https://\#(handle).getbb.app","apex":"https://getbb.app","expiresAt":\#(expiresAt)}"#
    }

    /// Whether the paired bb is running, as the relay sees it.
    public func setServerLive(_ live: Bool) {
        self.live = live
    }

    /// Revokes every device, as removing them at getbb.app/dashboard would.
    public func revokeAllDevices() {
        credentials.removeAll()
    }

    /// How many threads `GET /api/v1/threads` lists on the paired server. Made up.
    public static let threadCount = 1

    /// What the dashboard would list: each paired device's name.
    public var pairedDeviceNames: [String] { deviceNames }

    /// Every request answered so far, as `METHOD host path → status`. No
    /// header or body is kept, so nothing secret is in it.
    public var requestLog: [String] { log }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url, url.scheme == "https", let host = url.host() else { throw URLError(.badURL) }
        let method = request.httpMethod ?? "GET"
        let (status, body) = try route(method: method, host: host, path: url.path(), request: request)
        log.append("\(method) \(host)\(url.path()) → \(status)")
        guard let response = HTTPURLResponse(
            url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"]
        ) else { throw URLError(.badServerResponse) }
        return (Data(body.utf8), response)
    }

    private func route(method: String, host: String, path: String, request: URLRequest) throws -> (Int, String) {
        if host == "getbb.app" {
            guard method == "POST", path == "/api/connect/redeem-machine" else { return (404, #"{"error":"not-found"}"#) }
            return redeem(request)
        }
        // Only the apex and the one paired server exist here. Anything else
        // is a host this stand-in was never meant to answer for.
        guard host == "\(handle).getbb.app" else { throw URLError(.cannotFindHost) }
        guard let credential = request.value(forHTTPHeaderField: Pairing.credentialHeader), credentials.contains(credential) else {
            return (401, #"{"error":"unauthorized"}"#)
        }
        switch (method, path) {
        case ("POST", "/api/connect/desktop-session"):
            let value = "session-" + ProofCheck.random(bytes: 48)
            let expiresAt = Int(Date().addingTimeInterval(7 * 24 * 3600).timeIntervalSince1970 * 1000)
            return (200, #"{"cookie":{"name":"\#(ConnectSession.cookieName)","value":"\#(value)","domain":".getbb.app","expiresAt":\#(expiresAt)}}"#)
        case ("GET", "/api/connect/servers"):
            return (200, #"{"servers":[{"handle":"\#(handle)","live":\#(live)}]}"#)
        case ("GET", "/api/v1/threads"):
            guard live else { return (502, #"{"error":"server-offline"}"#) }
            // bb answers a top-level array (`threadListResponseSchema`).
            return (200, #"[{"id":"thr_demo_1","title":"A thread on the stand-in bb"}]"#)
        default:
            return (404, #"{"error":"not-found"}"#)
        }
    }

    private func redeem(_ request: URLRequest) -> (Int, String) {
        guard let body = request.httpBody, let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let code = object["code"] as? String
        else { return (400, #"{"error":"invalid-request"}"#) }
        // As getbb.app answers (`redeemMachineCode`, get-bb/bb at
        // desktop-v0.52.0): a code already redeemed is 409 `already-used`,
        // and one it never made is 404 `invalid-code`.
        if spentCodes.contains(code) { return (409, #"{"error":"already-used"}"#) }
        guard codes.remove(code) != nil else { return (404, #"{"error":"invalid-code"}"#) }
        spentCodes.insert(code)
        let credential = "cred-demo-" + ProofCheck.random(bytes: 24)
        credentials.insert(credential)
        deviceNames.append(object["deviceName"] as? String ?? "(unnamed)")
        let machineId = "mach-demo-" + ProofCheck.random(bytes: 6)
        return (200, #"{"credential":"\#(credential)","machineId":"\#(machineId)","serverUrl":"https://\#(handle).getbb.app"}"#)
    }
}
