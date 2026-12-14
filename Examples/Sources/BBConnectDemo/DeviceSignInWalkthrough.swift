import BBConnectKit
import Foundation
import StandInBB

/// Device sign-in to a directly reached bb, start to finish: probe, redeem a
/// pairing code, check and keep the sign-in, make signed requests, renew,
/// mint a browser session, and sign out.
///
/// The server is a stand-in bb on 127.0.0.1, and the requests are real: they
/// go over `URLSessionHTTPClient.shared`, each with its own DPoP proof, which
/// the stand-in checks the way bb does.
func deviceSignInWalkthrough() async throws {
    section("Device sign-in to a direct host")
    let bb = try StandInBB.start()
    defer { bb.stop() }
    let store = MemoryDeviceAccessStore()

    step("Spell the server's address as an origin.")
    guard let typed = URL(string: bb.origin + "/some/page?x=1"), let origin = DeviceAccess.origin(of: typed) else {
        throw DemoFailure(message: "The stand-in's address is not an origin.")
    }
    note(origin)

    step("Ask what the server offers.")
    guard case .session(let anonymous) = try await DeviceAccessClient.probe(origin: origin) else {
        throw DemoFailure(message: "The stand-in has no device sign-in.")
    }
    try expect(anonymous.needsSignIn, "the server to want a code")
    note("device sign-in is on, and this caller needs a code")

    step("A wrong code is named as one.")
    let label = DeviceAccess.label(deviceName: "Demo Mac", appName: "bbconnect-demo")
    do {
        // The demo signs with a software key so it runs anywhere, CI's
        // virtual machines included. Leave `makeKey` out in an app: the
        // default makes the key in the Secure Enclave where there is one.
        _ = try await DeviceAccessClient.redeem(code: "WRONG-CODE0", origin: origin, label: label, makeKey: { SoftwareDeviceKey() })
        throw DemoFailure(message: "A wrong code was accepted.")
    } catch let error as DeviceAccessError {
        try expect(error == .invalidCode, "the wrong code to be refused as invalid")
        note("“\(error.message)”")
    }

    step("Redeem the pairing code bb shows for a sign-in bound to a new device key.")
    let code = bb.makePairingCode()
    let access = try await DeviceAccessClient.redeem(code: code, origin: origin, label: label, makeKey: { SoftwareDeviceKey() })
    // Printing a sign-in never shows its key or its token.
    note("\(access)")

    step("Check that bb takes the new sign-in, then keep it.")
    let client = try DeviceAccessClient(access: access, store: store)
    let session = try await client.session()
    try expect(session.isSignedIn(as: access.credentialId), "bb to take the device as signed in")
    try store.save(access)
    try expect(bb.deviceLabels == [label], "bb's Devices list to show the label")
    note("bb's Devices list: \(bb.deviceLabels.joined(separator: ", "))")

    step("Ask bb something, signed in as this device.")
    let (data, response) = try await client.send(path: "/api/v1/threads", queryItems: [URLQueryItem(name: "limit", value: "20")])
    try expect(response.statusCode == 200, "the signed request to be answered 200, not \(response.statusCode)")
    let threads = try threadList(data)
    try expect(threads.count == StandInBB.threads.count, "the \(StandInBB.threads.count) threads the stand-in lists, not \(threads.count)")
    note("GET /api/v1/threads → \(response.statusCode), \(threads.count) threads")

    step("The same request without the sign-in is refused.")
    var unsigned = URLRequest(url: URL(string: origin + "/api/v1/threads")!)
    unsigned.httpMethod = "GET"
    let (_, refused) = try await URLSessionHTTPClient.shared.send(unsigned)
    try expect(refused.statusCode == 401, "an unsigned request to be refused")
    note("GET /api/v1/threads → \(refused.statusCode)")

    step("An hour later the token has expired. The client renews it and retries by itself.")
    bb.expireAccessTokens()
    let (_, afterExpiry) = try await client.send(path: "/api/v1/threads")
    try expect(afterExpiry.statusCode == 200, "the request to succeed after a renewal")
    let renewed = await client.access
    try expect(renewed.accessToken != access.accessToken, "a new access token")
    try expect(try store.load(origin: origin) == renewed, "the renewed sign-in to be in the store")
    note("renewed, and the store has the new token")

    step("When the app comes to the front, renew sign-ins that have sat for a day.")
    let didRenew = try await client.renewIfIdle()
    note(didRenew ? "renewed" : "renewed moments ago: nothing to do")

    step("Mint a browser session for a web view, and use its cookie.")
    let browser = try await client.mintBrowserSession()
    guard let cookie = browser.cookie(for: origin) else { throw DemoFailure(message: "No cookie for \(origin).") }
    note("\(browser)")
    var page = URLRequest(url: URL(string: origin + "/api/v1/access/session")!)
    for (name, value) in HTTPCookie.requestHeaderFields(with: [cookie]) { page.setValue(value, forHTTPHeaderField: name) }
    let (pageData, _) = try await URLSessionHTTPClient.shared.send(page)
    let asBrowser = (try JSONSerialization.jsonObject(with: pageData) as? [String: Any])?["authenticated"] as? Bool
    try expect(asBrowser == true, "the cookie to sign the web view in")
    note("a request with only the cookie is signed in")

    step("Sign out: bb forgets the device, and the client makes no more requests.")
    let signedOut = try await client.signOut()
    try expect(signedOut, "bb to sign the device out")
    try store.delete(origin: origin)
    try expect(bb.deviceLabels.isEmpty, "bb's Devices list to be empty")
    do {
        _ = try await client.send(path: "/api/v1/threads")
        throw DemoFailure(message: "A signed-out client sent a request.")
    } catch let error as DeviceAccessError {
        try expect(error.isSignedOut, "the client to say it is signed out")
        note("“\(error.message)”")
    }

    step("A device revoked on bb's Devices page finds out at its next request.")
    let second = try await DeviceAccessClient.redeem(
        code: bb.makePairingCode(), origin: origin, label: label, makeKey: { SoftwareDeviceKey() }
    )
    let secondClient = try DeviceAccessClient(access: second, store: store)
    bb.revokeAllDevices()
    do {
        _ = try await secondClient.send(path: "/api/v1/threads")
        throw DemoFailure(message: "A revoked device was answered.")
    } catch let error as DeviceAccessError {
        try expect(error.isSignedOut, "the revoked device to be signed out")
        note("“\(error.message)”")
    }

    print()
    note("What the stand-in bb saw:")
    for line in bb.requestLog { note("  \(line)") }
}
