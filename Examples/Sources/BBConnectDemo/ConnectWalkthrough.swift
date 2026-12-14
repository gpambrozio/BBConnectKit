import BBConnectKit
import Foundation
import StandInBB

/// Pairing through bb Connect, start to finish: a machine code becomes a
/// pairing, the pairing makes a request through the relay, mints a desktop
/// session for a web view or a socket, and is forgotten.
///
/// `relay` stands in for getbb.app. It is an `HTTPClient`, passed as `http:`
/// to each call; leave that argument out in an app and the kit uses
/// `URLSessionHTTPClient.shared` against the real getbb.app.
func connectWalkthrough() async throws {
    section("Pairing through bb Connect")
    let relay = StandInRelay(handle: "studio")
    let store: any PairingStore = MemoryPairingStore()

    step("The person scans the QR code bb shows. The app reads the machine code out of it.")
    let scanned = await relay.makeMachineCodePayload()
    let code = try ConnectPairing.parseInput(scanned)
    note("parseInput takes a bare code, bb's QR payload, or a link with ?code=.")

    step("A payload that names another apex is refused before anything is sent.")
    do {
        _ = try ConnectPairing.parseInput(#"{"code":"abc","apex":"https://evil.example"}"#)
        throw DemoFailure(message: "A foreign apex was accepted.")
    } catch let error as ConnectPairingError {
        note("“\(error.message)”")
    }

    step("Redeem the code for a pairing, naming this device for the dashboard.")
    let pairing = try await ConnectPairing.redeem(code: code, deviceName: "Demo Mac", http: relay)
    try store.save(pairing)
    // Printing a pairing never shows its credential.
    note("\(pairing)")
    try expect(pairing.handle == "studio", "the pairing to be with studio")
    try expect(await relay.pairedDeviceNames == ["Demo Mac"], "the dashboard to list the device by name")

    step("A code works once: a second try is told it was already used.")
    do {
        _ = try await ConnectPairing.redeem(code: code, deviceName: "Demo Mac", http: relay)
        throw DemoFailure(message: "A used code was accepted.")
    } catch let error as ConnectPairingError {
        try expect(error == .alreadyUsed, "the spent code to be refused as already used")
        note("“\(error.message)”")
    }
    try expect(await relay.pairedDeviceNames == ["Demo Mac"], "the second try to pair nothing")

    step("A code getbb.app never made is refused, and not as a used one.")
    do {
        _ = try await ConnectPairing.redeem(code: "mc_never-made", deviceName: "Demo Mac", http: relay)
        throw DemoFailure(message: "A made-up code was accepted.")
    } catch let error as ConnectPairingError {
        try expect(error == .refused, "the made-up code to be refused")
        note("“\(error.message)”")
    }

    step("At the next launch, the pairing comes back from the store.")
    let stored = try store.loadAll()
    try expect(stored.pairings == [pairing], "the stored pairing to be the one saved")
    note("\(stored.pairings.count) pairing, \(stored.unreadableHandles.count) unreadable")

    step("A request to the paired bb goes through the relay with the machine credential.")
    guard let request = pairing.relayRequest(path: "/api/v1/threads") else {
        throw DemoFailure(message: "No relay request for /api/v1/threads.")
    }
    let (data, response) = try await relay.send(request)
    try expect(response.statusCode == 200, "the relay to answer 200, not \(response.statusCode)")
    let threads = try threadList(data)
    try expect(threads.count == StandInRelay.threadCount, "the \(StandInRelay.threadCount) thread the stand-in lists, not \(threads.count)")
    note("GET \(request.url?.absoluteString ?? "") → \(response.statusCode), \(threads.count) thread")

    step("A web view or a WebSocket needs a desktop session instead of the header.")
    let mintedAt = Date()
    let minted = try await ConnectSession.mint(pairing: pairing, http: relay)
    let cookie = minted.cookie(mintedAt: mintedAt)
    try expect(cookie?.isSecure == true && cookie?.isHTTPOnly == true, "a Secure, HttpOnly cookie")
    note("\(minted)")
    note("cookie \(cookie?.name ?? "?") for \(cookie?.domain ?? "?"), until \(minted.expiry(mintedAt: mintedAt))")
    let dialHeaders = try await ConnectSession.dialHeaders(pairing: pairing, http: relay)
    note("a /ws upgrade carries: \(dialHeaders.keys.sorted().joined(separator: ", ")) (value not shown)")

    step("When a request fails, the relay says why.")
    await relay.setServerLive(false)
    let offline = await ConnectHealth.probe(pairing: pairing, http: relay)
    try expect(offline == .offline, "the probe to find the server offline")
    note("“\(offline.message(handle: pairing.handle) ?? "")”")
    await relay.setServerLive(true)

    step("A pairing removed at getbb.app/dashboard is named as revoked, here and when minting.")
    await relay.revokeAllDevices()
    let revoked = await ConnectHealth.probe(pairing: pairing, http: relay)
    try expect(revoked == .revoked, "the probe to find the pairing revoked")
    do {
        _ = try await ConnectSession.mint(pairing: pairing, http: relay)
        throw DemoFailure(message: "A revoked pairing minted a session.")
    } catch let error as ConnectSessionError {
        try expect(error == .revoked(handle: "studio"), "the mint to be refused as revoked")
        note("“\(error.message)”")
    }

    step("Forget the pairing.")
    try store.delete(handle: pairing.handle)
    try expect(try store.loadAll().pairings.isEmpty, "nothing stored")

    print()
    note("What the stand-in relay saw:")
    for line in await relay.requestLog { note("  \(line)") }
}
