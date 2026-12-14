import Foundation
import Security
import Testing
@testable import BBConnectKit

/// Fixtures shared by the device sign-in tests. Values are fake.
enum DeviceFixtures {
    static let origin = "http://127.0.0.1:48886"
    static let token = "bbt_eyJzaWQiOiJhY2NfdGVzdCJ9.fake-mac"
    static let now = Date(timeIntervalSince1970: 1_765_000_000)

    static func access(
        origin: String = origin,
        key: StoredDeviceKey = SoftwareDeviceKey().stored,
        token: String = token,
        tokenExpiresAt: Date = now.addingTimeInterval(3600),
        renewedAt: Date = now
    ) throws -> DeviceAccess {
        try DeviceAccess(
            origin: origin, serverId: "srv_test", key: key, credentialId: "acc_test", label: "Duo · bb shell",
            secureOnly: false, accessToken: token, accessTokenExpiresAt: tokenExpiresAt,
            sessionExpiresAt: now.addingTimeInterval(30 * 86_400), renewedAt: renewedAt
        )
    }
}

struct DeviceAccessTests {
    @Test("a sign-in round-trips through its Keychain encoding")
    func codableRoundTrip() throws {
        let access = try DeviceFixtures.access()
        let decoded = try JSONDecoder().decode(DeviceAccess.self, from: JSONEncoder().encode(access))
        #expect(decoded == access)
    }

    @Test("an item of another format version is unreadable")
    func otherVersionIsRefused() throws {
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(DeviceFixtures.access())) as? [String: Any])
        object["v"] = 2
        let data = try JSONSerialization.data(withJSONObject: object)
        #expect(throws: DecodingError.self) { try JSONDecoder().decode(DeviceAccess.self, from: data) }
    }

    @Test(
        "each field is checked, and the error names it without its value",
        arguments: [
            ("origin", "http://127.0.0.1:48886/", DeviceAccessValidationError.origin),
            ("origin", "ftp://mini.local", .origin),
            ("origin", "HTTP://Mini.local", .origin),
            ("origin", "http://mini.local?x=1", .origin),
            ("serverId", "srv test", .serverId),
            ("credentialId", "", .credentialId),
            ("label", " padded ", .label),
            ("label", String(repeating: "x", count: 81), .label),
            ("label", "line\nbreak", .label),
            ("accessToken", "bbs_browser-token", .accessToken),
            ("accessToken", "bbt_with space", .accessToken),
        ]
    )
    func fieldsAreChecked(field: String, value: String, error: DeviceAccessValidationError) throws {
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(DeviceFixtures.access())) as? [String: Any])
        object[field] = value
        let data = try JSONSerialization.data(withJSONObject: object)
        do {
            _ = try JSONDecoder().decode(DeviceAccess.self, from: data)
            Issue.record("\(field) was accepted")
        } catch let DecodingError.dataCorrupted(context) {
            #expect(context.debugDescription == error.message)
            #expect(value.isEmpty || !context.debugDescription.contains(value))
        }
    }

    @Test("an empty key is refused")
    func emptyKeyIsRefused() {
        #expect(throws: DeviceAccessValidationError.key) {
            try DeviceFixtures.access(key: StoredDeviceKey(kind: .software, data: Data()))
        }
    }

    @Test("every rendering redacts the token and the key")
    func renderingsAreRedacted() throws {
        let key = SoftwareDeviceKey().stored
        let access = try DeviceFixtures.access(key: key)
        var dumped = ""
        dump(access, to: &dumped)
        let renderings = [access.description, access.debugDescription, String(reflecting: access), "\(access)", dumped]
        for text in renderings {
            #expect(!text.contains(DeviceFixtures.token))
            #expect(!text.contains("bbt_"))
            #expect(!text.contains(key.data.base64EncodedString()))
            #expect(text.contains("<redacted>"))
            #expect(text.contains("acc_test"))
        }
    }

    @Test("origin(of:) spells an origin as bb shell's host id does")
    func originOfURL() throws {
        #expect(DeviceAccess.origin(of: try #require(URL(string: "HTTP://Mini.Local:38886/threads/x?y#z"))) == "http://mini.local:38886")
        #expect(DeviceAccess.origin(of: try #require(URL(string: "https://mini.example.ts.net"))) == "https://mini.example.ts.net")
        #expect(DeviceAccess.origin(of: try #require(URL(string: "ftp://mini.local"))) == nil)
    }

    @Test("the access token is due with under 60 s left")
    func tokenDue() throws {
        let access = try DeviceFixtures.access(tokenExpiresAt: DeviceFixtures.now.addingTimeInterval(60))
        #expect(!access.isAccessTokenDue(now: DeviceFixtures.now))
        #expect(access.isAccessTokenDue(now: DeviceFixtures.now.addingTimeInterval(1)))
    }

    @Test("an idle renewal is due a day after the last one, or when the clock went back")
    func idleRenewalDue() throws {
        let access = try DeviceFixtures.access(renewedAt: DeviceFixtures.now)
        #expect(!access.isIdleRenewalDue(now: DeviceFixtures.now.addingTimeInterval(86_399)))
        #expect(access.isIdleRenewalDue(now: DeviceFixtures.now.addingTimeInterval(86_400)))
        #expect(access.isIdleRenewalDue(now: DeviceFixtures.now.addingTimeInterval(-1)))
    }

    // MARK: - The label

    private static func label(_ deviceName: String) -> String {
        DeviceAccess.label(deviceName: deviceName, appName: "bb shell")
    }

    @Test("the label is the device's name and the app's")
    func label() {
        #expect(Self.label("Gustavo's iPhone Duo") == "Gustavo's iPhone Duo · bb shell")
        #expect(Self.label("  Duo \n") == "Duo · bb shell")
        #expect(Self.label("") == "bb shell")
        #expect(Self.label("\u{7}") == "bb shell")
    }

    @Test("a long name is cut to fit bb's 80, counted as JavaScript does, never inside a character")
    func longLabel() {
        let label = Self.label(String(repeating: "👨‍👩‍👧", count: 20))
        #expect(label.utf16.count <= 80)
        #expect(label.hasSuffix(" · bb shell"))
        #expect(DeviceAccess.isLabel(label))
        #expect(label.dropLast(" · bb shell".count).allSatisfy { $0 == "👨‍👩‍👧" })
        let ascii = Self.label(String(repeating: "a", count: 200))
        #expect(ascii.utf16.count == 80)
    }

    @Test("the label names whichever app asks, and is always one redeem accepts")
    func labelNamesTheApp() {
        #expect(DeviceAccess.label(deviceName: "Ana's iPhone", appName: "MyApp") == "Ana's iPhone · MyApp")
        #expect(DeviceAccess.label(deviceName: "", appName: " MyApp\n") == "MyApp")
        #expect(DeviceAccess.label(deviceName: " Studio ", appName: "") == "Studio")
        #expect(DeviceAccess.label(deviceName: "Stu\u{7}dio", appName: "My\u{0}App") == "Studio · MyApp")
        #expect(DeviceAccess.label(deviceName: " ", appName: "\n").isEmpty)
        // An app name that leaves no room for a device name stands alone, cut to 80.
        let long = String(repeating: "A", count: 100)
        #expect(DeviceAccess.label(deviceName: "Duo", appName: long) == String(repeating: "A", count: 80))
        #expect(DeviceAccess.label(deviceName: "Duo", appName: String(repeating: "A", count: 78)) == String(repeating: "A", count: 78))
        for (device, app) in [("Ana's iPhone", "MyApp"), ("", "MyApp"), ("Studio", ""), (String(repeating: "é", count: 300), "MyApp"), ("Duo", long)] {
            #expect(DeviceAccess.isLabel(DeviceAccess.label(deviceName: device, appName: app)))
        }
    }

    @available(*, deprecated)
    @Test("the deprecated label still names bb shell")
    func deprecatedLabel() {
        #expect(DeviceAccess.label(deviceName: "Duo") == "Duo · bb shell")
        #expect(DeviceAccess.label(deviceName: "") == "bb shell")
    }

    @Test("a session needs sign-in only when the server requires it and the caller is out")
    func needsSignIn() {
        func session(authenticated: Bool, requireSignIn: Bool) -> AccessSession {
            AccessSession(authenticated: authenticated, via: nil, credentialId: nil, problem: nil, requireSignIn: requireSignIn)
        }
        #expect(session(authenticated: false, requireSignIn: true).needsSignIn)
        #expect(!session(authenticated: true, requireSignIn: true).needsSignIn)
        #expect(!session(authenticated: true, requireSignIn: false).needsSignIn)
        #expect(!session(authenticated: false, requireSignIn: false).needsSignIn)
    }
}

/// The store contract, run against the fake and against the real Keychain
/// (macOS's login keychain under `swift test`; bb shell's hosted tests run it
/// with the app's access group). Each Keychain test uses its own service,
/// never an app's, and deletes its items before it returns.
@Suite(.serialized)
struct DeviceAccessStoreTests {
    static func exerciseContract(_ store: any DeviceAccessStore) throws {
        #expect(try store.loadAll() == StoredDeviceAccesses())
        let mini = try DeviceFixtures.access(origin: "http://mini.local:38886")
        let studio = try DeviceFixtures.access(origin: "https://studio.example.ts.net")
        try store.save(studio)
        try store.save(mini)
        #expect(try store.loadAll().accesses == [mini, studio])
        #expect(try store.load(origin: "https://studio.example.ts.net") == studio)

        let renewed = try DeviceFixtures.access(origin: "http://mini.local:38886", key: mini.key, token: "bbt_renewed.mac")
        try store.save(renewed)
        #expect(try store.loadAll().accesses == [renewed, studio])

        try store.delete(origin: "http://mini.local:38886")
        #expect(try store.loadAll().accesses == [studio])
        #expect(try store.load(origin: "http://mini.local:38886") == nil)
        try store.delete(origin: "http://mini.local:38886")
        try store.delete(origin: "https://studio.example.ts.net")
        #expect(try store.loadAll() == StoredDeviceAccesses())
    }

    static func testService() -> String { "com.gpambrozio.bbconnectkit.test.devices.\(UUID().uuidString)" }

    private static func clean(_ service: String) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
    }

    @Test("the fake keeps the store contract")
    func fakeKeepsContract() throws {
        try Self.exerciseContract(FakeDeviceAccessStore())
    }

    @Test("the Keychain store keeps the store contract", .enabled(if: KeychainAvailability.usable))
    func keychainKeepsContract() throws {
        let service = Self.testService()
        defer { Self.clean(service) }
        try Self.exerciseContract(KeychainDeviceAccessStore(service: service))
    }

    @Test("an item that names another origin, or isn't a sign-in, is unreadable, and hides no other", .enabled(if: KeychainAvailability.usable))
    func unreadableItems() throws {
        let service = Self.testService()
        defer { Self.clean(service) }
        let store = KeychainDeviceAccessStore(service: service)
        let good = try DeviceFixtures.access(origin: "http://mini.local:38886")
        try store.save(good)
        let elsewhere = try JSONEncoder().encode(DeviceFixtures.access(origin: "https://evil.example"))
        for (account, data) in [("http://studio.local", elsewhere), ("http://junk.local", Data("not json".utf8))] {
            let add: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecValueData as String: data,
            ]
            try #require(SecItemAdd(add as CFDictionary, nil) == errSecSuccess)
        }
        let stored = try store.loadAll()
        #expect(stored.accesses == [good])
        #expect(stored.unreadableOrigins == ["http://junk.local", "http://studio.local"])
        #expect(try store.load(origin: "http://studio.local") == nil)
        try store.delete(origin: "http://studio.local")
        #expect(try store.loadAll().unreadableOrigins == ["http://junk.local"])
    }
}
