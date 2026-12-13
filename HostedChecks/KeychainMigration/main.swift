import Foundation
import Security

// KeychainPairingStore.migrateSingleAccountItem with an access group, inside
// an iOS app that has two (its own and a shared one), as bb shell's is. A test
// bundle run on its own in the simulator has no entitlements, so this is not
// part of `swift test`: `run.sh` builds it with the kit's sources into a
// throwaway app and runs it on a simulator of its own. Prints PASS/FAIL lines;
// every value is a fake.
let appGroup = "SIMTEAM.com.gpambrozio.kithost"
let sharedGroup = "SIMTEAM.com.gpambrozio.kitshared"
var failures = 0
@MainActor func check(_ ok: Bool, _ what: String) {
    print((ok ? "PASS " : "FAIL ") + what)
    if !ok { failures += 1 }
}
func pairing(_ handle: String) -> Pairing {
    try! Pairing(serverURL: URL(string: "https://\(handle).getbb.app")!, handle: handle, machineId: "m-\(handle)", credential: "cred-test-\(handle)")
}
@MainActor func plant(_ p: Pairing, service: String, group: String) {
    let status = SecItemAdd([
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: "pairing",
        kSecAttrAccessGroup as String: group,
        kSecUseDataProtectionKeychain as String: true,
        kSecValueData as String: try! JSONEncoder().encode(p),
    ] as CFDictionary, nil)
    check(status == errSecSuccess, "planted an item in \(group == appGroup ? "the app's group" : "the shared group") (status \(status))")
}
func groups(service: String) -> [String] {
    var result: CFTypeRef?
    let status = SecItemCopyMatching([
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecReturnAttributes as String: true,
        kSecMatchLimit as String: kSecMatchLimitAll,
    ] as CFDictionary, &result)
    guard status == errSecSuccess else { return [] }
    return (result as? [[String: Any]] ?? []).map { "\($0[kSecAttrAccount as String] ?? "?")@\(($0[kSecAttrAccessGroup as String] as? String) == sharedGroup ? "shared" : "app")" }.sorted()
}
func clean(_ service: String) {
    SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
}

// 1. bb shell's shape, same service: an old item for a server named
// "pairing" in the app's group moves into the shared group; twice.
do {
    let service = "com.gpambrozio.kithost.test.\(UUID().uuidString)"
    defer { clean(service) }
    plant(pairing("pairing"), service: service, group: appGroup)
    let store = KeychainPairingStore(service: service, accessGroup: sharedGroup)
    let first = try? store.migrateSingleAccountItem(service: service)
    check(first == pairing("pairing"), "first run returns the moved pairing")
    check(groups(service: service) == ["pairing@shared"], "first run leaves one item, in the shared group: \(groups(service: service))")
    _ = try? store.migrateSingleAccountItem(service: service)
    check(groups(service: service) == ["pairing@shared"], "second run leaves it there: \(groups(service: service))")
    check((try? store.loadAll().pairings) == [pairing("pairing")], "the store loads it")
}
// 2. An old item for "mini" in the app's group while the shared group
// already holds the store's item for a server named "pairing".
do {
    let service = "com.gpambrozio.kithost.test.\(UUID().uuidString)"
    defer { clean(service) }
    plant(pairing("mini"), service: service, group: appGroup)
    plant(pairing("pairing"), service: service, group: sharedGroup)
    let store = KeychainPairingStore(service: service, accessGroup: sharedGroup)
    _ = try? store.migrateSingleAccountItem(service: service)
    check(groups(service: service) == ["mini@shared", "pairing@shared"], "moving mini deletes only the old item: \(groups(service: service))")
}
print(failures == 0 ? "ALL PASSED" : "\(failures) FAILED")
exit(failures == 0 ? 0 : 1)
