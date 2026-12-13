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
func pairing(_ handle: String, credential: String? = nil) -> Pairing {
    try! Pairing(
        serverURL: URL(string: "https://\(handle).getbb.app")!, handle: handle, machineId: "m-\(handle)",
        credential: credential ?? "cred-test-\(handle)"
    )
}
@MainActor func plant(_ p: Pairing, service: String, group: String, account: String = "pairing") {
    let status = SecItemAdd([
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrAccessGroup as String: group,
        kSecUseDataProtectionKeychain as String: true,
        kSecValueData as String: try! JSONEncoder().encode(p),
    ] as CFDictionary, nil)
    check(status == errSecSuccess, "planted \(account) in \(group == appGroup ? "the app's group" : "the shared group") (status \(status))")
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

// 1. bb Icon's shape, in bb shell's group: an item in the store's own
// service and group for a server named "pairing" is already in place; twice.
do {
    let service = "com.gpambrozio.kithost.test.\(UUID().uuidString)"
    defer { clean(service) }
    plant(pairing("pairing"), service: service, group: sharedGroup)
    let store = KeychainPairingStore(service: service, accessGroup: sharedGroup)
    check((try? store.migrateSingleAccountItem(service: service)) == pairing("pairing"), "1: the first run returns the pairing in place")
    check((try? store.migrateSingleAccountItem(service: service)) == pairing("pairing"), "1: so does the second")
    check(groups(service: service) == ["pairing@shared"], "1: it stays, alone: \(groups(service: service))")
}
// 2. bb shell's shape: the spike's item in the store's group, another
// service; the store already holds a server named "pairing".
do {
    let legacy = "com.gpambrozio.kithost.legacy.\(UUID().uuidString)"
    let service = "com.gpambrozio.kithost.test.\(UUID().uuidString)"
    defer { clean(legacy); clean(service) }
    plant(pairing("mini"), service: legacy, group: sharedGroup)
    plant(pairing("pairing"), service: service, group: sharedGroup)
    let store = KeychainPairingStore(service: service, accessGroup: sharedGroup)
    check((try? store.migrateSingleAccountItem(service: legacy)) == pairing("mini"), "2: the spike's pairing moves")
    check(groups(service: service) == ["mini@shared", "pairing@shared"], "2: beside the one there: \(groups(service: service))")
    check(groups(service: legacy) == [], "2: the old item is gone: \(groups(service: legacy))")
    check((try? store.migrateSingleAccountItem(service: legacy)) == nil, "2: a second run finds nothing")
}
// 3. Two groups hold distinct credentials for one handle under the old
// account: a conflict, and both originals stay; nothing is written.
do {
    let legacy = "com.gpambrozio.kithost.legacy.\(UUID().uuidString)"
    let service = "com.gpambrozio.kithost.test.\(UUID().uuidString)"
    defer { clean(legacy); clean(service) }
    plant(pairing("mini", credential: "cred-test-app"), service: legacy, group: appGroup)
    plant(pairing("mini", credential: "cred-test-shared"), service: legacy, group: sharedGroup)
    let store = KeychainPairingStore(service: service, accessGroup: sharedGroup)
    var conflict = false
    do { _ = try store.migrateSingleAccountItem(service: legacy) } catch is KeychainMigrationConflict { conflict = true } catch {}
    check(conflict, "3: two groups for one account are a conflict")
    check(groups(service: legacy) == ["pairing@app", "pairing@shared"], "3: both originals stay: \(groups(service: legacy))")
    check(groups(service: service) == [], "3: nothing is written: \(groups(service: service))")
}
// 4. A store with no group (it writes to the app's own, the default) and an
// old item in the shared group: a conflict; the item stays where it is, and
// nothing is returned as if it had moved.
do {
    let service = "com.gpambrozio.kithost.test.\(UUID().uuidString)"
    defer { clean(service) }
    plant(pairing("mini"), service: service, group: sharedGroup)
    let store = KeychainPairingStore(service: service)
    var conflict = false
    var returned: Pairing?
    do { returned = try store.migrateSingleAccountItem(service: service) } catch is KeychainMigrationConflict { conflict = true } catch {}
    check(conflict && returned == nil, "4: an item outside the store's group is a conflict")
    check(groups(service: service) == ["pairing@shared"], "4: it stays where it was: \(groups(service: service))")
}
print(failures == 0 ? "ALL PASSED" : "\(failures) FAILED")
exit(failures == 0 ? 0 : 1)
