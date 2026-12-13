#!/bin/sh
# Builds main.swift together with the kit's sources into a throwaway iOS app
# that has two Keychain access groups, runs it on a simulator created for the
# run, and deletes that simulator. Exits non-zero when a check fails.
#
#   HostedChecks/KeychainMigration/run.sh
#
# Needs Xcode with an iOS simulator runtime. It touches no other simulator.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
udid=""
cleanup() {
    if [ -n "$udid" ]; then
        xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
        xcrun simctl delete "$udid" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

app="$work/kithost.app"
mkdir -p "$app"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.gpambrozio.kithost</string>
<key>CFBundleExecutable</key><string>kithost</string>
<key>CFBundleName</key><string>kithost</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>MinimumOSVersion</key><string>17.0</string>
<key>LSRequiresIPhoneOS</key><true/>
<key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
</dict></plist>
PLIST

sdk=$(xcrun --sdk iphonesimulator --show-sdk-path)
# The entitlements go in the __entitlements section, as Xcode puts them for a
# simulator build; the simulator refuses to spawn an ad-hoc signature that
# carries them itself.
# The kit's sources go through xargs -0, so a path with spaces stays one
# argument; they come last, after every option.
find "$root/Sources/BBConnectKit" -name '*.swift' -print0 | xargs -0 \
    xcrun --sdk iphonesimulator swiftc -sdk "$sdk" -target arm64-apple-ios17.0-simulator -swift-version 6 \
    -module-name kithost -o "$app/kithost" \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$here/entitlements.plist" \
    "$here/main.swift"
codesign -f -s - "$app" >/dev/null

runtime=$(xcrun simctl list runtimes iOS | grep -oE 'com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9]+(-[0-9]+)?$' | tail -1)
devicetype=$(xcrun simctl list devicetypes iPhone | grep -oE 'com\.apple\.CoreSimulator\.SimDeviceType\.iPhone-[^)]+' | head -1)
udid=$(xcrun simctl create bbconnectkit-hosted-check "$devicetype" "$runtime")
xcrun simctl boot "$udid"
xcrun simctl bootstatus "$udid" -b >/dev/null
xcrun simctl install "$udid" "$app"
container=$(xcrun simctl get_app_container "$udid" com.gpambrozio.kithost)
xcrun simctl spawn "$udid" "$container/kithost"
