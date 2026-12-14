#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=13.0
config="$HOME/Library/Application Support/Switchboard/signing.sha1"
identity=$(cat "$config") || { echo "Save the Apple signing certificate SHA-1 in $config" >&2; exit 1; }
[[ "$identity" =~ ^[0-9A-F]{40}$ ]] || { echo "Invalid signing fingerprint" >&2; exit 1; }
security find-identity -v -p codesigning | grep -F " $identity " >/dev/null ||
    { echo "Pinned signing identity unavailable. Check Keychain." >&2; exit 1; }
cargo build --locked --release --lib
stage=$(mktemp -d target/release/signing.XXXXXXXX)
app="$stage/Switchboard.app"
mkdir -p "$app/Contents/MacOS"
cp macos/Info.plist "$app/Contents/Info.plist"
xcrun swiftc -O -whole-module-optimization -parse-as-library \
    -target "$(uname -m)-apple-macosx$MACOSX_DEPLOYMENT_TARGET" \
    macos/*.swift target/release/libswitchboard.a \
    -framework AppKit -framework ApplicationServices -framework Security \
    -o "$app/Contents/MacOS/Switchboard"
codesign --force --sign "$identity" "$app"
codesign --verify --strict -R='identifier "org.software-kvm.Switchboard" and anchor apple generic' "$app"
requirement=$(codesign -d -r- "$app" 2>&1 | sed -n 's/^designated => //p')
[[ -n "$requirement" && "$requirement" != *cdhash* ]] || { echo "Unstable signing requirement" >&2; exit 1; }
pin="$(dirname "$config")/signing.requirement"
if [[ -f "$pin" ]]; then
    [[ "$(cat "$pin")" == "$requirement" ]] || { echo "Signing requirement changed. Release stopped." >&2; exit 1; }
else
    (umask 077; set -C; printf '%s\n' "$requirement" > "$pin")
fi
dest=target/release/signed
mkdir -p "$dest"
if [[ -e "$dest/Switchboard.app" ]]; then
    mv "$dest/Switchboard.app" "$stage/previous.app"
fi
mv "$app" "$dest/Switchboard.app"
printf 'Signed release staged at %s/%s/Switchboard.app\n' "$PWD" "$dest"
