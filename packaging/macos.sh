#!/bin/bash
# Run only in the protected signing job, after both architectures were built.
set +x
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
version=${1:?Expected the Cargo version}
: "${APPLE_TEAM_ID:?Missing team ID}" "${APPLE_API_KEY_ID:?Missing API key ID}"
: "${APPLE_API_ISSUER_ID:?Missing issuer ID}" "${APPLE_API_KEY_P8_BASE64:?Missing API key}"
: "${APPLE_SIGNING_P12_BASE64:?Missing identities}" "${APPLE_SIGNING_P12_PASSWORD:?Missing password}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "${GITHUB_RUN_NUMBER:?}" =~ ^[1-9][0-9]*$ ]]
[[ "$APPLE_TEAM_ID" =~ ^[A-Z0-9]{10}$ && "$APPLE_API_KEY_ID" =~ ^[A-Z0-9]{10}$ ]]
[[ "$APPLE_API_ISSUER_ID" =~ ^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$ ]]

work=$(mktemp -d "${RUNNER_TEMP:?}/switchboard.XXXXXXXX")
keychain="$work/signing.keychain-db"
cleanup() {
    security delete-keychain "$keychain" >/dev/null 2>&1 || true
    rm -rf -- "$work"
}
trap cleanup EXIT

app="$work/root/Switchboard.app"
mkdir -p "$app/Contents/MacOS" target/packages
install -m 0755 target/unsigned/Switchboard "$app/Contents/MacOS/Switchboard"
lipo "$app/Contents/MacOS/Switchboard" -verify_arch arm64 x86_64
plist="$app/Contents/Info.plist"
install -m 0644 macos/Info.plist "$plist"
plutil -replace CFBundleShortVersionString -string "$version" "$plist"
plutil -replace CFBundleVersion -string "$GITHUB_RUN_NUMBER" "$plist"
plutil -lint "$plist"

umask 077
printf '%s' "$APPLE_SIGNING_P12_BASE64" | base64 -D > "$work/identities.p12"
printf '%s' "$APPLE_API_KEY_P8_BASE64" | base64 -D > "$work/key.p8"
unset APPLE_SIGNING_P12_BASE64 APPLE_API_KEY_P8_BASE64
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$work/identities.p12" -k "$keychain" -P "$APPLE_SIGNING_P12_PASSWORD" \
    -T /usr/bin/codesign -T /usr/bin/pkgbuild >/dev/null
unset APPLE_SIGNING_P12_PASSWORD
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
unset password

# Require exactly one current Developer ID identity of each kind for this team.
identity() {
    local name
    name=$(security find-identity -v -p basic "$keychain" |
        awk -F '"' -v prefix="Developer ID $1: " 'index($2, prefix) == 1 { print $2 }')
    if [[ "$name" != *" ($APPLE_TEAM_ID)" || "$name" == *$'\n'* ]]; then
        echo "Expected one valid Developer ID $1 identity for the configured team" >&2
        return 1
    fi
    printf '%s' "$name"
}
app_id=$(identity Application)
installer_id=$(identity Installer)
umask 022
codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$app_id" "$app"
requirement='identifier "org.software-kvm.Switchboard" and anchor apple generic'
requirement+=" and certificate leaf[subject.OU] = \"$APPLE_TEAM_ID\""
requirement+=' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
codesign --verify --strict -R="$requirement" "$app"

# Never relocate the package over a developer's ~/Applications copy.
pkg="target/packages/Switchboard-$version-macos-universal.pkg"
pkgbuild --analyze --root "$work/root" "$work/components.plist"
/usr/libexec/PlistBuddy -c 'Set :0:BundleIsRelocatable false' "$work/components.plist"
pkgbuild --root "$work/root" --component-plist "$work/components.plist" \
    --identifier org.software-kvm.Switchboard --version "$version" --install-location /Applications \
    --keychain "$keychain" --sign "$installer_id" --timestamp "$pkg"
signature=$(pkgutil --check-signature "$pkg")
[[ "$signature" == *"$installer_id"* ]]

xcrun notarytool submit "$pkg" --key "$work/key.p8" --key-id "$APPLE_API_KEY_ID" \
    --issuer "$APPLE_API_ISSUER_ID" --wait --timeout 30m --output-format plist > "$work/result.plist"
if [[ "$(plutil -extract status raw -o - "$work/result.plist")" != Accepted ]]; then
    echo "Apple did not accept the installer" >&2
    exit 1
fi
xcrun stapler staple "$pkg"
xcrun stapler validate "$pkg"
spctl --assess --type install "$pkg"
