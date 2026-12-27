#!/bin/sh
# Package the output of linux/build.sh. All staging is unprivileged.
set -eu
umask 022
cd "$(dirname "$0")/.."
version=${1:?Expected the Cargo version}
case "$version" in *[!0-9.]*) echo 'Invalid package version' >&2; exit 1;; esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
[ "$(dpkg --print-architecture)" = amd64 ] || { echo "Expected an amd64 build host" >&2; exit 1; }

stage=target/linux/release/stage
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root="$work/debian/switchboard"
mkdir -p "$root/DEBIAN" target/payload
install -Dm755 "$stage/switchboard" "$root/usr/bin/switchboard"
install -Dm644 "$stage/switchboard.desktop" "$root/usr/share/applications/switchboard.desktop"
docs="$root/usr/share/doc/switchboard"
install -Dm644 "$stage/README.md" "$docs/README.md"
install -Dm644 "$stage/60-switchboard.rules" "$docs/examples/60-switchboard.rules"

# Resolve the binary's actual ABI requirements. The UI also dlopens libraries
# that are invisible to dpkg-shlibdeps.
printf 'Source: switchboard\n\nPackage: switchboard\nArchitecture: amd64\n' > "$work/debian/control"
deps=$(cd "$work" && dpkg-shlibdeps -O debian/switchboard/usr/bin/switchboard)
case "$deps" in shlibs:Depends=?*) deps=${deps#shlibs:Depends=};; *) exit 1;; esac
cat > "$root/DEBIAN/control" <<EOF
Package: switchboard
Version: $version
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Switchboard contributors
Homepage: https://github.com/Jordreed002/oss-software-kvm
Depends: $deps, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libx11-6, libxcursor1, libxi6, libxrandr2, libegl1, libgl1
Description: Share a keyboard and mouse over a private LAN
 See /usr/share/doc/switchboard/README.md for input device permissions
 and limitations on Wayland.
EOF
package="target/payload/switchboard_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$package"
dpkg-deb --info "$package"
dpkg-deb --contents "$package"
