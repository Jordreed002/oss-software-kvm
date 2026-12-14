#!/bin/sh
# Release build for Linux. Output: target/linux/release/stage/
#   switchboard                 the binary
#   switchboard.desktop         launcher entry
#   60-switchboard.rules        udev rule for /dev/uinput (install once, see README.md)
# No signing on Linux.
set -eu
cd "$(dirname "$0")/.."

cargo build --release --locked --bin switchboard --target-dir target/linux

stage=target/linux/release/stage
rm -rf "$stage"
mkdir -p "$stage"
install -m 0755 target/linux/release/switchboard "$stage/switchboard"
install -m 0644 linux/switchboard.desktop "$stage/switchboard.desktop"
install -m 0644 linux/60-switchboard.rules "$stage/60-switchboard.rules"
install -m 0644 linux/README.md "$stage/README.md"
echo "Staged $stage"
