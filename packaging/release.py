"""Collect and verify a Switchboard artifact bundle. Python 3.11+, OpenSSL 3."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[1]
NOTES = "RELEASE-NOTES.md"
SUMS = "SHA256SUMS"
MANIFEST = "manifest.json"
SIGNATURE = MANIFEST + ".sig"


def release_info(root, ref):
    with (root / "Cargo.toml").open("rb") as cargo:
        version = tomllib.load(cargo)["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or any(
        int(part) > 65535 or str(int(part)) != part for part in version.split(".")
    ):
        raise ValueError("Expected a numeric major.minor.patch version suitable for installers")
    if ref == f"refs/tags/v{version}":
        channel = "stable"
    elif ref == "refs/heads/main":
        channel = "preview"
    else:
        raise ValueError(f"Build main for a preview or tag v{version} for a stable release")
    notes = (root / "packaging" / "notes" / f"{version}.md").read_text("utf-8").strip()
    if not notes:
        raise ValueError("Write release notes for this version before packaging")
    return version, channel, f"# Switchboard {version} ({channel})\n\n{notes}\n".encode()


def packages(version):
    return [
        f"Switchboard-{version}-windows-x64.exe",
        f"Switchboard-{version}-macos-universal.pkg",
        f"switchboard_{version}_amd64.deb",
    ]


def check_files(directory, expected):
    entries = list(directory.iterdir())
    if {path.name for path in entries} != set(expected):
        raise ValueError("Bundle must contain exactly: " + ", ".join(expected))
    for path in entries:
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"Expected a nonempty regular file: {path.name}")


def metadata(directory, version, channel, commit, notes):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected a full source commit SHA")
    hashes = {}
    for name in packages(version):
        with (directory / name).open("rb") as package:
            hashes[name] = hashlib.file_digest(package, "sha256").hexdigest()
    hashes[NOTES] = hashlib.sha256(notes).hexdigest()
    sums = "".join(f"{digest}  {name}\n" for name, digest in hashes.items()).encode()
    hashes[SUMS] = hashlib.sha256(sums).hexdigest()
    manifest = {
        "schema": 1,
        "application": "switchboard",
        "version": version,
        "channel": channel,
        "commit": commit,
        "sha256": hashes,
    }
    return {NOTES: notes, SUMS: sums, MANIFEST: (json.dumps(manifest, indent=2) + "\n").encode()}


def assemble(directory, version, channel, commit, notes):
    check_files(directory, packages(version))
    for name, data in metadata(directory, version, channel, commit, notes).items():
        (directory / name).write_bytes(data)


def check_signature(directory, key):
    public = subprocess.check_output(
        ["openssl", "pkey", "-pubin", "-in", key, "-noout", "-text_pub"]
    )
    if not public.startswith(b"ED25519 Public-Key:"):
        raise ValueError("Pin an Ed25519 public key")
    subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key, "-rawin",
         "-in", directory / MANIFEST, "-sigfile", directory / SIGNATURE],
        check=True, capture_output=True,
    )


def verify(directory, key, version, channel, commit, notes):
    check_files(directory, [*packages(version), NOTES, SUMS, MANIFEST, SIGNATURE])
    check_signature(directory, key)
    # Recreate the inventory from the trusted checkout and the actual package
    # bytes. Never follow filenames or adopt a version from the downloaded JSON.
    for name, data in metadata(directory, version, channel, commit, notes).items():
        if (directory / name).read_bytes() != data:
            raise ValueError(f"{name} does not match this release")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("info")
    commands.add_parser("manifest").add_argument("directory", type=Path)
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("directory", type=Path)
    verify_parser.add_argument("public_key", type=Path)
    args = parser.parse_args()
    version, channel, notes = release_info(ROOT, os.environ["GITHUB_REF"])
    if args.command == "info":
        print(f"version={version}\nchannel={channel}")
    elif args.command == "manifest":
        assemble(args.directory, version, channel, os.environ["GITHUB_SHA"], notes)
    else:
        verify(args.directory, args.public_key, version, channel, os.environ["GITHUB_SHA"], notes)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Release check failed: {error}") from None
