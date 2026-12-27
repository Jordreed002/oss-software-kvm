# Switchboard release packages

The [release workflow](../.github/workflows/release.yml) prepares a bundle
for review. It cannot publish a GitHub release. A maintainer still has to
configure signing, test the installers and distribute the verified files.
There is no embedded release key or automatic package updater.

## Choose a package

| Platform | File for version `X.Y.Z` | Destination |
| --- | --- | --- |
| Windows x64 | `Switchboard-X.Y.Z-windows-x64.exe` | `%LOCALAPPDATA%\Switchboard\app` and a Start menu shortcut |
| macOS 13+ on Apple silicon or Intel | `Switchboard-X.Y.Z-macos-universal.pkg` | `/Applications/Switchboard.app` |
| Debian-based Linux on amd64 | `switchboard_X.Y.Z_amd64.deb` | `/usr/bin/switchboard`, desktop launcher and setup guide |

The Linux build uses Ubuntu 24.04. Check that your package manager can
satisfy the generated library requirements. See the [Linux guide](../linux/README.md)
for Wayland limitations and input permissions. Installing the package leaves
device access unchanged. Granting access to the input group lets that user
read other people's keystrokes.

## Verify before installing

1. Get the maintainer's Ed25519 public key through a trusted, independent
   channel and save it as `release.pub` outside the download folder. Stop if
   you cannot authenticate that key. A key supplied only alongside a download
   could have been replaced with it.
2. Download the package, `manifest.json`, `manifest.json.sig` and
   `RELEASE-NOTES.md`. From the download folder, verify the exact manifest
   bytes with OpenSSL 3. Keep the detached signature in binary form.

   ```sh
   openssl pkeyutl -verify -rawin -pubin -inkey ../release.pub -in manifest.json -sigfile manifest.json.sig
   ```

3. Continue only on success. Check the signed application name `switchboard`,
   version, channel and commit against the release you intended to install.
   Preview and stable packages can have the same filename. Keep their
   downloads in separate folders.
   A valid signature on an older release does not establish that it is current.
   Match the SHA-256 of your package and the notes against the corresponding
   filenames under `sha256` in the signed manifest. Use the actual filenames
   in place of `FILE` below.

   | Platform | Digest command | Additional installer check |
   | --- | --- | --- |
   | Windows PowerShell | `Get-FileHash -Algorithm SHA256 .\FILE` | `Get-AuthenticodeSignature .\FILE` must show `Valid` and the expected publisher |
   | macOS | `shasum -a 256 FILE` | `pkgutil --check-signature FILE` must show the expected Developer ID Installer |
   | Linux | `sha256sum FILE` | The signed manifest authenticates the local Debian package |

   With the entire bundle, first match the hash of `SHA256SUMS` to the signed
   manifest. Then `sha256sum -c SHA256SUMS` checks all three packages and the
   notes. Stop on any discrepancy.

## Install, upgrade or roll back

Finish any handoff and quit every copy on both computers. Keep the last
verified installers and a private backup of each computer's own settings
before upgrading. Settings include trusted peer credentials. Never transfer
one computer's settings folder to the other.

If moving from the [source updater](updater.md), disable it first with
`powershell.exe -File update.ps1 -Uninstall` or `bash macos/update.sh --uninstall`
from the existing checkout. Resolve any interrupted update before switching.
Windows uses the same application path. On macOS, disable start at login,
move the old `~/Applications/Switchboard.app` aside and re-enable login from
the new copy if desired. Otherwise the old copy may still start.

Run the verified installer or open the local Debian package with your package
manager. Check macOS Accessibility access and Linux input permissions. Install
the same version on both computers and check pairing, a handoff and Esc in
both directions. The packages do not opt you into source updates.

For a rollback, quit both copies and return both computers to the previous
verified version. If an installer refuses a downgrade, remove the application
first, preserving the settings and your backup. Restore the matching local
settings backup only if required. Recheck startup, permissions and handoff.
Package rollback is manual. The recovery logic in the source updater applies
only to its own builds.

## Prepare a release

1. Review the source, lockfile, scripts and workflow at the intended commit.
   Use a numeric `major.minor.patch` in `Cargo.toml` and matching `Cargo.lock`.
   Write user-facing changes, compatibility notes and upgrade steps in
   `packaging/notes/X.Y.Z.md`. Missing or empty notes stop the build.
2. Run **Release artifacts** manually on `main` for a **preview**. A matching
   `vX.Y.Z` tag selects **stable**, on tag push or manual dispatch. Other refs
   and version mismatches fail. The [CI workflow](../.github/workflows/ci.yml)
   runs locked Rust tests and strict Clippy on all three hosted systems,
   plus disposable updater and packaging checks. Only successful checks
   proceed to the release builds.
3. Approve the protected signing jobs only for a reviewed commit. Use the
   final **Switchboard-X.Y.Z-channel** artifact. The short-lived
   `unsigned-*` and `package-*` artifacts are intermediate build outputs.
   The final bundle includes the three installers, versioned notes,
   checksums, a manifest and its detached Ed25519 signature.
4. Verify the bundle and test clean install, upgrade, login, permissions,
   handoff, disconnect and rollback on disposable native machines. Record
   Windows ↔ macOS and Linux pairing results, including a staggered upgrade.
   If approved for publication, use `RELEASE-NOTES.md` as the release text
   and distribute the unchanged files together. Never promote a preview by
   renaming it.

## Signing prerequisites for maintainers

Restrict `main` and release tags to trusted changes. Limit each named GitHub
environment to those refs and require review before exposing signing access.
Keep the Windows runner group restricted to the reviewed release workflow.
Pull requests should only use hosted runners. All jobs use read-only repository
contents permissions and checkouts discard Git credentials.

* **switchboard-windows** uses a dedicated, disposable Windows x64 runner
  with the additional label `switchboard-signing`. Provide PowerShell 7, Git,
  Windows SDK `signtool.exe` and Inno Setup 6.3+ `ISCC.exe` on PATH. Configure
  a trusted code-signing certificate in `Cert:\CurrentUser\My` for the runner
  account, with noninteractive access to the signing provider. Set the
  repository variable `WINDOWS_SIGNING_THUMBPRINT` to its 40 hex digits.
  Signing uses SHA-256 and DigiCert's RFC 3161 timestamp service. The
  uninstaller is signed before embedding. The app and installer must verify
  with the pinned identity and a timestamp.
* **switchboard-macos** needs environment variables `APPLE_TEAM_ID`,
  `APPLE_API_KEY_ID` and `APPLE_API_ISSUER_ID`. Set environment secrets
  `APPLE_SIGNING_P12_BASE64` (one password-protected export containing the
  team's Developer ID Application and Developer ID Installer identities),
  `APPLE_SIGNING_P12_PASSWORD` and `APPLE_API_KEY_P8_BASE64` (App Store Connect
  team API key with notarization access). The job uses a temporary keychain,
  hardened runtime, a signed package and Apple's notary service. It requires
  acceptance, a validated stapled ticket and a successful Gatekeeper assessment.
* **switchboard-manifest** needs an Ed25519 PKCS#8 PEM as environment secret
  `RELEASE_ED25519_PRIVATE_KEY` and the independently pinned public PEM as
  environment variable `RELEASE_ED25519_PUBLIC_KEY`. Store multiline PEMs with
  real line breaks. The OpenSSL step reads the unencrypted private PEM from a
  pipe. Publish the public key through a separate trusted channel before
  distributing packages. Review key changes independently of release files.

## Local checks without signing

Run `python3 -B -m unittest discover -s packaging -v` with Python 3.11+,
OpenSSL 3 and, on Linux amd64, `dpkg-dev`. The tests verify a public test
signature, detect modified files and unpack a stand-in executable under a
temporary directory. They do not install packages or require private keys.
For a local Debian build on amd64, run `sh linux/build.sh` followed by
`sh packaging/linux.sh X.Y.Z` using the Cargo version. The unsigned local
output is in `target/payload/`.
