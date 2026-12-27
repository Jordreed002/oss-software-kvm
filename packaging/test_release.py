import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import release


class ReleaseBundle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        (self.root / "Cargo.toml").write_text('[package]\nversion = "1.2.3"\n')
        self.notes = self.root / "packaging/notes/1.2.3.md"
        self.notes.parent.mkdir(parents=True)
        self.notes.write_text("Changes in this build.")
        self.version, self.channel, notes = release.release_info(self.root, "refs/tags/v1.2.3")
        self.args = (self.version, self.channel, "a" * 40, notes)
        self.files = release.packages(self.version)
        for name in self.files:
            (self.bundle / name).write_bytes(name.encode())

    def test_cargo_version_and_ref_gate(self):
        self.assertEqual((self.version, self.channel), ("1.2.3", "stable"))
        self.assertEqual(release.release_info(self.root, "refs/heads/main")[1], "preview")
        for ref in ("refs/heads/topic", "refs/tags/v1.2.4", "refs/tags/v1.2.3-beta"):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                release.release_info(self.root, ref)
        self.notes.write_text(" ")
        with self.assertRaises(ValueError):
            release.release_info(self.root, "refs/heads/main")
        self.notes.unlink()
        with self.assertRaises(FileNotFoundError):
            release.release_info(self.root, "refs/heads/main")

    def test_no_partial_stale_or_empty_payloads(self):
        extra = self.bundle / "old.exe"
        extra.write_bytes(b"stale")
        with self.assertRaises(ValueError):
            release.assemble(self.bundle, *self.args)
        extra.unlink()
        package = self.bundle / self.files[0]
        package.write_bytes(b"")
        with self.assertRaises(ValueError):
            release.assemble(self.bundle, *self.args)
        package.unlink()
        with self.assertRaises(ValueError):
            release.assemble(self.bundle, *self.args)
        self.assertFalse((self.bundle / release.MANIFEST).exists())

    def test_invalid_installer_versions_are_rejected(self):
        for version in ("1.2.3-preview", "01.2.3", "1.2.65536", "1.2.3+build"):
            (self.root / "Cargo.toml").write_text(f'[package]\nversion = "{version}"\n')
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.release_info(self.root, "refs/heads/main")

    def test_hashes_cover_all_packages_notes_and_checksums(self):
        release.assemble(self.bundle, *self.args)
        manifest = json.loads((self.bundle / release.MANIFEST).read_bytes())
        self.assertEqual(manifest["commit"], "a" * 40)
        self.assertEqual(manifest["version"], "1.2.3")
        self.assertEqual(manifest["channel"], "stable")
        self.assertEqual(set(manifest["sha256"]), {*self.files, release.NOTES, release.SUMS})
        for name, digest in manifest["sha256"].items():
            self.assertEqual(digest, hashlib.sha256((self.bundle / name).read_bytes()).hexdigest())
        with self.assertRaises(ValueError):
            release.assemble(self.bundle, *self.args)

    def test_recheck_after_signature_verification(self):
        release.assemble(self.bundle, *self.args)
        (self.bundle / release.SIGNATURE).write_bytes(b"fixture")
        # Simulate only the external verification step. No signing key in CI.
        with patch("release.check_signature") as check:
            release.verify(self.bundle, "test.pub", *self.args)
            check.assert_called_once_with(self.bundle, "test.pub")
            for name in [*self.files, release.NOTES, release.SUMS, release.MANIFEST]:
                path = self.bundle / name
                original = path.read_bytes()
                path.write_bytes(original + b"changed")
                with self.subTest(name=name), self.assertRaises(ValueError):
                    release.verify(self.bundle, "test.pub", *self.args)
                path.write_bytes(original)

    @unittest.skipUnless(shutil.which("openssl"), "Requires OpenSSL 3")
    def test_real_verifier_accepts_known_signature_and_rejects_modified_bytes(self):
        if subprocess.check_output(["openssl", "version"]).startswith(b"OpenSSL 1."):
            self.skipTest("OpenSSL 1.x lacks pkeyutl -rawin")
        # RFC 8032 section 7.1, test 2. Only public test data is needed.
        (self.bundle / release.MANIFEST).write_bytes(b"r")
        (self.bundle / release.SIGNATURE).write_bytes(bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ))
        key = self.root / "fixture.pub"
        key.write_text("-----BEGIN PUBLIC KEY-----\n"
                       "MCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=\n"
                       "-----END PUBLIC KEY-----\n")
        release.check_signature(self.bundle, key)
        (self.bundle / release.MANIFEST).write_bytes(b"z")
        with self.assertRaises(subprocess.CalledProcessError):
            release.check_signature(self.bundle, key)


if __name__ == "__main__":
    unittest.main()
