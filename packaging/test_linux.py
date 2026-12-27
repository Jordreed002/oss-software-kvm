"""Build and inspect a Debian package without installing or running it."""

from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux amd64")
class DebianPackage(unittest.TestCase):
    def test_file_list_and_permissions(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            stage = root / "target/linux/release/stage"
            stage.mkdir(parents=True)
            (root / "packaging").mkdir()
            shutil.copy(source / "packaging/linux.sh", root / "packaging")
            shutil.copy("/usr/bin/true", stage / "switchboard")
            for name in ("switchboard.desktop", "60-switchboard.rules", "README.md"):
                shutil.copy(source / "linux" / name, stage)
            subprocess.run(["sh", "packaging/linux.sh", "1.2.3"], cwd=root, check=True)
            package = root / "target/payload/switchboard_1.2.3_amd64.deb"
            files = root / "unpacked"
            subprocess.run(["dpkg-deb", "--raw-extract", package, files], check=True)
            self.assertEqual(
                {p.relative_to(files).as_posix() for p in files.rglob("*") if p.is_file()},
                {
                    "DEBIAN/control",
                    "usr/bin/switchboard",
                    "usr/share/applications/switchboard.desktop",
                    "usr/share/doc/switchboard/README.md",
                    "usr/share/doc/switchboard/examples/60-switchboard.rules",
                },
            )
            control = (files / "DEBIAN/control").read_text()
            self.assertIn("Version: 1.2.3\n", control)
            self.assertIn("Architecture: amd64\n", control)
            self.assertIn("libc6 (>= ", control)
            binary = files / "usr/bin/switchboard"
            self.assertEqual(binary.read_bytes(), (stage / "switchboard").read_bytes())
            self.assertEqual(binary.stat().st_mode & 0o7777, 0o755)


if __name__ == "__main__":
    unittest.main()
