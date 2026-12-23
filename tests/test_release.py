# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""make_release.py, and that a build depends on nothing but the source."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from cp_vpn import __version__

ROOT = Path(__file__).resolve().parent.parent
TAG = f"v{__version__}"


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.src = self.copy("src")

    def copy(self, name):
        src = self.dir / name
        (src / "cp_vpn").mkdir(parents=True)
        for f in ("make_pyz.py", "make_release.py", "pyproject.toml", "LICENSE"):
            shutil.copy(str(ROOT / f), str(src / f))
        for f in (ROOT / "cp_vpn").glob("*.py"):
            shutil.copy(str(f), str(src / "cp_vpn" / f.name))
        return src

    def release(self, tag=TAG, out="out", src=None, umask=0o022):
        p = subprocess.run([sys.executable, str((src or self.src) / "make_release.py"), tag, str(self.dir / out)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60,
                           cwd=str(self.dir), preexec_fn=lambda: os.umask(umask))
        self.assertNotIn("Traceback", p.stderr)
        return p.returncode, p.stdout, p.stderr

    def change(self, name, old, new):
        f = self.src / name
        text = f.read_text(encoding="utf-8")
        self.assertIn(old, text)
        f.write_text(text.replace(old, new), encoding="utf-8")

    def test_the_files(self):
        code, out, err = self.release()
        self.assertEqual((code, err), (0, ""))
        folder = self.dir / "out"
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["SHA256SUMS", "cp-vpn.pyz", "latest.json"])
        self.assertEqual(len(out.splitlines()), 3)
        data = (folder / "cp-vpn.pyz").read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual((folder / "SHA256SUMS").read_text(), f"{digest}  cp-vpn.pyz\n")
        self.assertEqual(json.loads((folder / "latest.json").read_text()), {
            "format": 1, "version": __version__, "sha256": digest, "size": len(data), "min_python": "3.7"})

    def test_same_source_gives_the_same_bytes(self):
        self.release(out="one")
        other = self.copy("elsewhere")
        for f in other.rglob("*"):  # other times and modes, and things that are not source
            os.utime(str(f), (time.time() - 10 ** 7,) * 2)
        (other / "LICENSE").chmod(0o600)
        (other / "cp_vpn" / "cli.py.orig").write_text("x")
        (other / "cp_vpn" / "__pycache__").mkdir()
        self.assertEqual(self.release(out="two", src=other, umask=0o077)[0], 0)
        one, two = self.dir / "one" / "cp-vpn.pyz", self.dir / "two" / "cp-vpn.pyz"
        self.assertEqual(one.read_bytes(), two.read_bytes())
        self.assertEqual(one.stat().st_mode, two.stat().st_mode)

    def test_versions_must_agree(self):
        for tag in ("v9.9.9", __version__, "", "vv" + __version__, TAG + "-rc1"):
            code, _, err = self.release(tag)
            self.assertEqual(code, 2, tag)
            self.assertIn("must agree", err)
        self.change("pyproject.toml", f'version = "{__version__}"', 'version = "9.9.9"')
        code, _, err = self.release()
        self.assertEqual(code, 2)
        self.assertIn("pyproject.toml has 9.9.9", err)
        self.assertFalse((self.dir / "out").exists())

    def test_a_build_that_does_not_run_is_refused(self):
        self.change("make_pyz.py", "from cp_vpn.cli import main", "from cp_vpn.nothing import main")
        code, _, err = self.release()
        self.assertEqual(code, 2)
        self.assertIn("does not run", err)

    def test_only_into_an_empty_directory(self):
        (self.dir / "out").mkdir()
        (self.dir / "out" / "x").write_text("x")
        code, _, err = self.release()
        self.assertEqual(code, 2)
        self.assertIn("not empty", err)


if __name__ == "__main__":
    unittest.main()
