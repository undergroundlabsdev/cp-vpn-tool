"""The single-file build, cp-vpn.pyz, made by make_pyz.py."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from cp_vpn import __version__

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"


class PyzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pyz = Path(cls.tmp.name) / "out" / "cp-vpn.pyz"
        cls.built = subprocess.run([sys.executable, str(ROOT / "make_pyz.py"), str(cls.pyz)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   universal_newlines=True, timeout=60)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_pyz(self, *args):
        """Run the build with python3 -I, from a directory without the package."""
        with tempfile.TemporaryDirectory() as elsewhere:
            return subprocess.run([sys.executable, "-I", str(self.pyz), *args], cwd=elsewhere,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  stdin=subprocess.DEVNULL, universal_newlines=True, timeout=60)

    def test_build_reports_path_and_size(self):
        self.assertEqual(self.built.returncode, 0, self.built.stderr)
        self.assertIn(str(self.pyz), self.built.stdout)
        self.assertRegex(self.built.stdout, r"\d+ bytes")

    def test_builds_and_runs(self):
        p = self.run_pyz("--from-file", str(FIX / "lab_one_up.txt"), "--brief")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Peers up: 1/1", p.stdout)

    def test_exit_status_passes_through(self):
        p = self.run_pyz("diagnose", "no-such-peer", "--from-file", str(FIX / "diag" / "baseline.txt"))
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        p = self.run_pyz("diagnose", "10.50.101.101", "--from-file", str(FIX / "diag" / "peer-down.txt"))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_version(self):
        p = self.run_pyz("--version")
        self.assertEqual(p.returncode, 0)
        self.assertIn(__version__, p.stdout)

    def test_tui_is_inside(self):
        p = self.run_pyz("tui", "--help")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("each press adds 15 s", p.stdout)
        p = self.run_pyz("tui", "10.0.0.1", "-u", "admin")  # no terminal here
        self.assertEqual(p.returncode, 2)
        self.assertIn("tui needs a terminal", p.stderr)

    def test_runs_as_a_program(self):
        self.assertTrue(self.pyz.read_bytes().startswith(b"#!/usr/bin/env python3\n"))

    def test_no_tests_or_caches_inside(self):
        with zipfile.ZipFile(str(self.pyz)) as z:
            names = z.namelist()
        self.assertIn("__main__.py", names)
        self.assertIn("cp_vpn/cli.py", names)
        for name in names:
            self.assertTrue(name in ("__main__.py", "LICENSE") or name.startswith("cp_vpn/"), name)
            self.assertNotIn("__pycache__", name)
            self.assertFalse(name.endswith(".pyc"), name)

    def test_license(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007", text)
        with zipfile.ZipFile(str(self.pyz)) as z:
            self.assertEqual(z.read("LICENSE").decode("utf-8"), text)
        self.assertIn("GNU GPL, version 3 only", self.run_pyz("--help").stdout)
        for f in [ROOT / "make_pyz.py", *(ROOT / "cp_vpn").glob("*.py")]:
            head = f.read_text(encoding="utf-8")[:200]
            self.assertIn("# SPDX-License-Identifier: GPL-3.0-only\n", head, f.name)
            self.assertIn("# Copyright (C) 2026 alienbaby\n", head, f.name)

    def test_default_output(self):
        with tempfile.TemporaryDirectory() as d:
            # A copy of the build script and package, so that dist/ is made there.
            for f in ("make_pyz.py", "LICENSE"):
                (Path(d) / f).write_bytes((ROOT / f).read_bytes())
            (Path(d) / "cp_vpn").mkdir()
            for f in (ROOT / "cp_vpn").glob("*.py"):
                (Path(d) / "cp_vpn" / f.name).write_bytes(f.read_bytes())
            p = subprocess.run([sys.executable, "make_pyz.py"], cwd=d, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue((Path(d) / "dist" / "cp-vpn.pyz").is_file())


if __name__ == "__main__":
    unittest.main()
