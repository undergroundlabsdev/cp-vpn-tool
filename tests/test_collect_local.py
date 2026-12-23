# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Running the collection scripts on the gateway itself, without SSH."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cp_vpn import collect
from cp_vpn.collect import (MARKER, REMOTE_SCRIPT, CollectError, Target, command, describe,
                            fetch_diag, fetch_raw, on_gateway)
from tests.test_collect_diag import START, STOP, GatewayCase

ROOT = Path(__file__).resolve().parent.parent
LOCAL = Target("", "", local=True)


def done(stdout="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr="")


class OnGatewayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.release = Path(tmp.name) / "cp-release"
        self.release.write_text("Check Point Gaia R82.20\n")

    def ask(self, run):
        return on_gateway(self.release, run=run, timeout=3)

    def test_gateway(self):
        self.assertTrue(self.ask(mock.Mock(return_value=done("1\n"))))

    def test_management_only(self):
        self.assertFalse(self.ask(mock.Mock(return_value=done("0\n"))))

    def test_unexpected_output(self):
        for out in ("", "11\n", "1 2\n", "cpprod_util: command not found\n", "Failed to open\n1\n"):
            with self.subTest(out):
                self.assertFalse(self.ask(mock.Mock(return_value=done(out))))

    def test_no_release_file(self):
        run = mock.Mock(return_value=done("1\n"))
        self.release.unlink()
        self.assertFalse(self.ask(run))
        run.assert_not_called()

    def test_cpprod_util_missing(self):
        self.assertFalse(self.ask(mock.Mock(side_effect=FileNotFoundError("bash"))))

    def test_cpprod_util_hangs(self):
        self.assertFalse(self.ask(mock.Mock(side_effect=subprocess.TimeoutExpired("bash", 3))))

    def test_not_allowed(self):
        self.assertFalse(self.ask(mock.Mock(side_effect=PermissionError("bash"))))

    def test_asks_through_the_cp_profile(self):
        run = mock.Mock(return_value=done("1\n"))
        self.ask(run)
        argv = run.call_args[0][0]
        self.assertEqual(argv[:2], ["bash", "-c"])
        script = argv[2]
        self.assertIn(". /etc/profile.d/CP.sh", script)
        self.assertIn("cpprod_util FwIsFirewallModule", script)
        self.assertLess(script.index(". /etc/profile.d/CP.sh"),
                        script.index("cpprod_util FwIsFirewallModule"))
        self.assertEqual(run.call_args[1]["timeout"], 3)
        self.assertEqual(run.call_args[1]["stdin"], subprocess.DEVNULL)

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_real_timeout(self):
        # The real subprocess.run, with a cpprod_util that hangs.
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "cpprod_util"
            stub.write_text("#!/bin/bash\nexec sleep 30\n")
            stub.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{d}:{os.environ['PATH']}"}):
                self.assertFalse(on_gateway(self.release, timeout=0.5))
                stub.write_text("#!/bin/bash\necho 1\n")
                self.assertTrue(on_gateway(self.release, timeout=10))


class LocalRunnerTests(unittest.TestCase):
    def test_command(self):
        self.assertEqual(command(LOCAL), ["bash", "-s"])
        self.assertEqual(command(Target("gw", "admin"))[0], "ssh")

    def test_describe(self):
        self.assertEqual(describe(LOCAL), "this gateway")
        self.assertEqual(describe(Target("gw", "admin")), "admin@gw")

    def test_fetch_raw_runs_locally_in_its_own_session(self):
        out = f"{MARKER} hostname\ngw\n{MARKER} end\n"
        with mock.patch.object(collect.subprocess, "run", return_value=done(out)) as run:
            self.assertEqual(fetch_raw(LOCAL), out)
        self.assertEqual(run.call_args[0][0], ["bash", "-s"])
        self.assertIs(run.call_args[1]["start_new_session"], True)
        self.assertEqual(run.call_args[1]["input"], REMOTE_SCRIPT)

    def test_fetch_diag_runs_locally_in_its_own_session(self):
        with mock.patch.object(collect.subprocess, "Popen", side_effect=RuntimeError("stop")) as popen:
            with self.assertRaises(RuntimeError):
                fetch_diag(LOCAL, "Peer01")
        self.assertEqual(popen.call_args[0][0], ["bash", "-s"])
        self.assertIs(popen.call_args[1]["start_new_session"], True)

    def test_ssh_unchanged(self):
        ssh = Target("gw", "admin")
        out = f"{MARKER} hostname\ngw\n{MARKER} end\n"
        with mock.patch.object(collect.subprocess, "run", return_value=done(out)) as run:
            fetch_raw(ssh)
        self.assertEqual(run.call_args[0][0][0], "ssh")
        self.assertFalse(run.call_args[1].get("start_new_session", False))
        with mock.patch.object(collect.subprocess, "Popen", side_effect=RuntimeError("stop")) as popen:
            with self.assertRaises(RuntimeError):
                fetch_diag(ssh, "Peer01")
        self.assertEqual(popen.call_args[0][0][0], "ssh")
        self.assertFalse(popen.call_args[1].get("start_new_session", False))

    def test_errors_name_this_gateway(self):
        result = subprocess.CompletedProcess([], 1, stdout=f"{MARKER} hostname\ngw\n",
                                             stderr="bash: something broke\n")
        with mock.patch.object(collect.subprocess, "run", return_value=result):
            with self.assertRaises(CollectError) as cm:
                fetch_raw(LOCAL)
        message = str(cm.exception)
        self.assertIn("this gateway", message)
        self.assertNotIn("@", message)
        self.assertNotIn("clish", message)  # that hint is about SSH logins

    def test_error_without_stderr(self):
        with mock.patch.object(collect.subprocess, "run", return_value=done("", 3)):
            with self.assertRaises(CollectError) as cm:
                fetch_raw(LOCAL)
        self.assertIn("bash exited with status 3", str(cm.exception))
        self.assertNotIn("ssh", str(cm.exception))

    def test_timeout_names_this_gateway(self):
        with mock.patch.object(collect.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired("bash", 60)):
            with self.assertRaises(CollectError) as cm:
                fetch_raw(LOCAL)
        self.assertIn("this gateway", str(cm.exception))

    def test_no_bash(self):
        with mock.patch.object(collect.subprocess, "run", side_effect=FileNotFoundError("bash")):
            with self.assertRaises(CollectError) as cm:
                fetch_raw(LOCAL)
        self.assertIn("bash not found", str(cm.exception))

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_real_local_bash(self):
        script = collect._SETUP + "sec hostname; hostname\nsec end\n"
        with mock.patch.object(collect, "REMOTE_SCRIPT", script):
            out = fetch_raw(LOCAL)
        self.assertIn(f"{MARKER} end", out)
        self.assertIn(f"{MARKER} hostname", out)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class LocalDebugTests(GatewayCase):
    """--debug run locally, with the gateway commands stubbed (see GatewayCase)."""

    CODE = ("from cp_vpn.collect import *\n"
            "fetch_diag(Target('', '', local=True), 'Peer01', 60)")

    def test_local_diag_switches_off(self):
        raw = fetch_diag(LOCAL, "Peer01", 1)
        self.assertEqual(self.debug_calls(), START + STOP)
        self.assertEqual(collect.capture_problems(raw), [])
        self.assertFalse(self.ssh_args.exists())  # ssh never ran

    def test_ctrl_c_at_a_terminal(self):
        # A terminal sends SIGINT to its whole foreground process group.
        p = subprocess.Popen([sys.executable, "-c", self.CODE], cwd=ROOT,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(p.wait)
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START))
        os.killpg(p.pid, signal.SIGINT)
        p.wait(20)
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP))
        # The stand-in notes the call before it switches the daemons off.
        self.assertTrue(self.wait_for(lambda: not self.daemons_in_debug()))

    def test_killed_tool(self):
        for sig in (signal.SIGTERM, signal.SIGKILL, signal.SIGHUP):
            with self.subTest(sig.name):
                if self.calls.exists():
                    self.calls.unlink()
                p = subprocess.Popen([sys.executable, "-c", self.CODE], cwd=ROOT,
                                     stderr=subprocess.DEVNULL)
                self.assertTrue(self.wait_for(lambda: self.debug_calls() == START))
                p.send_signal(sig)
                p.wait(10)
                self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP))
                self.assertTrue(self.wait_for(lambda: not self.daemons_in_debug()))


if __name__ == "__main__":
    unittest.main()
