# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""The tui's debug session: debug on until a deadline the client can move.

Runs under a local bash with the stub gateway commands of test_collect_diag."""
from __future__ import annotations

import os
import re
import signal
import threading
import time
import unittest
from unittest import mock

from cp_vpn.collect import (MARKER, DebugSession, Target, capture_problems, debug_session_script,
                            split_sections)
from tests.test_collect_diag import START, STOP, GatewayCase


class ScriptTests(unittest.TestCase):
    def test_no_read_with_a_timeout(self):
        self.assertNotRegex(debug_session_script(15), r"\bread\b[^\n]*\s-\w*t")

    def test_fd_3_is_not_redirected_for_a_function_or_a_command_in_one(self):
        lines = [line.strip() for line in debug_session_script(15).splitlines()
                 if re.search(r"3[<>]", line) and not line.strip().startswith("#")]
        self.assertEqual([x for x in lines if "exec" not in x], [])
        self.assertIn("{ exec 3<&0 </dev/null; cpvpn_main; exit; }", lines)

    def test_seconds_are_checked(self):
        for bad in (0, -1, 601, 1.5, "15", True):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    debug_session_script(bad)

    def test_no_vpn_tu(self):
        script = debug_session_script(15)
        self.assertEqual(set(re.findall(r"vpn tu ([a-z][a-z ]*[a-z])", script)), {"tlist", "list ike"})


class SessionCase(GatewayCase):
    def setUp(self):
        super().setUp()
        tmpdir = self.tmp / "gwtmp"
        tmpdir.mkdir()
        self.gwtmp = tmpdir
        env = mock.patch.dict(os.environ, {"TMPDIR": str(tmpdir)})
        env.start()
        self.addCleanup(env.stop)
        self.started = threading.Event()
        self.finished = threading.Event()
        self.start_time = None

    def session(self, seconds, **kw):
        def started(s):
            self.start_time = time.monotonic()
            self.started.set()

        s = DebugSession(Target("gw", "u"), seconds, on_started=started,
                         on_finished=lambda s: self.finished.set(), **kw)
        self.addCleanup(s.close)
        self.assertTrue(self.started.wait(10), "debug did not start")
        self.assertEqual(self.debug_calls(), START)
        return s

    def done(self, seconds=10):
        self.assertTrue(self.finished.wait(seconds), "session did not end")

    def no_temp_files(self):
        self.assertTrue(self.wait_for(lambda: not list(self.gwtmp.iterdir()), 5),
                        list(self.gwtmp.iterdir()))


class SessionTests(SessionCase):
    def test_ends_at_the_deadline(self):
        # The gateway counts whole seconds, so it can end up to one second early.
        s = self.session(2)
        self.done()
        self.assertGreaterEqual(time.monotonic() - self.start_time, 0.9)
        self.assertEqual(self.debug_calls(), START + STOP)
        sec = split_sections(s.raw)
        self.assertIn("ended: time", sec["debug"])
        self.assertEqual(capture_problems(s.raw), [])
        self.assertTrue(s.confirmed_off)
        for name in ("tlist_before", "tlist", "ike", "ikedlog", "ikev2trace"):
            self.assertIn(name, sec)
        self.assertIn(f"{MARKER} end", s.raw)
        self.no_temp_files()

    def test_left_moves_the_deadline(self):
        s = self.session(1)
        s.extend(4)
        self.done()
        # Whole seconds again: 4 can be a little over 3.
        self.assertGreaterEqual(time.monotonic() - self.start_time, 2.9)
        self.assertEqual(self.debug_calls(), START + STOP)

    def test_left_is_capped(self):
        s = self.session(1, max_seconds=3)
        s.extend(500)
        self.done()
        took = time.monotonic() - self.start_time
        self.assertGreaterEqual(took, 2)
        self.assertLess(took, 6)

    def test_off(self):
        s = self.session(60)
        s.stop()
        self.done()
        self.assertLess(time.monotonic() - self.start_time, 5)
        self.assertEqual(self.debug_calls(), START + STOP)
        self.assertIn("ended: off", split_sections(s.raw)["debug"])
        self.assertTrue(s.confirmed_off)
        self.no_temp_files()

    def test_bad_lines_are_ignored(self):
        s = self.session(60)
        for line in ("left", "left x", "left -5", "rm -rf /", "left 1 2", "$(touch /tmp/x)"):
            s.send(line)
        time.sleep(1.5)
        self.assertEqual(self.debug_calls(), START)
        s.extend(0)
        self.done()
        self.assertEqual(self.debug_calls(), START + STOP)

    def test_leading_zeros_are_decimal(self):
        s = self.session(60)
        s.send("left 0009")
        s.send("left 08")  # an octal error, if read as octal
        s.send("left 0")
        self.done()
        self.assertEqual(self.debug_calls(), START + STOP)

    def test_closed_connection_switches_off(self):
        s = self.session(60)
        s.close()
        self.done()
        self.assertEqual(self.debug_calls(), START + STOP)
        self.assertNotIn(f"{MARKER} end", s.raw)
        self.no_temp_files()

    def test_killed_shell_is_covered_by_the_watchdog(self):
        s = self.session(60)
        os.kill(s.proc.pid, signal.SIGKILL)  # the stub ssh execs bash: this is the gateway shell
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP))
        self.no_temp_files()

    def test_hanging_shell_is_covered_by_the_watchdog(self):
        s = self.session(1, margin=1)
        os.kill(s.proc.pid, signal.SIGSTOP)
        self.addCleanup(os.kill, s.proc.pid, signal.SIGCONT)
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP, 10))

    def test_watchdog_follows_the_moved_deadline(self):
        s = self.session(1, margin=1)
        s.extend(5)
        time.sleep(1)
        os.kill(s.proc.pid, signal.SIGSTOP)
        self.addCleanup(os.kill, s.proc.pid, signal.SIGCONT)
        time.sleep(3)
        self.assertEqual(self.debug_calls(), START)  # 1 s + margin has passed, 5 s has not
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP, 10))

    def test_signals_switch_off(self):
        for sig in (signal.SIGHUP, signal.SIGTERM):
            with self.subTest(sig.name):
                collect_calls = self.calls
                if collect_calls.exists():
                    collect_calls.unlink()
                self.started.clear()
                self.finished.clear()
                s = self.session(60)
                os.kill(s.proc.pid, sig)
                self.done()
                self.assertEqual(self.debug_calls(), START + STOP)

    def test_unconfirmed_off(self):
        os.environ["IGNORE"] = "off:vpnd"
        s = self.session(1)
        self.done(20)
        self.assertFalse(s.confirmed_off)
        self.assertTrue(any("could not confirm that VPN debug is off" in p
                            for p in capture_problems(s.raw)))

    def test_started_once(self):
        calls = []
        s = DebugSession(Target("gw", "u"), 1, on_started=calls.append,
                         on_finished=lambda s: self.finished.set())
        self.addCleanup(s.close)
        self.done()
        self.assertEqual(calls, [s])
        self.assertTrue(s.started)

    def test_send_after_the_end_is_harmless(self):
        s = self.session(1)
        self.done()
        s.extend(10)
        s.stop()
        s.close()
        s.close()


if __name__ == "__main__":
    unittest.main()
