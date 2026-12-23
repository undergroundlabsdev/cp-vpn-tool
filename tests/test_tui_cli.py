# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""`cp-vpn tui`: arguments, which gateways, logins, --save; and the curses layer."""
from __future__ import annotations

import contextlib
import io
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cp_vpn import cli, tui_curses
from cp_vpn.collect import CollectError

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
GW01, GW03 = "10.50.103.103", "10.50.103.131"
RAW = {GW01: (FIX / "r82_mesh.txt").read_text(), GW03: (FIX / "r8120_mesh.txt").read_text()}


class Run(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.file = self.dir / "conf" / "cp-vpn" / "gateways.ini"
        patches = [
            mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.dir / "conf"),
                                         "XDG_CACHE_HOME": str(self.dir / "cache")}),
            mock.patch.object(cli, "on_gateway", return_value=False),
            mock.patch.object(cli, "fetch_raw", side_effect=self.fetch),
            mock.patch.object(tui_curses, "run", side_effect=self.show),
            mock.patch("sys.stdin"), mock.patch("sys.stdout", new_callable=io.StringIO),
        ]
        os.environ.pop("CP_VPN_USER", None)
        for p in patches:
            m = p.start()
            self.addCleanup(p.stop)
        sys.stdin.isatty.return_value = True
        sys.stdout.isatty = lambda: True
        self.fetched, self.app, self.raws = [], None, dict(RAW)

    def fetch(self, t, script):
        self.fetched.append((t.host, t.batch))
        r = self.raws[t.host]
        if isinstance(r, Exception):
            raise r
        return r

    def show(self, app, ascii=False):
        self.app = app
        app.exit_messages.append("bye")

    def main(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                code = cli.main(["tui", *argv])
            except SystemExit as e:
                code = e.code
        self.err = err.getvalue()
        return code


class ArgumentTests(Run):
    def test_refresh_at_least_10(self):
        self.assertEqual(self.main(GW01, "-u", "admin", "--refresh", "5"), 2)
        self.assertIn("from 10 to", self.err)
        self.assertEqual(self.main(GW01, "-u", "admin", "--refresh", "10"), 0)
        self.assertEqual(self.app.interval, 10)
        self.assertEqual(self.main(GW01, "-u", "admin", "--refresh", "30"), 0)
        self.assertEqual(self.app.interval, 30)

    def test_save_needs_hosts(self):
        self.assertEqual(self.main("--save"), 2)
        self.assertIn("--save", self.err)

    def test_needs_a_terminal(self):
        sys.stdin.isatty.return_value = False
        self.assertEqual(self.main(GW01, "-u", "admin"), 2)
        self.assertIn("needs a terminal", self.err)

    def test_help_lists_the_keys(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(self.main("--help"), 0)
        self.assertIn("each press adds 15 s", out.getvalue())
        self.assertIn("gateways.ini", out.getvalue())

    def test_top_help_lists_tui(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.parse_args(["--help"])
        self.assertIn("tui [HOST ...]", out.getvalue())

    def test_host_that_looks_like_an_option(self):
        self.assertEqual(self.main("-u", "admin", "--", "-oProxyCommand=x"), 2)
        self.assertEqual(self.fetched, [])


class GatewayChoiceTests(Run):
    def test_nothing_off_a_gateway(self):
        self.assertEqual(self.main(), 2)
        self.assertIn("no gateways given", self.err)
        self.assertIn(str(self.file), self.err)

    def test_hosts(self):
        self.assertEqual(self.main(GW03, GW01, "-u", "admin"), 0)
        self.assertEqual([t.label for t in self.app.tabs], ["gw-03", "gw-01"])
        self.assertEqual(self.fetched, [(GW03, False), (GW01, False)])  # prompts allowed
        for tab in self.app.tabs:
            self.assertTrue(tab.target.batch)  # none once the screen is up
            self.assertEqual(tab.target.persist, cli.TUI_PERSIST)
            self.assertIsNotNone(tab.snap)
        self.assertIn("connecting to 10.50.103.131...", self.err)
        self.assertIn("bye", self.err)

    def test_user_is_required(self):
        self.assertEqual(self.main(GW03), 2)
        self.assertIn("no user for 10.50.103.131", self.err)

    def test_user_from_environment(self):
        with mock.patch.dict(os.environ, {"CP_VPN_USER": "admin"}):
            self.assertEqual(self.main(GW03), 0)
        self.assertEqual(self.app.tabs[0].target.user, "admin")

    def test_unreachable_still_gets_a_tab(self):
        self.raws[GW03] = CollectError("could not collect from admin@10.50.103.131: Connection refused")
        self.assertEqual(self.main(GW03, GW01, "-u", "admin"), 0)
        tab = self.app.tabs[0]
        self.assertEqual(tab.label, GW03)
        self.assertIn("Connection refused", tab.error)
        self.assertIn("Connection refused", self.err)

    def test_save_then_use_the_file(self):
        self.assertEqual(self.main(GW03, GW01, "-u", "admin", "-p", "22", "--save"), 0)
        self.assertIn(f"saved 2 gateways to {self.file}", self.err)
        text = self.file.read_text()
        self.assertIn("[gw-03]\nhost = 10.50.103.131\nuser = admin\n", text)
        self.assertIn("[gw-01]\nhost = 10.50.103.103\nuser = admin\n", text)
        self.assertNotIn("port", text.split("# Passwords")[1])
        self.fetched = []
        self.assertEqual(self.main(), 0)
        self.assertEqual([t.label for t in self.app.tabs], ["gw-03", "gw-01"])
        self.assertIn("connecting to gw-03 (10.50.103.131)...", self.err)
        # again: nothing new
        self.assertEqual(self.main(GW03, "-u", "admin", "--save"), 0)
        self.assertIn("saved 0 gateways", self.err)
        self.assertIn("10.50.103.131 already there", self.err)

    def test_save_unreachable_uses_the_host(self):
        self.raws[GW03] = CollectError("nope")
        self.assertEqual(self.main(GW03, "-u", "admin", "--save"), 0)
        self.assertIn("[10.50.103.131]\nhost = 10.50.103.131", self.file.read_text())

    def test_file_options(self):
        self.file.parent.mkdir(parents=True)
        self.file.write_text("[lab3]\nhost = 10.50.103.131\nport = 2222\nidentity = /k\n"
                             "[lab1]\nhost = 10.50.103.103\nuser = root\n")
        self.assertEqual(self.main("-u", "admin", "-o", "StrictHostKeyChecking=no"), 0)
        a, b = (t.target for t in self.app.tabs)
        self.assertEqual((a.user, a.port, a.identity), ("admin", 2222, "/k"))
        self.assertEqual((b.user, b.port), ("root", 22))
        self.assertEqual(a.extra_ssh_opts, ["-o", "StrictHostKeyChecking=no"])
        self.assertEqual([t.label for t in self.app.tabs], ["lab3", "lab1"])

    def test_file_without_user(self):
        self.file.parent.mkdir(parents=True)
        self.file.write_text("[lab3]\nhost = 10.50.103.131\n")
        self.assertEqual(self.main(), 2)
        self.assertIn("[lab3]", self.err)
        self.assertIn("user = NAME", self.err)

    def test_other_file(self):
        other = self.dir / "mine.ini"
        other.write_text("[x]\nhost = 10.50.103.103\nuser = admin\n")
        self.assertEqual(self.main("--gateways", str(other)), 0)
        self.assertEqual([t.label for t in self.app.tabs], ["x"])

    def test_bad_file(self):
        self.file.parent.mkdir(parents=True)
        self.file.write_text("[x]\nhost = 10.0.0.1\nnonsense\n")
        self.assertEqual(self.main(), 2)
        self.assertIn(f"{self.file}, line 3", self.err)

    def test_on_a_gateway(self):
        with mock.patch.object(cli, "on_gateway", return_value=True), \
                mock.patch("socket.gethostname", return_value="gw-03"), \
                mock.patch("cp_vpn.collect.local_addresses", return_value=[GW03, "10.50.193.1"]):
            self.assertEqual(self.main(GW03, GW01, "-u", "admin"), 0)
            labels = [t.label for t in self.app.tabs]
            self.assertEqual(labels, ["gw-03", "gw-01"])
            self.assertTrue(self.app.tabs[0].local)
            self.assertIn("10.50.103.131 is this gateway", self.err)
            self.assertEqual(self.fetched, [(GW01, False)])
            # no hosts and no file: just this gateway
            self.assertEqual(self.main(), 0)
            self.assertEqual([t.label for t in self.app.tabs], ["gw-03"])


class CursesHelpersTests(unittest.TestCase):
    def test_ascii_wanted(self):
        cases = [
            ({"LANG": "en_US.UTF-8"}, False), ({"LANG": "C"}, True), ({}, True),
            ({"LANG": "C", "LC_CTYPE": "C.UTF-8"}, True),  # what Python makes of LANG=C
            ({"LANG": "en_US.UTF-8", "LC_CTYPE": "C.UTF-8"}, False),
            ({"LC_ALL": "C", "LANG": "en_US.UTF-8"}, True),
            ({"LC_ALL": "en_US.utf8"}, False), ({"LANG": "de_DE.UTF-8@euro"}, False),
            ({"LANG": "en_US.ISO-8859-1"}, True),
            ({"LANG": "en_US.UTF-8", "CP_VPN_ASCII": "1"}, True), ({"LANG": "C", "CP_VPN_ASCII": "0"}, False),
        ]
        for env, want in cases:
            with self.subTest(env):
                self.assertEqual(tui_curses.ascii_wanted(env), want)

    def test_keys(self):
        import curses
        names = tui_curses.key_names()
        self.assertEqual(tui_curses.translate(curses.KEY_LEFT, names), "left")
        self.assertEqual(tui_curses.translate(curses.KEY_F5, names), "f5")
        self.assertEqual(tui_curses.translate(10, names), "enter")
        self.assertEqual(tui_curses.translate(ord("R"), names), "R")
        self.assertEqual(tui_curses.translate(ord(" "), names), " ")
        self.assertEqual(tui_curses.translate(3, names), "ctrl-c")
        self.assertIsNone(tui_curses.translate(200, names))


# Runs the real curses layer in a pseudo-terminal, with gateways from fixtures.
SMOKE = r"""
import sys
sys.path.insert(0, {root!r})
from tests.test_tui import FakeTransport, make_app
from cp_vpn import tui_curses
app = make_app(start=False, transport=FakeTransport())
app.clock = __import__("time").monotonic
tui_curses.run(app, ascii={ascii})
print("EXIT", app.done, flush=True)
"""


def _utf8_locale():
    """A UTF-8 locale this machine has (Gaia has no C.UTF-8), or None."""
    import locale
    old = locale.setlocale(locale.LC_CTYPE)
    try:
        for name in ("C.UTF-8", "en_US.UTF-8", "en_US.utf8"):
            try:
                locale.setlocale(locale.LC_CTYPE, name)
                return name
            except locale.Error:
                pass
        return None
    finally:
        locale.setlocale(locale.LC_CTYPE, old)


@unittest.skipUnless(hasattr(os, "openpty") and shutil.which("stty"), "needs a pseudo-terminal")
class PtySmokeTests(unittest.TestCase):
    def run_tui(self, keys, ascii=False, size=(100, 35)):
        import fcntl
        import struct
        import termios
        with tempfile.TemporaryDirectory() as d:
            dump = Path(d) / "screen.txt"
            master, slave = os.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", size[1], size[0], 0, 0))
            env = dict(os.environ, TERM="xterm-256color", CP_VPN_TUI_DUMP=str(dump),
                       LANG=_utf8_locale() or "C", XDG_CACHE_HOME=d)
            env.pop("LC_ALL", None)
            p = subprocess.Popen([sys.executable, "-c", SMOKE.format(root=str(ROOT), ascii=ascii)],
                                 stdin=slave, stdout=slave, stderr=slave, env=env, cwd=d,
                                 start_new_session=True)
            os.close(slave)
            out = b""
            screens = []

            def pump(seconds):
                nonlocal out
                end = time.monotonic() + seconds
                while time.monotonic() < end:
                    r, _, _ = select.select([master], [], [], 0.05)
                    if r:
                        try:
                            out += os.read(master, 65536)
                        except OSError:
                            return

            try:
                pump(1.5)
                for k in keys:
                    os.write(master, k)
                    pump(0.6)
                    screens.append(dump.read_text() if dump.exists() else "")
                p.wait(10)
                pump(0.3)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
                os.close(master)
            return p.returncode, out.decode("utf-8", "replace"), screens

    def test_draws_moves_and_quits(self):
        code, out, screens = self.run_tui([b"\x1b[C", b"?", b"x", b"\x1bOC", b"\x1b[15~", b"q"])
        self.assertEqual(code, 0, out[-2000:])
        self.assertIn("EXIT True", out)
        if _utf8_locale() is None:  # then it draws with ASCII, as it should
            self.assertIn("[gw-03 * 2/2]", screens[0])
            return
        self.assertIn("[gw-03 ● 2/2]", screens[0])
        self.assertIn("Keys", screens[1])
        self.assertNotIn("Keys", screens[2])
        self.assertIn("[gwr8220 ◐ 3/4]", screens[3])
        # F5 as \e[15~ was read as one key, not as ESC [ 1 5 ~
        self.assertIn("[gwr8220 ◐ 3/4]", screens[4])
        self.assertIn("q quit", screens[4].splitlines()[-1])

    def test_ascii_and_small(self):
        code, out, screens = self.run_tui([b"\x1b[D", b"q"], ascii=True, size=(80, 20))
        self.assertEqual(code, 0, out[-2000:])
        self.assertTrue(screens[0].isascii())
        self.assertIn("[gwr8220 ~ 3/4]", screens[0])
        self.assertEqual(len(screens[0].splitlines()), 20)


if __name__ == "__main__":
    unittest.main()
