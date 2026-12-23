# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Collection pieces that only the tui uses: resets, addresses, no prompts."""
from __future__ import annotations

import re
import subprocess
import unittest
from unittest import mock

from cp_vpn.collect import (REMOTE_SCRIPT, TUI_SCRIPT, CollectError, Target, checked_ipv4,
                            fetch_raw, local_addresses, own_addresses, reset_peer, reset_script,
                            split_sections, ssh_command)
from tests.test_collect_diag import GatewayCase


class SshOptionTests(unittest.TestCase):
    def test_batch_forces_batch_mode_even_at_a_terminal(self):
        with mock.patch("sys.stdin") as stdin:
            stdin.isatty.return_value = True
            self.assertNotIn("BatchMode=yes", ssh_command(Target("h", "u")))
            self.assertIn("BatchMode=yes", ssh_command(Target("h", "u", batch=True)))

    def test_control_persist(self):
        self.assertIn("ControlPersist=120", ssh_command(Target("h", "u")))
        self.assertIn("ControlPersist=600", ssh_command(Target("h", "u", persist=600)))


class Ipv4Tests(unittest.TestCase):
    def test_good(self):
        self.assertEqual(checked_ipv4("10.50.103.103"), "10.50.103.103")

    def test_bad(self):
        for ip in ("", "10.50.103", "10.50.103.103; vpn tu del all", "::1", "010.1.1.1",
                   " 10.1.1.1", "10.1.1.1\n", "all", "-1.1.1.1", "1.1.1.256", None, 167772161):
            with self.subTest(ip):
                with self.assertRaises(ValueError):
                    checked_ipv4(ip)


class ResetScriptTests(unittest.TestCase):
    def test_full_reset(self):
        s = reset_script("10.0.0.1", ipsec_only=False)
        self.assertIn("vpn tu del 10.0.0.1 2>&1 </dev/null", s)
        self.assertNotIn("ipsec", s.replace("IPsec", ""))

    def test_ipsec_only(self):
        self.assertIn("vpn tu del ipsec 10.0.0.1 2>&1 </dev/null", reset_script("10.0.0.1", True))

    def test_only_these_vpn_tu_forms(self):
        for only in (True, False):
            forms = set(re.findall(r"vpn tu [^\n<]*", reset_script("10.0.0.1", only)))
            self.assertEqual(forms, {"vpn tu del ipsec 10.0.0.1 2>&1 " if only else "vpn tu del 10.0.0.1 2>&1 "})

    def test_time_limit(self):
        self.assertIn("timeout -k 5 20 vpn tu del", reset_script("10.0.0.1", False))

    def test_refuses_anything_but_an_ipv4_address(self):
        for ip in ("all", "10.0.0.1 all", "x;y"):
            with self.subTest(ip):
                with self.assertRaises(ValueError):
                    reset_script(ip, False)


class AddressTests(unittest.TestCase):
    def test_tui_script_adds_addresses_only(self):
        self.assertTrue(TUI_SCRIPT.startswith(REMOTE_SCRIPT[:-len("sec end\n")]))
        self.assertIn("sec addresses", TUI_SCRIPT)
        self.assertNotIn("sec addresses", REMOTE_SCRIPT)

    def test_own_addresses(self):
        text = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n"
                "2: eth0    inet 10.50.103.131/24 brd 10.50.103.255 scope global eth0\n"
                "3: eth1    inet 10.50.193.1/24 brd 10.50.193.255 scope global eth1\n"
                "garbage\n")
        self.assertEqual(own_addresses(text), ["10.50.103.131", "10.50.193.1"])

    def test_local_addresses(self):
        out = "2: eth0    inet 10.50.103.131/24 brd 10.50.103.255 scope global eth0\n"
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout=out))
        self.assertEqual(local_addresses(run=run), ["10.50.103.131"])
        self.assertEqual(run.call_args[0][0], ["ip", "-4", "-o", "addr", "show"])

    def test_local_addresses_never_raise(self):
        for err in (FileNotFoundError("ip"), subprocess.TimeoutExpired("ip", 5)):
            with self.subTest(err):
                self.assertEqual(local_addresses(run=mock.Mock(side_effect=err)), [])


class StubGatewayTests(GatewayCase):
    def test_reset_runs_only_the_delete(self):
        out = reset_peer(Target("gw", "u"), "10.0.0.1", ipsec_only=True)
        self.assertEqual(self.calls.read_text().splitlines(), ["tu del ipsec 10.0.0.1"])
        self.assertEqual(out, "stub vpn tu del ipsec 10.0.0.1")

    def test_full_reset(self):
        reset_peer(Target("gw", "u"), "10.0.0.1", ipsec_only=False)
        self.assertEqual(self.calls.read_text().splitlines(), ["tu del 10.0.0.1"])

    def test_reset_reports_failure(self):
        self.stub("vpn", '#!/bin/bash\necho "no such peer"\nexit 3\n')
        with self.assertRaises(CollectError) as e:
            reset_peer(Target("gw", "u"), "10.0.0.1", ipsec_only=False)
        self.assertIn("no such peer", str(e.exception))
        self.assertIn("3", str(e.exception))

    def test_reset_over_ssh_in_batch_mode(self):
        reset_peer(Target("gw", "u", batch=True), "10.0.0.1", ipsec_only=False)
        self.assertIn("BatchMode=yes", self.ssh_args.read_text())

    def test_reset_bad_ip_runs_nothing(self):
        with self.assertRaises(ValueError):
            reset_peer(Target("gw", "u"), "10.0.0.1; reboot", ipsec_only=False)
        self.assertFalse(self.ssh_args.exists())

    def test_tui_script_collects_addresses(self):
        self.stub("ip", '#!/bin/bash\necho "2: eth0    inet 10.9.9.9/24 scope global eth0"\n')
        sec = split_sections(fetch_raw(Target("gw", "u"), TUI_SCRIPT))
        self.assertEqual(own_addresses(sec["addresses"]), ["10.9.9.9"])
        self.assertIn("tlist", sec)


if __name__ == "__main__":
    unittest.main()
