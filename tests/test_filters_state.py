# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Subnet pairs, --peer/--ignore, --state and gateway names in 1.2.0."""
from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cp_vpn import cli, render, state
from cp_vpn.collect import MARKER, CollectError, split_sections
from cp_vpn.model import build, select

FIX = Path(__file__).parent / "fixtures"
GW, PEER, PEER2 = "203.0.113.10", "198.51.100.20", "198.51.100.30"


def hexip(ip):
    return "".join("%02x" % int(x) for x in ip.split("."))


def route(first, last, gw, community):
    a, b = hexip(first), hexip(last)
    return f"<{a}, {b}; {hexip(gw)}, 00000000, 00000000, {community:08x}, 00000001, {a}, {b}>"


def tunnel(peer, name, local, remote, state_="Connected"):
    rows = [f"| Peer: {peer} - {name} | MSA: 1 | i: 0 |", "| Methods: ESP Tunnel AES-256 SHA256 | | |",
            f"| Local TS: {local} | | |", f"| Remote TS: {remote} | | |",
            "| Tunnel created: Nov 7 01:14:34 | IPsec | |",
            f"| Tunnel expiration: Nov 7 02:14:34 | {state_} | |"]
    return "\n".join(["+---+---+---+"] + rows + ["+---+---+---+"])


def capture(tunnels=(), local=(("192.168.10.0", "192.168.10.255"),),
            remote=((PEER, "172.16.20.0", "172.16.20.255"),), names=((PEER, "branch01"), (PEER2, "branch02")),
            peers=(PEER, PEER2), tlist=None, routing=None):
    routes = [route(GW, GW, GW, 0xFFFFFFFE)] + [route(p, p, p, 5) for p in peers]
    routes += [route(a, b, GW, 0xFFFFFFFE) for a, b in local] + [route(a, b, p, 5) for p, a, b in remote]
    sec = [("hostname", "gw-hq"), ("clock", "1794033518 2026 -0500"), ("version", "Check Point Gaia R82"),
           ("tlist", tlist if tlist is not None else
            "\n".join(tunnels) + f"\n({len(tunnels)}) Site-to-Site tunnels are up:\n\n(0) Number of Active Clients:"),
           ("ike", ""), ("cpstat", ""),
           ("routing", routing if routing is not None else "-------- vpn_routing --------\n" + "\n".join(routes)),
           ("communities", ""), ("gateways", "\n".join(f"{ip} {n}" for ip, n in names))]
    return "".join(f"{MARKER} {k}\n{v}\n" for k, v in sec) + f"{MARKER} end\n"


T1 = tunnel(PEER, "branch01", "192.168.10.0/24", "172.16.20.0/24")
T2 = tunnel(PEER2, "branch02", "192.168.10.0/24", "172.16.30.0/24")
BOTH = capture([T1, T2])
ONE = capture([T1])


class PairTests(unittest.TestCase):
    def pairs(self, tunnels, **kw):
        p = next(p for p in build(capture(tunnels, **kw)).peers if p.ip == PEER)
        s = p.subnet_pairs
        return (s.up, s.total) if s else None

    TWO = dict(remote=((PEER, "172.16.20.0", "172.16.20.255"), (PEER, "172.16.40.0", "172.16.40.255")))

    def test_one_of_two(self):
        self.assertEqual(self.pairs([T1], **self.TWO), (1, 2))
        text = render.text(build(capture([T1], **self.TWO)), color=False)
        self.assertIn("1 of 2 subnet pairs up", text)
        self.assertIn("192.168.10.0/24 <-> 172.16.40.0/24", text)
        self.assertTrue(select(build(capture([T1], **self.TWO)), [PEER], [])[0].all_up)
        data = json.loads(render.as_json(build(capture([T1], **self.TWO))))
        p = next(p for p in data["peers"] if p["ip"] == PEER)
        self.assertEqual(p["subnet_pairs"], {"up": 1, "total": 2,
                                             "missing": [["192.168.10.0/24", "172.16.40.0/24"]]})

    def test_all_up_is_not_a_note(self):
        self.assertEqual(self.pairs([T1]), (1, 1))
        self.assertNotIn("subnet pair", render.text(build(ONE), color=False))

    def test_wide_selectors_cover_everything(self):
        for wide in ("0.0.0.0/0", "0.0.0.0-255.255.255.255"):
            self.assertEqual(self.pairs([tunnel(PEER, "b", wide, wide)], **self.TWO), (2, 2))
        self.assertEqual(self.pairs([tunnel(PEER, "b", "192.168.0.0/16", "172.16.0.0/16")], **self.TWO), (2, 2))

    def test_not_judged(self):
        for local, remote in (("192.168.10.5", "172.16.20.7"),      # one tunnel per pair of hosts
                              ("192.168.10.0/25", "172.16.20.0/24"),  # narrowed
                              ("172.31.0.0/24", "172.16.20.0/24"),    # not from the policy
                              ("192.168.10.0/24", "172.16.20..")):    # cut off
            self.assertIsNone(self.pairs([T1, tunnel(PEER, "b", local, remote)], **self.TWO), (local, remote))
        self.assertIsNone(self.pairs([T1], local=()))

    def test_gateway_addresses_do_not_count(self):
        own = tunnel(PEER, "b", GW, PEER)
        self.assertEqual(self.pairs([own, T1], **self.TWO), (1, 2))
        self.assertEqual(self.pairs([own], **self.TWO), (0, 2))
        self.assertNotIn("subnet pairs", render.text(build(capture([own], **self.TWO)), color=False))

    def test_not_connected_is_not_up(self):
        t = tunnel(PEER, "b", "192.168.10.0/24", "172.16.40.0/24", "Negotiating")
        self.assertEqual(self.pairs([T1, t], **self.TWO), (1, 2))

    def test_range_that_is_no_subnet(self):
        kw = dict(remote=((PEER, "172.16.20.10", "172.16.20.20"),))
        self.assertIsNone(self.pairs([tunnel(PEER, "b", "192.168.10.0/24", "172.16.20.10")], **kw))
        got = self.pairs([tunnel(PEER, "b", "192.168.10.0/24", "172.16.20.0/24")], **kw)
        self.assertEqual(got[0], got[1])

    def test_large_domains_are_left_alone(self):
        many = [(f"10.{i}.{j}.0", f"10.{i}.{j}.255") for i in range(4) for j in range(0, 250, 2)]
        self.assertIsNone(self.pairs([T1], local=many, **self.TWO))

    def test_real_captures(self):
        for name in ("r82_mesh", "r8120_mesh", "r8220_mesh", "lab_one_up", "r8120_lab_up"):
            for p in build((FIX / f"{name}.txt").read_text()).peers:
                if p.subnet_pairs and p.tunnels:
                    self.assertEqual(p.subnet_pairs.missing, [], (name, p.ip))


class Cli(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        env = {"HOME": d.name, "XDG_CACHE_HOME": d.name + "/cache", "XDG_CONFIG_HOME": d.name + "/config",
               "PATH": os.environ["PATH"]}
        p = mock.patch.dict(os.environ, env, clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.file = self.dir / "state.json"

    def run_cli(self, *args, raw=BOTH, base=(GW, "-u", "admin")):
        """raw may be an exception. -> (exit status, stdout, stderr)"""
        out, err = io.StringIO(), io.StringIO()
        effect = {"side_effect": raw} if isinstance(raw, BaseException) else {"return_value": raw}
        with mock.patch.object(cli, "fetch_raw", **effect) as self.fetch, \
                mock.patch.object(cli, "on_gateway", return_value=False), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main([*base, *args])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def state(self, *args, raw=BOTH, **kw):
        return self.run_cli("--state", str(self.file), *args, raw=raw, **kw)


class FilterTests(Cli):
    def test_peer_filters_output_and_exit_status(self):
        self.assertEqual(self.run_cli(raw=ONE)[0], 1)
        code, out, _ = self.run_cli("--peer", "BRANCH01", "--brief", raw=ONE)
        self.assertEqual(code, 0)
        self.assertNotIn("branch02", out)
        self.assertIn("Peers up: 1/1 (1 not shown)", out)
        self.assertEqual(self.run_cli("--peer", PEER, "--peer", PEER2, raw=ONE)[0], 1)

    def test_ignore(self):
        code, out, err = self.run_cli("--ignore", PEER2, "--json", raw=ONE)
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertEqual([p["ip"] for p in data["peers"]], [PEER])
        self.assertEqual(data["hidden"], 1)

    def test_typo_is_an_error_for_peer_and_a_note_for_ignore(self):
        code, out, err = self.run_cli("--peer", "branch1")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("'branch1' is not a peer of this gateway", err)
        self.assertIn("branch01 (198.51.100.20)", err)
        code, _, err = self.run_cli("--ignore", "branch1")
        self.assertEqual(code, 0)
        self.assertIn("branch1", err)

    def test_same_peer_in_both_is_an_error(self):
        code, _, err = self.run_cli("--peer", "branch01", "--ignore", PEER)
        self.assertEqual(code, 2)
        self.assertIn("both --peer and --ignore", err)

    def test_named_peer_outside_the_policy_counts(self):
        raw = capture([T1, tunnel("192.0.2.9", "x", "0.0.0.0/0", "0.0.0.0/0", "Negotiating")])
        self.assertEqual(self.run_cli("--peer", "192.0.2.9", raw=raw)[0], 1)


class StateTests(Cli):
    def test_baseline_then_silence_then_changes(self):
        code, out, err = self.state()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("first run", out)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.assertEqual(self.state(), (0, "", ""))
        code, out, _ = self.state(raw=ONE)
        self.assertEqual(code, 1)
        self.assertIn("branch02 (198.51.100.30): UP -> DOWN", out)
        self.assertNotIn("branch01", out)
        self.assertEqual(self.state(raw=ONE), (1, "", ""))
        self.assertIn("branch02 (198.51.100.30): DOWN -> UP", self.state()[1])

    def test_rekey_is_no_change(self):
        self.state()
        again = BOTH.replace("Nov 7 01:14:34", "Nov 7 01:30:00").replace("MSA: 1", "MSA: 2")
        self.assertEqual(self.state(raw=again), (0, "", ""))

    def test_first_run_names_what_is_not_up(self):
        self.assertIn("branch02 (198.51.100.30): DOWN", self.state(raw=ONE)[1])

    def test_added_and_removed(self):
        self.state(raw=capture([T1], peers=(PEER,)))
        self.assertIn("branch02 (198.51.100.30): new peer, DOWN", self.state(raw=ONE)[1])
        self.assertIn("branch02 (198.51.100.30): removed", self.state(raw=capture([T1], peers=(PEER,)))[1])
        self.assertEqual(self.state(raw=capture([T1], peers=(PEER,)))[1], "")

    def test_unreachable_once_then_recovery_with_what_changed(self):
        self.state()
        down = CollectError("could not collect from admin@203.0.113.10: timed out")
        code, out, err = self.state(raw=down)
        self.assertEqual((code, err), (2, ""))
        self.assertIn("timed out", out)
        self.assertEqual(self.state(raw=CollectError("other words")), (2, "", ""))
        code, out, _ = self.state(raw=ONE)
        self.assertEqual(code, 1)
        self.assertIn("answers again", out)
        self.assertIn("branch02 (198.51.100.30): UP -> DOWN", out)

    def test_unreachable_on_the_first_run(self):
        code, out, _ = self.state(raw=CollectError("no route"))
        self.assertEqual(code, 2)
        self.assertIn("no route", out)
        out = self.state()[1]
        self.assertIn("answers again", out)
        self.assertIn("first run", out)

    def test_incomplete_data_is_not_a_change_of_peers(self):
        self.state()
        for raw, word in ((capture([T1, T2], routing="fw: table not found"), "policy"),
                          (capture(tlist="Error: vpnd is not running"), "tunnel list")):
            code, out, _ = self.state(raw=raw)
            self.assertEqual(code, 2)
            self.assertIn(word, out)
            self.assertNotIn("removed", out)
            self.assertNotIn("DOWN", out)
            self.assertIn("answers again", self.state()[1])

    def test_real_output_of_every_version_is_complete(self):
        # The summary under the tunnels is worded differently on R82.20.
        for i, name in enumerate(("r82_mesh", "r8120_mesh", "r8220_mesh", "lab_one_up", "diag/baseline", "diag/ike-dh")):
            code, out, _ = self.state(raw=(FIX / f"{name}.txt").read_text(), base=(f"192.0.2.{i}", "-u", "a"))
            self.assertIn("first run: status saved", out, name)
            self.assertNotEqual(code, 2, name)
        self.assertIn("no data", self.state(raw=BOTH.replace("(2) Site-to-Site tunnels are up:",
                                                             "cpvpn: timed out: vpn tu tlist"))[1])

    def test_filter_changes_lose_and_invent_nothing(self):
        self.state("--peer", "branch01", raw=ONE)
        self.assertEqual(self.state(raw=ONE)[1], "")            # branch02 is not "new"
        self.assertEqual(self.state("--ignore", "branch02")[1], "")
        self.assertIn("branch02 (198.51.100.30): DOWN -> UP", self.state()[1])
        only = capture([T1], peers=(PEER,))
        self.assertEqual(self.state("--peer", "branch01", raw=only)[1], "")
        self.assertIn("branch02 (198.51.100.30): removed", self.state(raw=only)[1])
        self.assertEqual(self.state("--peer", "branch01")[1], "")
        self.assertIn("branch02 (198.51.100.30): new peer, UP", self.state()[1])

    def test_named_peer_that_is_removed(self):
        self.state()
        only = capture([T1], peers=(PEER,))
        code, out, _ = self.state("--peer", "branch02", "--peer", "branch01", raw=only)
        self.assertEqual(code, 2)
        self.assertIn("branch02 (198.51.100.30): removed", out)
        code, out, err = self.state("--peer", "branch02", "--peer", "branch01",
                                    raw=capture([], peers=(PEER,)))
        self.assertEqual(code, 2)
        self.assertIn("branch02", err)
        self.assertIn("branch01 (198.51.100.20): UP -> DOWN", out)  # not blinded by the other

    def test_json(self):
        data = json.loads(self.state("--json")[1])
        self.assertEqual(data["changes"][0]["type"], "first_run")
        self.assertEqual(self.state("--json")[1], "")
        data = json.loads(self.state("--json", raw=ONE)[1])
        self.assertEqual(data["host"], GW)
        self.assertEqual(data["changes"], [{"type": "status", "ip": PEER2, "name": "branch02",
                                            "from": "UP", "to": "DOWN"}])

    def test_several_gateways_in_one_file(self):
        self.state()
        self.assertIn("first run", self.state(raw=ONE, base=("203.0.113.99", "-u", "admin"))[1])
        self.assertIn("first run", self.state(base=(GW, "-u", "admin", "-p", "2222"))[1])
        self.assertEqual(self.state()[1], "")

    def test_bad_files_are_never_overwritten(self):
        for text, word in (("", "damaged"), ("{", "damaged"), ("[]", "damaged"), ('{"a": 1}', "damaged"),
                           ('{"format": 1, "gateways": {"203.0.113.10": {"peers": 3}}}', "damaged"),
                           ('{"format": 99, "gateways": {}}', "newer")):
            self.file.write_text(text)
            code, out, err = self.state()
            self.assertEqual((code, out), (2, ""), text)
            self.assertIn(word, err)
            self.assertEqual(self.file.read_text(), text)
            self.assertFalse(self.fetch.called)

    def test_unwritable_place(self):
        self.file = self.dir / "none" / "state.json"
        code, out, err = self.state()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("none", err)

    def test_what_makes_no_sense_is_rejected(self):
        for args in (("--watch", "5"), ("--from-file", "x"), ("--brief",)):
            code, _, err = self.state(*args)
            self.assertEqual(code, 2)
            self.assertIn("--state", err)

    def test_symlink_stays(self):
        real = self.dir / "real.json"
        self.file.symlink_to(real)
        self.state()
        self.assertTrue(self.file.is_symlink())
        self.assertTrue(real.is_file())

    def test_lock(self):
        self.state()
        with open(str(self.file) + ".lock", "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            with mock.patch.object(state, "LOCK_SECONDS", 0.2):
                code, out, err = self.state(raw=ONE)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("another run", err)
        self.assertIn("UP -> DOWN", self.state(raw=ONE)[1])

    def test_an_older_look_does_not_undo_a_newer_one(self):
        self.state()
        with mock.patch.object(state.time, "time", side_effect=[1000.0] + [state.time.time() + 5] * 9):
            self.assertEqual(self.state(raw=ONE)[1], "")
        self.assertIn("UP -> DOWN", self.state(raw=ONE)[1])


class HostTests(Cli):
    def setUp(self):
        super().setUp()
        (self.dir / "config" / "cp-vpn").mkdir(parents=True)
        self.ini = self.dir / "config" / "cp-vpn" / "gateways.ini"
        self.ini.write_text(f"[hq]\nhost = {GW}\nuser = fred\nport = 2222\nidentity = ~/k\n")

    def target(self, *argv):
        code, _, err = self.run_cli(base=argv)
        self.assertTrue(self.fetch.called, err)
        t = self.fetch.call_args[0][0]
        return t.host, t.user, t.port, t.identity

    def test_host_option(self):
        self.assertEqual(self.target("--host", GW, "-u", "a")[:2], (GW, "a"))
        self.assertEqual(self.target(GW, "--host", GW, "-u", "a")[0], GW)
        code, _, err = self.run_cli(base=(GW, "--host", "203.0.113.99", "-u", "a"))
        self.assertEqual(code, 2)
        self.assertIn("--host", err)

    def test_section_name(self):
        full = (GW, "fred", 2222, "~/k")
        for argv in (("hq",), ("--host", "HQ")):
            self.assertEqual(self.target(*argv), full)
        self.assertEqual(self.target("hq", "-u", "a", "-p", "22", "-i", "z"), (GW, "a", 22, "z"))
        with mock.patch.dict(os.environ, {"CP_VPN_HOST": "hq", "CP_VPN_USER": "env"}):
            self.assertEqual(self.target(), full)
        self.assertEqual(self.target("other.example.com", "-u", "a"), ("other.example.com", "a", 22, None))

    def test_address_never_needs_the_file(self):
        self.ini.write_text("broken")
        self.assertEqual(self.target(GW, "-u", "a")[0], GW)
        code, _, err = self.run_cli(base=("hq", "-u", "a"))
        self.assertEqual(code, 2)
        self.assertIn("gateways.ini", err)

    def test_diagnose_takes_a_section_name(self):
        args = cli.parse_diagnose_args(["branch01", "--host", "hq"])
        self.assertEqual((args.host, args.user, args.port), (GW, "fred", 2222))

    def test_state_is_the_same_by_name_or_address(self):
        self.state(base=("hq",))
        self.assertEqual(self.state(base=(GW, "-u", "fred", "-p", "2222"))[1], "")


class MissingData(unittest.TestCase):
    """0 must mean that every peer is up, not that nothing came back."""

    def status(self, raw):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "cap.txt"
            f.write_text(raw)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["--from-file", str(f), "--json"])
            return code, err.getvalue()

    def test_an_empty_capture_is_an_error(self):
        code, err = self.status("")
        self.assertEqual(code, 2)
        self.assertIn("no VPN policy", err)

    def test_a_missing_tunnel_list_is_an_error(self):
        raw = (Path(__file__).parent / "fixtures" / "r8220_mesh.txt").read_text()
        head, rest = raw.split("@@CPVPN@@ tlist\n", 1)
        code, err = self.status(head + "@@CPVPN@@ tlist\n@@CPVPN@@" + rest.split("@@CPVPN@@", 1)[1])
        self.assertEqual(code, 2)
        self.assertIn("no complete tunnel list", err)

    def test_a_gateway_without_tunnels_is_not(self):
        # All that "vpn tu tlist" prints on R81.20 and R82 when no tunnel is up.
        raw = (Path(__file__).parent / "fixtures" / "r82_mesh.txt").read_text()
        head, rest = raw.split("@@CPVPN@@ tlist\n", 1)
        raw = head + "@@CPVPN@@ tlist\nThere are no tunnels.\n@@CPVPN@@" + rest.split("@@CPVPN@@", 1)[1]
        self.assertEqual(self.status(raw), (1, ""))

    def test_a_complete_capture_is_not(self):
        raw = (Path(__file__).parent / "fixtures" / "lab_one_up.txt").read_text()
        self.assertEqual(self.status(raw), (0, ""))


if __name__ == "__main__":
    unittest.main()
