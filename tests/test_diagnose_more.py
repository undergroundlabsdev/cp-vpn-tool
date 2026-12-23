# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""diagnose --all, --message, --mtu and --anonymize, new in 1.2.0."""
from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cp_vpn import cli
from cp_vpn.anonymize import anonymize
from cp_vpn.collect import Target, add_section, mtu_script, split_sections
from cp_vpn.diagnose import Capture, diagnose, mtu_source
from cp_vpn.message import remote_message
from cp_vpn.model import build
from tests import not_on_check_point

FIX = Path(__file__).parent / "fixtures"
DIAG = FIX / "diag"
IP, NAME = "10.50.101.101", "cpvpn-diag-peer01"
ALL = sorted(DIAG.glob("*.txt"))


def text(name):
    return (DIAG / f"{name}.txt").read_text()


def run(*argv, fetch=None, mtu=None):
    out, err = io.StringIO(), io.StringIO()
    with tempfile.TemporaryDirectory() as d, \
            mock.patch.dict(os.environ, {"HOME": d, "PATH": os.environ["PATH"]}, clear=True), \
            mock.patch.object(cli, "on_gateway", return_value=False), \
            mock.patch.object(cli, "fetch_diag", return_value=fetch) as f, \
            mock.patch.object(cli, "fetch_mtu", return_value=mtu) as m, \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(["diagnose", *argv])
        except SystemExit as e:
            code = e.code
    run.fetch, run.mtu = f, m
    return code, out.getvalue(), err.getvalue()


TWO_DOWN = text("ike-dh").replace(
    "@@CPVPN@@ ikev2trace",
    "<c633641e, c633641e; c633641e, 00000000, 00000000, 00000006, 00000001, c633641e, c633641e>\n"
    "@@CPVPN@@ gateways\n198.51.100.30 branch02\n@@CPVPN@@ ikev2trace")
HOST = ("--host", "203.0.113.10", "-u", "admin")


class AllTests(unittest.TestCase):
    def test_every_peer_that_is_not_up_from_one_collection(self):
        code, out, err = run("--all", *HOST, fetch=TWO_DOWN)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(run.fetch.call_count, 1)
        self.assertIn("Peers up: 0/2", out)
        self.assertIn("Diffie-Hellman group mismatch", out)
        self.assertIn("branch02 (198.51.100.30)  DOWN", out)
        self.assertNotIn("Evidence", out)

    def test_from_file_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "c"
            f.write_text(TWO_DOWN)
            code, out, _ = run("--all", "--from-file", str(f), "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual((data["peers"], len(data["not_up"])), (2, 2))
        self.assertIn("evidence", data["not_up"][0])
        self.assertNotIn("facts", data["not_up"][0])

    def test_nothing_down(self):
        code, out, _ = run("--all", "--from-file", str(DIAG / "baseline.txt"))
        self.assertEqual((code, out), (0, "Peers up: 1/1\n"))

    def test_debug_records_once(self):
        code, _, err = run("--all", *HOST, "--debug", "5", fetch=TWO_DOWN)
        self.assertEqual((code, run.fetch.call_count), (1, 1))
        self.assertIn("every peer that is not up", err)

    def test_all_or_one_peer(self):
        for argv in ((), ("--all", IP), ("--all", "--message"), ("--all", "--mtu", "10.1.1.1")):
            self.assertEqual(run(*argv, *HOST)[0], 2, argv)

    def test_same_result_as_one_at_a_time(self):
        for f in ALL:
            raw = f.read_text()
            self.assertEqual(Capture(raw).diagnose(IP), diagnose(raw, IP))


class MessageTests(unittest.TestCase):
    def message(self, name, peer=IP):
        return remote_message(diagnose(text(name), peer))

    def test_from_their_side(self):
        for f in ALL:
            m = remote_message(diagnose(f.read_text(), IP))
            for wrong in ("the peer", "this gateway", "--debug", "--save-raw", "None"):
                self.assertNotIn(wrong, m, f.name)

    def test_offers(self):
        m = self.message("ike-dh")
        self.assertRegex(m, r"We offer: +AES-256, HMAC-SHA2-256, Group 19")
        self.assertRegex(m, r"You offer: +AES-256, HMAC-SHA2-256, Group 14")
        self.assertIn("Set the phase 1 Diffie-Hellman group to Group 19", m)
        self.assertIn("(10.50.104.144)", m)
        self.assertIn("10.50.101.101", m)
        self.assertRegex(m, r"2026-12-20 07:06:53 \(UTC-05:00\)")

    def test_subnets_are_turned_round(self):
        m = self.message("subnet")
        self.assertRegex(m, r"We asked for: +10\.50\.184\.0/24 on our side, 10\.131\.101\.0/24 on yours")
        self.assertRegex(m, r"You asked for: +10\.50\.184\.0/24 on our side, 10\.131\.102\.0/24 on yours")
        self.assertIn("10.131.101.0/24 on your side (local), 10.50.184.0/24 on our side (remote)", m)

    def test_unknown_offer_is_not_invented(self):
        raw = re.sub(r'(?s)<Exchange serial="\d+" Peer="[^"]*" Dir="Inbound".*?</Exchange>\n', "",
                     text("ike-encryption"))
        d = diagnose(raw, IP)
        m = remote_message(d)
        if "We offer" in m and not d.facts.theirs:
            self.assertRegex(m, r"You offer: +not known")
        self.assertNotIn("Set the phase", m)

    def test_no_answer_and_key(self):
        self.assertIn("UDP 500 and 4500", self.message("peer-down"))
        m = self.message("wrong-psk")
        self.assertIn("shared secret", m)
        self.assertIn("IKE ID", m)

    def test_version(self):
        self.assertRegex(self.message("ike-version"), r"We use: +IKEv\d")

    def test_cli(self):
        code, out, _ = run(IP, "--message", "--from-file", str(DIAG / "ike-dh.txt"))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("Subject: "))
        code, out, err = run(IP, "--message", "--from-file", str(DIAG / "traffic-both-ways.txt"))
        self.assertEqual((code, out), (0, ""))
        self.assertIn("tunnel is up", err)
        self.assertEqual(run(IP, "--message", "--json", "--from-file", str(DIAG / "ike-dh.txt"))[0], 2)


def mtu_section(*lines):
    return "host: 10.131.101.1\nsource: 10.50.184.1\n" + "\n".join(lines) + "\n"


class MtuTests(unittest.TestCase):
    UP = text("traffic-both-ways")

    def outcome(self, *lines, raw=None):
        return diagnose(add_section(raw or self.UP, "mtu", mtu_section(*lines)), IP)

    def test_host_must_be_an_address(self):
        for bad in ("a.example", "1.1.1.1;reboot", "$(id)", "-f", "1.1.1.1 -f", "::1", "1.1.1", "01.1.1.1"):
            code, _, err = run(IP, f"--mtu={bad}", *HOST, fetch=self.UP)
            self.assertEqual(code, 2, bad)
            self.assertFalse(run.mtu.called)
            with self.assertRaises(ValueError):
                mtu_script(bad, "")
        self.assertEqual(run(IP, "--mtu", "10.1.1.1", "--from-file", str(DIAG / "mtu.txt"))[0], 2)

    def test_full_size(self):
        d = self.outcome("size 100: ok", "size 1500: ok")
        self.assertTrue(any("1500 bytes" in e and "get through" in e for e in d.evidence))
        self.assertTrue(any("only" in e for e in d.evidence))
        self.assertNotIn("may", d.cause)

    def test_reported_limit_is_no_fault(self):
        d = self.outcome("size 100: ok", "size 1500: too big", "size 1438: ok", "size 1439: too big")
        self.assertTrue(any("1438" in e and "reported as too big" in e for e in d.evidence))
        self.assertIn("no problem found", d.cause)

    def test_silent_loss(self):
        d = self.outcome("size 100: ok", "size 1500: no reply", "size 1400: ok", "size 1401: no reply")
        self.assertIn("larger than 1400 bytes", d.cause)
        self.assertIn("1360", d.fix)
        self.assertEqual(d.status, "UP")

    def test_no_small_reply_or_cut_short(self):
        self.assertTrue(any("cannot tell" in e for e in self.outcome("size 100: no reply").evidence))
        self.assertTrue(any("cannot tell" in e for e in self.outcome("error: ping not found").evidence))
        d = self.outcome("size 100: ok", "size 1500: no reply", "size 800: ok", "stopped: time")
        self.assertTrue(any("between 800 and 1499" in e for e in d.evidence), d.evidence)

    def test_host_outside_the_domain(self):
        raw = add_section(self.UP, "mtu", "host: 192.0.2.1\nsource: \nsize 100: ok\nsize 1500: ok\n")
        self.assertTrue(any("not in the subnets" in e for e in diagnose(raw, IP).evidence))

    def test_source_is_an_inside_address(self):
        raw = add_section(self.UP, "addresses",
                          "2: eth0    inet 10.50.104.144/24 brd x scope global eth0\n"
                          "3: eth1    inet 10.50.184.1/24 brd x scope global eth1\n")
        self.assertEqual(mtu_source(raw), "10.50.184.1")
        self.assertEqual(mtu_source(self.UP), "")

    def test_cli_runs_it_only_when_asked(self):
        run(IP, *HOST, fetch=self.UP)
        self.assertFalse(run.mtu.called)
        code, out, _ = run(IP, *HOST, "--mtu", "10.131.101.1", fetch=self.UP,
                           mtu=mtu_section("size 100: ok", "size 1500: ok"))
        self.assertEqual(code, 0)
        self.assertEqual(run.mtu.call_args[0][1:], ("10.131.101.1", ""))
        self.assertIn("1500 bytes", out)

    @not_on_check_point
    def test_script(self):
        """The real script with a ping that lets through up to `limit` bytes."""
        for limit, how, small in ((1438, "echo 'ping: local error: Message too long, mtu=1438'; exit 1", 1),
                                  (1400, "echo '1 packets transmitted, 0 received, 100% packet loss, time 0ms'; exit 1", 1),
                                  (9000, "exit 1", 1), (0, "exit 1", 0)):
            with tempfile.TemporaryDirectory() as d:
                stub = Path(d) / "ping"
                stub.write_text('#!/bin/bash\necho "$*" >> "%s/calls"\n'
                                'while [ $# -gt 1 ]; do [ "$1" != -s ] || s=$2; shift; done\n'
                                'if [ $((s + 28)) -le %d ]; then echo "1 packets transmitted, 1 received, '
                                '0%% packet loss, time 0ms"; else %s; fi\n' % (d, limit, how))
                stub.chmod(0o755)
                p = subprocess.run(["bash", "-s"], input=mtu_script("10.131.101.1", "10.50.184.1"),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                                   env={"PATH": d + ":" + os.environ["PATH"]}, timeout=60)
                calls = (Path(d) / "calls").read_text().splitlines()
            sec = split_sections(p.stdout)["mtu"]
            d_ = diagnose(add_section(self.UP, "mtu", sec), IP)
            if limit in (1438, 1400):
                self.assertTrue(any(str(limit) in e for e in d_.evidence), (sec, d_.evidence))
            self.assertEqual("size 100: ok" in sec, bool(small))
            self.assertLessEqual(len(calls), 27)
            self.assertTrue(all("-M do" in c and "-I 10.50.184.1" in c and c.endswith("10.131.101.1") for c in calls))


class AnonymizeTests(unittest.TestCase):
    CAPTURES = ALL + [FIX / f"{n}.txt" for n in
                      ("lab_one_up", "r8120_mesh", "r8220_mesh", "r82_mesh", "r82_lab_up", "r8120_lab_up")]

    @staticmethod
    def secrets(raw):
        """Every address, in dotted and hex form, and every name in the capture."""
        ips = set(re.findall(r"(?<![\d.])\d+\.\d+\.\d+\.\d+(?![\d.])", raw)) - {"0.0.0.0", "255.255.255.255"}
        ips = {i for i in ips if all(int(x) < 256 for x in i.split(".")) and not 224 <= int(i.split(".")[0]) < 240}
        sec = split_sections(raw)
        for first, last, gw in re.findall(r"<(\w{8}), (\w{8}); (\w{8}),", sec.get("routing", "")):
            ips |= {str(ipaddress.ip_address(int(x, 16))) for x in (first, last, gw)}
        ips = {i for i in ips if not ipaddress.ip_address(i).is_multicast}
        hexes = {"%08x" % int(ipaddress.ip_address(i)) for i in ips} - {"00000000", "ffffffff"}
        names = {p.name for p in build(raw).peers if p.name}
        names |= {c for p in build(raw).peers for c in p.communities if not c.startswith("community #")}
        names |= set(re.findall(r'Peer="([^"]+)"|found fwobj: (\S+)', raw) and
                     [x for m in re.findall(r'Peer="([^"]+)"|found fwobj: (\S+)', raw) for x in m if x])
        host = sec["hostname"].strip()
        return ips, hexes, names | ({host} if len(host) > 2 else set())

    def test_nothing_leaks(self):
        for f in self.CAPTURES:
            raw = f.read_text()
            out = anonymize(raw)
            ips, hexes, names = self.secrets(raw)
            for ip in ips:
                self.assertNotRegex(out, r"(?<![\d.])%s(?![\d.])" % re.escape(ip), f.name)
            low = out.lower()
            for h in hexes | {n.lower() for n in names}:
                self.assertNotIn(h, low, f.name)

    def test_same_diagnosis(self):
        for f in ALL:
            raw = f.read_text()
            out = anonymize(raw)
            a = diagnose(raw, IP)
            peer = [p.ip for p in build(raw).peers].index(IP)
            b = diagnose(out, build(out).peers[peer].ip)
            self.assertEqual((a.status, a.stage, a.cause, a.fix, a.candidates),
                             (b.status, b.stage, b.cause, b.fix, b.candidates), f.name)
            self.assertEqual(len(a.evidence), len(b.evidence), f.name)
            strip = [re.sub(r"\d+\.\d+\.\d+\.\d+", "IP", e) for e in a.evidence]
            self.assertEqual(strip, [re.sub(r"\d+\.\d+\.\d+\.\d+", "IP", e) for e in b.evidence], f.name)

    def test_same_status(self):
        def shape(raw):
            s = build(raw)
            return sorted((p.status, len(p.tunnels), len(p.ike_sas), len(p.communities), bool(p.name),
                           [c.split("/")[1] for c in p.remote_domain],
                           p.subnet_pairs and (p.subnet_pairs.up, p.subnet_pairs.total)) for p in s.peers), s.counters
        for f in self.CAPTURES:
            raw = f.read_text()
            self.assertEqual(shape(raw), shape(anonymize(raw)), f.name)

    def test_consistent_and_different_each_time(self):
        out = anonymize(text("ike-dh"))
        (p,) = build(out).peers
        self.assertIn(f"<peerIP>{p.ip}</peerIP>", out)
        self.assertIn(f"received ipaddr {p.ip}", out)
        self.assertIn(f"{p.name}", split_sections(out)["ikev2trace"])
        self.assertGreater(len({build(anonymize(text("ike-dh"))).peers[0].ip for _ in range(8)}), 1)

    def test_what_is_not_known_is_dropped(self):
        raw = text("ike-dh").replace(
            "   <Payload Type=\"Notify\"",
            "   <Payload Type=\"IDi\" Next=\"x\">\n    <Data>vpn.secret.example</Data>\n   </Payload>\n"
            "   <Payload Type=\"Notify\"", 1)
        raw = raw.replace("My Proposal List", "Contact bob@secret.example about 0a326565\nMy Proposal List", 1)
        raw = raw.replace("@@CPVPN@@ ike\n", "@@CPVPN@@ later\nsecret.example\n@@CPVPN@@ ike\n")
        raw = raw.replace("@@CPVPN@@ version\nCheck Point Gaia R82.20", "@@CPVPN@@ version\nsecret.example")
        out = anonymize(raw)
        self.assertNotIn("secret.example", out)
        self.assertIn('Type="IDi"', out)

    def test_wide_and_odd_ranges_keep_their_shape(self):
        routes = ("<00000000, ffffffff; c6336414, 0, 0, 00000005, 1, 0, 0>\n"
                  "<0a000000, 0affffff; c6336414, 0, 0, 00000005, 1, 0, 0>\n"
                  "<0a01010a, 0a010114; c6336414, 0, 0, 00000005, 1, 0, 0>\n")
        raw = re.sub(r"(?s)@@CPVPN@@ routing\n.*?@@CPVPN@@ ikev2trace",
                     "@@CPVPN@@ routing\n" + routes.replace(", 0, 0, ", ", 00000000, 00000000, ")
                     + "@@CPVPN@@ ikev2trace", text("ike-dh"))
        for _ in range(5):
            (p,) = [p for p in build(anonymize(raw)).peers if len(p.remote_domain) > 1]
            self.assertEqual([c.split("/")[1] for c in p.remote_domain],
                             [c.split("/")[1] for c in next(q for q in build(raw).peers if q.ip == "198.51.100.20").remote_domain])

    def test_cli(self):
        self.assertEqual(run(IP, "--anonymize", "--from-file", str(DIAG / "ike-dh.txt"))[0], 2)
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "out"
            code, out, err = run(IP, "--from-file", str(DIAG / "ike-dh.txt"), "--save-raw", str(f), "--anonymize")
            self.assertEqual(code, 1)
            self.assertIn(IP, out)  # only the file is changed
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
            alias = build(f.read_text()).peers[0].ip
            self.assertIn(alias, err)
            self.assertNotIn(IP, f.read_text())
            self.assertEqual(run(alias, "--from-file", str(f))[0], 1)


if __name__ == "__main__":
    unittest.main()
