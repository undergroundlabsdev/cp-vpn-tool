# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""--cplog: changes that --state finds, as logs for SmartLog."""
from __future__ import annotations

import json
import subprocess
import time
import unittest
from unittest import mock

from cp_vpn import cli, cplog
from cp_vpn.collect import MARKER, CollectError, Target
from cp_vpn.model import build

from .test_filters_state import BOTH, GW, ONE, PEER, PEER2, T1, Cli, capture

COMMUNITIES = "(\n\t: (Branch-VPN\n\t:id (5)\n\t)\n)"
POLICY = """(
\t: (net-1
\t\t:type (network)
\t\t:ipaddr (192.0.2.0)
\t)
\t: (mgmt-1
\t\t:type (host)
%s\t\t:ipaddr (192.0.2.50)
\t)
)
"""
PRIMARY = "\t\t:primary_management (true)\n"


def change(kind="status", **kw):
    c = {"type": kind, "ip": PEER, "name": "branch01", "communities": ["Branch-VPN"], "from": "UP", "to": "DOWN"}
    c.update(kw)
    return c


class TextTests(unittest.TestCase):
    snap = build(BOTH)

    def one(self, c, snap=None, host=GW):
        found, = cplog.logs([c], snap or self.snap, host)
        return found

    def test_all_there_is_to_know(self):
        self.assertEqual(self.one(change()), {
            "severity": "high",
            "action": "Unless the tunnel is just idle, run: cp-vpn diagnose 198.51.100.20",
            "message": "VPN tunnel to 198.51.100.20 (branch01) is DOWN, was UP. Community: Branch-VPN. "
                       "Gateway: gw-hq (203.0.113.10). Seen at 2026-11-07 01:38:38 -0500."})

    def test_unknown_names_are_left_out(self):
        text = self.one(change(name="", communities=[]))["message"]
        self.assertTrue(text.startswith("VPN tunnel to 198.51.100.20 is DOWN, was UP. Gateway: "), text)

    def test_each_kind(self):
        for c, severity, words in (
                (change(to="UP", **{"from": "DOWN"}), "low", "is UP, was DOWN"),
                (change(to="PARTIAL"), "medium", "is PARTIAL (some"),
                (change(to="IKE-ONLY"), "medium", "is IKE-ONLY (phase 1"),
                (change("added"), "high", "is new in the policy. Its tunnel is DOWN"),
                (change("removed"), "medium", "is no longer in the policy. Its tunnel was UP. Community: Branch-VPN."),
                ({"type": "reachable", "since": "2026-11-07T01:00:05-05:00"}, "medium",
                 "no data since 2026-11-07 01:00:05. Gateway: gw-hq (203.0.113.10)")):
            found = self.one(c)
            self.assertEqual(found["severity"], severity, c)
            self.assertIn(words, found["message"])

    def test_no_log_for_the_first_run(self):
        self.assertEqual(cplog.logs([{"type": "first_run", "peers": []}], self.snap, GW), [])

    def test_a_host_name_is_not_shown_as_the_address(self):
        self.snap.address, before = "", self.snap.address
        try:
            self.assertIn("Gateway: gw-hq. ", self.one(change(), host="hq.example.com")["message"])
            self.assertIn("Gateway: gw-hq (203.0.113.10). ", self.one(change(), host=GW)["message"])
        finally:
            self.snap.address = before

    def test_long_and_hostile_names(self):
        bad = "--x $(touch /tmp/x)\n`id`'\";\x1b[31m\x07" + "\u00e9" * 3000
        found = self.one(change(name=bad, communities=[bad] * 9))
        text = found["message"]
        self.assertLessEqual(len(text.encode()), cplog.MAX_BYTES)
        for word in ("198.51.100.20 (", "is DOWN, was UP. Community: ", "Gateway: gw-hq (203.0.113.10). Seen at"):
            self.assertIn(word, text)
        self.assertFalse([c for c in text if ord(c) < 32 or ord(c) == 127])

    def test_many_changes_end_in_a_summary(self):
        many = [change(ip=f"198.51.100.{i}", to="UP", **{"from": "DOWN"}) for i in range(1, 200)] + [change(ip="192.0.2.1")]
        found = cplog.logs(many, self.snap, GW)
        self.assertEqual(len(found), cplog.MAX_LOGS)
        self.assertIn("192.0.2.1 ", found[0]["message"])  # the worst first
        last = found[-1]["message"]
        self.assertIn("181 more VPN changes", last)
        self.assertRegex(last, r"and \d+ more\. Gateway: gw-hq \(203\.0\.113\.10\)")
        self.assertLessEqual(len(last.encode()), cplog.MAX_BYTES)


class CplogCli(Cli):
    """Runs the real script in bash, with a stand-in for send_cplog."""

    def setUp(self):
        super().setUp()
        self.bin, self.fw = self.dir / "bin", self.dir / "fw1"
        (self.fw / "database").mkdir(parents=True)
        (self.fw / "conf").mkdir()
        self.bin.mkdir()
        self.policy(POLICY % PRIMARY)
        self.stub("cpprod_util", "echo 0")
        self.tool()
        self.scripts = 0
        self.broken = None

    def stub(self, name, body):
        f = self.bin / name
        f.write_text("#!/bin/bash\n" + body + "\n")
        f.chmod(0o755)

    def tool(self, body="exit 0"):
        self.stub("send_cplog", f'printf "%s\\0" "$@" END >> {self.dir}/calls\n' + body)

    def policy(self, text):
        (self.fw / "database" / "netobj_objects.C").write_text(text)

    def calls(self):
        f = self.dir / "calls"
        words = f.read_text().split("\0")[:-1] if f.exists() else []
        if f.exists():
            f.write_text("")
        out, one = [], []
        for w in words:
            if w == "END":
                out.append(one)
                one = []
            else:
                one.append(w)
        return out

    def gateway(self, t, script, seconds=0):
        self.scripts += 1
        if self.broken:
            raise self.broken
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "FWDIR": str(self.fw)}
        return subprocess.run(["bash", "-s"], input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, env=env).stdout

    def cplog(self, *args, option="--cplog", **kw):
        with mock.patch.object(cplog, "fetch_raw", self.gateway):
            return self.state(option, *args, **kw)

    def entry(self):
        return json.loads(self.file.read_text())["gateways"][GW]["cplog"]


class CliTests(CplogCli):
    def test_only_changes_are_logged(self):
        code, _, err = self.cplog()
        self.assertEqual((code, err, self.calls()), (0, "", []))
        self.assertEqual(self.cplog(), (0, "", ""))
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.scripts, 1)  # the first run looks whether it can log
        code, out, err = self.cplog(raw=ONE)
        self.assertEqual((code, err), (1, ""))
        self.assertIn("UP -> DOWN", out)
        call, = self.calls()
        self.assertEqual(call[:8], ["--ip", "192.0.2.50", "--severity", "high", "--channel", "cp-vpn",
                                    "--action", "Unless the tunnel is just idle, run: cp-vpn diagnose 198.51.100.30"])
        self.assertTrue(call[8].startswith("VPN tunnel to 198.51.100.30 (branch02) is DOWN, was UP. Gateway: "), call)
        self.assertEqual(len(call), 9)
        self.assertEqual(self.cplog(raw=ONE), (1, "", ""))
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.entry()["waiting"], [])

    def test_community_also_of_a_removed_peer(self):
        named = BOTH.replace(f"{MARKER} communities\n", f"{MARKER} communities\n{COMMUNITIES}\n")
        self.assertEqual(build(named).peers[0].communities, ["Branch-VPN"])
        self.cplog(raw=named)
        self.cplog(raw=capture([T1], peers=(PEER,)))
        call, = self.calls()
        self.assertIn(f"VPN peer {PEER2} (branch02) is no longer in the policy", call[8])
        self.assertIn("Community: Branch-VPN.", call[8])

    def test_the_gateway_is_never_taken_for_the_address(self):
        for argv in (["--cplog", GW], ["--cpl", GW], ["--c", GW], [GW, "--cplog"]):
            args = cli.parse_args(["--state", "x", "-u", "a", *argv])
            self.assertEqual((args.host, args.cplog), (GW, ""), argv)
        args = cli.parse_args(["--state", "x", "-u", "a", "--cplog=192.0.2.1", GW])
        self.assertEqual((args.host, args.cplog), (GW, "192.0.2.1"))
        self.assertEqual(self.cplog("192.0.2.1")[0], 2)
        for bad in ("--cplog=x;id", "--cplog=-o"):
            code, _, err = self.cplog(option=bad)
            self.assertEqual(code, 2)
            self.assertIn("not an IPv4 address", err)

    def test_needs_state(self):
        code, _, err = self.run_cli("--cplog")
        self.assertEqual(code, 2)
        self.assertIn("--cplog needs --state", err)

    def test_missing_tool_is_told_once_and_nothing_is_lost(self):
        (self.bin / "send_cplog").unlink()
        code, out, err = self.cplog()
        self.assertEqual(code, 2)
        self.assertIn("first run", out)
        self.assertIn("no send_cplog command", err)
        self.assertEqual(self.cplog(), (2, "", ""))
        code, out, err = self.cplog(raw=ONE)
        self.assertEqual((code, err), (2, ""))
        self.assertIn("UP -> DOWN", out)
        self.assertEqual(self.cplog(raw=ONE), (2, "", ""))
        self.tool()
        code, out, err = self.cplog(raw=ONE)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("works again; logs sent: 1", err)
        self.assertIn("branch02", self.calls()[0][8])
        self.assertEqual(self.cplog(raw=ONE), (1, "", ""))
        self.assertEqual(self.calls(), [])

    def test_only_what_failed_is_sent_again(self):
        self.cplog()
        self.tool('case "$*" in *198.51.100.20*) echo "bad thing" >&2; exit 1 ;; esac')
        code, _, err = self.cplog(raw=capture([]))
        self.assertEqual(code, 2)
        self.assertIn("send_cplog failed (exit status 1): bad thing. Logs that wait to be sent: 1.", err)
        self.assertEqual(len(self.calls()), 2)
        self.tool()
        self.cplog(raw=capture([]))
        call, = self.calls()
        self.assertIn(PEER, call[8])

    def test_a_tool_that_hangs(self):
        self.cplog()
        self.tool("exec sleep 30")
        start = time.monotonic()
        with mock.patch.object(cplog, "CALL_SECONDS", 1), mock.patch.object(cplog, "SEND_SECONDS", 2):
            code, _, err = self.cplog(raw=capture([]))
        self.assertLess(time.monotonic() - start, 6)
        self.assertEqual(code, 2)
        self.assertIn("did not finish in time", err)
        self.assertEqual(len(self.entry()["waiting"]), 2)

    def test_connection_lost_after_some_were_sent(self):
        self.cplog()
        self.broken = CollectError("connection lost", f"{MARKER} cplog\nmanagement: 192.0.2.50\nlog 0: 0 \n")
        code, _, err = self.cplog(raw=capture([]))
        self.assertEqual(code, 2)
        self.assertIn("connection lost", err)
        self.assertEqual(len(self.entry()["waiting"]), 1)

    def test_unreachable_is_logged_on_recovery(self):
        self.cplog()
        code, out, err = self.cplog(raw=CollectError("no route"))
        self.assertEqual((code, err, self.calls()), (2, "", []))
        self.cplog()
        call, = self.calls()
        self.assertIn("can read the VPN status again, after no data since 20", call[8])

    def test_where_the_management_address_comes_from(self):
        def used(option="--cplog"):
            self.cplog(raw=BOTH)
            self.calls()
            _, _, err = self.cplog(raw=ONE, option=option)
            return self.calls()[0][1] if not err else err
        self.assertEqual(used(), "192.0.2.50")
        self.assertEqual(used("--cplog=192.0.2.7"), "192.0.2.7")
        self.policy(POLICY % "")
        self.stub("cpprod_util", "echo 1")
        self.assertEqual(used(), GW)
        self.stub("cpprod_util", "echo 0")
        (self.fw / "conf" / "masters").write_text("[Policy]\nother\n[Log]\nmgmt-1\n[Alert]\nother\n")
        self.assertEqual(used(), "192.0.2.50")

    def test_unknown_management_address_is_not_guessed(self):
        self.policy(POLICY % "")
        code, _, err = self.cplog()
        self.assertEqual((code, self.calls()), (2, []))
        self.assertIn("give it with --cplog=ADDRESS", err)
        self.assertEqual(self.cplog(option="--cplog=192.0.2.7")[0], 0)

    def test_hostile_name_runs_nothing(self):
        names = ((PEER, f"$(touch {self.dir}/pwned)`touch {self.dir}/pwned`'\";touch {self.dir}/pwned"),)
        raw = BOTH.replace(" - branch01 ", f" - {names[0][1]} ")
        self.cplog(raw=raw)
        self.cplog(raw=capture([], names=names))
        self.assertFalse((self.dir / "pwned").exists())
        self.assertTrue(any("$(touch" in c[8] for c in self.calls()))

    def test_json_stays_json(self):
        (self.bin / "send_cplog").unlink()
        self.cplog("--json")
        _, out, _ = self.cplog("--json", raw=ONE)
        self.assertEqual(json.loads(out)["changes"][0]["to"], "DOWN")

    def test_without_the_option_nothing_is_sent(self):
        self.state()
        with mock.patch.object(cplog, "fetch_raw", self.gateway):
            self.state(raw=ONE)
        self.assertEqual((self.calls(), self.scripts), ([], 0))
        self.assertNotIn("cplog", json.loads(self.file.read_text())["gateways"][GW])

    def test_a_run_during_the_sending_does_not_wait_or_send_twice(self):
        self.cplog()
        real, seen = self.gateway, []

        def during(t, script, seconds=0):
            if not seen:
                seen.append(None)
                seen[0] = self.cplog(raw=ONE)      # nothing new, and nothing to send
                self.cplog(raw=capture([]))        # a new change, for later
                self.assertEqual(self.calls(), [])
            return real(t, script, seconds)

        with mock.patch.object(self, "gateway", during):
            self.cplog(raw=ONE)
        self.assertEqual(seen[0], (1, "", ""))
        call, = self.calls()
        self.assertIn("branch02", call[8])
        self.cplog(raw=capture([]))
        call, = self.calls()
        self.assertIn("branch01", call[8])

    def test_interrupted(self):
        self.cplog()
        self.broken = KeyboardInterrupt()
        self.assertEqual(self.cplog(raw=ONE)[0], 2)
        self.broken = None
        self.assertEqual(self.cplog(raw=ONE), (1, "", ""))
        self.assertEqual(len(self.calls()), 1)

    def test_damaged_list_is_an_error(self):
        self.cplog()
        data = json.loads(self.file.read_text())
        data["gateways"][GW]["cplog"]["waiting"] = [{"id": "x"}]
        self.file.write_text(json.dumps(data))
        code, _, err = self.cplog()
        self.assertEqual(code, 2)
        self.assertIn("damaged", err)


class QueueTests(unittest.TestCase):
    ITEM = {"severity": "low", "action": "a", "message": "m"}

    def test_bounded_and_told(self):
        e = {}
        cplog.queue(e, [dict(self.ITEM, message=str(i)) for i in range(cplog.MAX_WAITING + 5)])
        self.assertEqual(len(e["cplog"]["waiting"]), cplog.MAX_WAITING)
        self.assertEqual(e["cplog"]["waiting"][0]["message"], "5")
        claimed, items = cplog.claim(e, 1000)
        told = cplog.settle(e, claimed, cplog.Result([x["id"] for x in items]))
        self.assertIn("5 older logs were dropped", " ".join(told))

    def test_claim_of_a_dead_run_expires(self):
        e = {}
        cplog.queue(e, [self.ITEM])
        self.assertTrue(cplog.claim(e, 1000))
        self.assertIsNone(cplog.claim(e, 1001))
        self.assertTrue(cplog.claim(e, 1001 + cplog.CLAIM_SECONDS))
        self.assertTrue(cplog.claim(e, 5))  # the clock was set back

    def test_send_reports_odd_output(self):
        with mock.patch.object(cplog, "fetch_raw", return_value=f"{MARKER} cplog\n{MARKER} end\n"):
            got = cplog.send(Target("", "", local=True), [dict(self.ITEM, id="1")], "", GW)
        self.assertEqual(got.sent, [])
        self.assertIn("did not say", got.error)


if __name__ == "__main__":
    unittest.main()
