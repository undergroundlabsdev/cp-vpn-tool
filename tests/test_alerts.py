# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""--all-gateways, --confirm, --remind and --why, new in 1.3.0."""
from __future__ import annotations

import contextlib
import io
import json
import threading
import time
from pathlib import Path
from unittest import mock

from cp_vpn import cli, cplog, render, state
from cp_vpn.collect import CollectError
from cp_vpn.diagnose import Capture, in_short
from cp_vpn.model import build

from .test_cplog import CplogCli
from .test_filters_state import BOTH, GW, ONE, PEER, PEER2, T1, Cli, capture

FIX = Path(__file__).parent / "fixtures"
GW2, GW3 = "203.0.113.20", "203.0.113.30"
LOGGED = ONE.replace("@@CPVPN@@ end\n", "") + ("@@CPVPN@@ fwlog\n7Nov2026 1:20:00 keyinst src: 203.0.113.10; dst: "
                                                     "192.0.2.7; peer gateway: 192.0.2.7; scheme:: IKEv2; IKE:: Main\n"
                                                     "records: 7\n@@CPVPN@@ end\n")  # what diagnose gets
ALONE = capture([T1], peers=(PEER,))
IKE_ONLY = ONE.replace("@@CPVPN@@ ike\n", f"@@CPVPN@@ ike\nPeer {PEER2} , branch02 SAs:\n\n\tIKEv2 SA <1a,2b>\n")
NO_ROUTE = CollectError("could not collect from admin@203.0.113.20: no route")


class ConfirmTests(Cli):
    def seen(self, raw, *args):
        return self.state("--confirm", "2", *args, raw=raw)[1]

    def test_told_by_the_second_check(self):
        self.assertIn("first run", self.seen(BOTH))
        self.assertEqual(self.state("--confirm", "2", raw=ONE), (1, "", ""))  # the exit status hides nothing
        self.assertIn("branch02 (198.51.100.30): UP -> DOWN", self.seen(ONE))
        self.assertEqual(self.seen(ONE), "")
        self.assertEqual(self.seen(BOTH), "")
        self.assertIn("DOWN -> UP", self.seen(BOTH))

    def test_a_flap_starts_again(self):
        self.seen(BOTH)
        for raw in (ONE, BOTH, ONE, BOTH):
            self.assertEqual(self.seen(raw), "")
        self.assertNotIn("pending", self.file.read_text())

    def test_a_tunnel_that_keeps_failing_in_different_ways(self):
        self.assertEqual([p.status for p in build(IKE_ONLY).peers if p.ip == PEER2], ["IKE-ONLY"])
        self.seen(BOTH)
        self.assertEqual(self.seen(ONE), "")
        self.assertIn("UP -> IKE-ONLY", self.seen(IKE_ONLY))
        self.assertEqual(self.seen(ONE), "")
        self.assertEqual(self.seen(BOTH), "")  # up was seen once, not twice
        self.assertIn("IKE-ONLY -> UP", self.seen(BOTH))

    def test_added_and_removed(self):
        self.seen(ALONE)
        self.assertEqual(self.seen(ONE), "")
        self.assertIn("new peer, DOWN", self.seen(ONE))
        self.assertEqual(self.seen(ALONE), "")
        self.assertEqual(self.seen(ONE), "")
        self.assertEqual(self.seen(ALONE), "")
        self.assertIn("branch02 (198.51.100.30): removed", self.seen(ALONE))
        self.assertEqual(self.seen(ONE), "")
        self.assertEqual(self.seen(ALONE) + self.seen(ALONE), "")  # was never told

    def test_gateway_without_data(self):
        self.seen(BOTH)
        self.assertEqual(self.state("--confirm", "2", raw=NO_ROUTE), (2, "", ""))
        self.assertEqual(self.seen(BOTH), "")
        self.assertEqual(self.seen(NO_ROUTE), "")
        self.assertIn("no route", self.seen(NO_ROUTE))
        self.assertEqual(self.seen(BOTH), "")
        self.assertEqual(self.seen(NO_ROUTE), "")
        self.assertEqual(self.seen(BOTH), "")
        self.assertIn("answers again", self.seen(BOTH))

    def test_a_check_without_data_neither_counts_nor_clears(self):
        self.seen(BOTH)
        self.assertEqual(self.seen(ONE) + self.seen(NO_ROUTE), "")
        self.assertIn("UP -> DOWN", self.seen(ONE))

    def test_first_run_of_a_dead_gateway_is_told(self):
        self.assertIn("no route", self.seen(NO_ROUTE))
        self.assertIn("first run", self.seen(BOTH))

    def test_other_peers_selected_in_between(self):
        self.seen(BOTH)
        self.seen(ONE)
        self.assertEqual(self.seen(ONE, "--peer", PEER), "")
        self.assertIn("UP -> DOWN", self.seen(ONE))
        self.seen(BOTH)
        self.seen(ONE, "--peer", PEER)
        self.assertEqual(self.seen(BOTH, "--peer", PEER), "")
        self.assertIn("DOWN -> UP", self.state()[1])  # without --confirm: at once

    def test_values(self):
        self.assertEqual(self.run_cli("--confirm", "2")[0], 2)
        for args in (("--confirm", "0"), ("--confirm", "x"), ("--remind", "30"), ("--remind", "0m"),
                     ("--remind", "4h30m"), ("--remind", "9999d")):
            self.assertEqual(self.state(*args)[0], 2, args)
        for args in (("--remind", "4h"), ("--why",)):
            code, _, err = self.run_cli(*args)
            self.assertEqual(code, 2)
            self.assertIn("needs --state", err)


class RemindTests(Cli):
    def at(self, minutes, raw, *args):
        with mock.patch.object(cli.time, "time", return_value=1.8e9 + minutes * 60):
            return self.state("--remind", "30m", *args, raw=raw)[1]

    def test_repeats_until_up(self):
        self.at(0, BOTH)
        self.assertIn("UP -> DOWN", self.at(5, ONE))
        self.assertEqual(self.at(34, ONE), "")
        self.assertRegex(self.at(34.8, ONE), r"branch02 \(198.51.100.30\): still DOWN, since 20\d\d-.* or earlier")
        self.assertEqual(self.at(60, ONE), "")
        self.assertIn("still DOWN", self.at(65, ONE))
        self.assertIn("DOWN -> UP", self.at(96, BOTH))
        self.assertEqual(self.at(200, BOTH), "")

    def test_peers_down_at_the_first_run(self):
        self.assertIn("first run", self.at(0, ONE))
        self.assertIn("still DOWN", self.at(30, ONE))

    def test_switched_on_later_and_off_again(self):
        self.state(raw=ONE)
        self.assertEqual(self.at(0, ONE), "")
        self.assertIn("still DOWN", self.at(30, ONE))
        self.state(raw=ONE)
        self.assertEqual(json.loads(self.file.read_text())["format"], 1)

    def test_not_while_a_change_waits(self):
        two = ("--confirm", "2")
        self.at(0, ONE)
        self.assertEqual(self.at(31, BOTH, *two), "")
        self.assertIn("still DOWN", self.at(32, ONE, *two))
        self.at(63, BOTH, *two)
        self.assertIn("DOWN -> UP", self.at(64, BOTH, *two))
        self.assertEqual(self.at(99, ONE, *two), "")

    def test_another_status_starts_the_time_again(self):
        self.at(0, ONE)
        self.assertIn("DOWN -> IKE-ONLY", self.at(29, IKE_ONLY))
        self.assertEqual(self.at(31, IKE_ONLY), "")
        self.assertIn("still IKE-ONLY", self.at(59, IKE_ONLY))

    def test_only_selected_peers(self):
        self.at(0, ONE)
        self.assertEqual(self.at(40, ONE, "--ignore", PEER2), "")

    def test_clock_set_back(self):
        self.at(100, ONE)
        with mock.patch.object(state.time, "time", return_value=1.8e9):
            self.assertEqual(self.state("--remind", "30m", raw=ONE)[1], "")
        self.assertIn("still DOWN", self.at(30, ONE))


class WhyTests(CplogCli):
    def why(self, raw, *args, diag=LOGGED):
        effect = {"side_effect": diag} if isinstance(diag, BaseException) else {"return_value": diag}
        with mock.patch.object(cli, "fetch_diag", **effect) as self.diag:
            return self.cplog("--why", *args, raw=raw)

    def test_idle(self):
        self.why(BOTH)
        self.assertFalse(self.diag.called)
        code, out, err = self.why(ONE)
        self.assertEqual((code, err), (1, ""))
        self.assertIn("UP -> DOWN\n    No failure was found, so the tunnel is probably just idle\n", out)
        self.assertIn(" DOWN, was UP. No failure was found, so the tunnel is probably just idle. Gateway: ",
                      self.calls()[0][8])
        self.assertEqual(self.diag.call_args[0][2:], ())  # no debug
        self.why(ONE)
        self.assertFalse(self.diag.called)
        self.why(BOTH)
        self.assertFalse(self.diag.called)

    def test_the_diagnosis_fails(self):
        for e in (CollectError("timed out talking to 203.0.113.10"), RuntimeError("a bug")):
            self.why(BOTH)
            code, out, err = self.why(ONE, diag=e)
            self.assertEqual((code, err), (1, ""))
            self.assertIn(f"UP -> DOWN\n    The cause is not known, as the diagnosis failed: {e}", out)
            self.assertIn(str(e), self.calls()[-1][8])
            self.assertEqual(self.why(ONE)[1], "")  # was saved
        self.why(BOTH)
        self.assertIn("UP -> DOWN", self.why(ONE, diag="rubbish")[1])

    def test_only_for_what_is_told(self):
        two = ("--confirm", "2")
        self.why(BOTH, *two)
        self.why(ONE, *two)
        self.assertFalse(self.diag.called)
        self.assertIn("just idle", self.why(ONE, *two)[1])
        self.why(BOTH)
        self.why(ONE, "--ignore", PEER2)
        self.assertFalse(self.diag.called)

    def test_json(self):
        self.why(BOTH)
        change, = json.loads(self.why(ONE, "--json")[1])["changes"]
        self.assertEqual(change["why"], "No failure was found, so the tunnel is probably just idle")

    def test_other_runs_need_not_wait(self):
        self.why(BOTH)

        def meanwhile(*a, **kw):
            with state.StateFile(str(self.file)).locked():
                return LOGGED
        with mock.patch.object(state, "LOCK_SECONDS", 0.2), \
                mock.patch.object(cli, "fetch_diag", side_effect=meanwhile):
            self.assertIn("just idle", self.cplog("--why", raw=ONE)[1])

    def test_neither_idle_nor_a_known_failure(self):
        d = Capture(LOGGED).diagnose(PEER2)
        self.assertIn("just idle", in_short(d))
        d.facts.idle = False
        self.assertTrue(in_short(d).startswith("No clear cause was found"))

    def test_real_failures_in_one_sentence(self):
        expected = {
            "ike-dh": "Likely cause: IKE (phase 1) Diffie-Hellman group mismatch (Group ",
            "subnet": "Likely cause: encryption domains (subnets) do not match",
            "baseline": "The tunnel was up again when cp-vpn looked for the cause"}
        for f in sorted((FIX / "diag").glob("*.txt")):
            c = Capture(f.read_text())
            for p in c.snap.peers:
                text = in_short(c.diagnose(p.ip))
                self.assertNotIn("unclear", text)
                self.assertNotIn("\n", text)
            if f.stem in expected:
                self.assertTrue(any(in_short(c.diagnose(p.ip)).startswith(expected[f.stem]) for p in c.snap.peers),
                                [in_short(c.diagnose(p.ip)) for p in c.snap.peers])


class LogTests(Cli):
    snap = build(BOTH)

    def test_reminder(self):
        log, = cplog.logs([{"type": "reminder", "ip": PEER, "name": "branch01", "to": "DOWN",
                            "since": "2026-11-07T01:00:00-05:00"}], self.snap, GW)
        self.assertEqual(log["severity"], "high")
        self.assertTrue(log["message"].startswith(
            "VPN tunnel to 198.51.100.20 (branch01) is still DOWN, since 2026-11-07 01:00:00 or earlier. Gateway: "))

    def test_the_longest_text_fits(self):
        x = "\u20ac" * 5000
        for kind in ("status", "added", "reminder"):
            log, = cplog.logs([{"type": kind, "ip": PEER, "name": x, "communities": [x], "from": "PARTIAL",
                                "to": "IKE-ONLY", "since": "2026-11-07T01:00:00-05:00", "why": x}], self.snap, GW)
            self.assertLessEqual(len(log["message"].encode()), cplog.MAX_BYTES)
            self.assertIn("Seen at", log["message"])


class OldFiles(Cli):
    def test_a_file_written_by_1_2_0(self):
        for args in ((), ("--confirm", "2", "--remind", "4h")):
            self.file.write_text((FIX / "state_1.2.0.json").read_text())
            self.assertEqual(self.state(*args, raw=ONE), (1, "", ""))
            self.assertIn("DOWN -> UP", self.state()[1])

    def test_format_is_new_only_if_needed(self):
        """1.2.0 refuses format 2, and would not understand what is in it."""
        def format_():
            return json.loads(self.file.read_text())["format"]
        self.state()
        self.assertEqual(format_(), 1)
        self.state("--confirm", "2", raw=ONE)
        self.assertEqual(format_(), 2)
        self.state("--confirm", "2", raw=ONE)
        self.assertEqual(format_(), 1)
        self.state("--remind", "1d", raw=ONE)
        self.assertEqual(format_(), 2)

    def test_damaged_extras(self):
        self.state("--confirm", "2", "--remind", "1d", raw=ONE)
        self.state("--confirm", "2", "--remind", "1d")
        good = self.file.read_text()
        for a, b in (('"count": 1', '"count": "x"'), ('"last": ', '"lost": ')):
            self.assertIn(a, good)
            self.file.write_text(good.replace(a, b))
            self.assertEqual(self.state()[0], 2)


class AllCli(Cli):
    FILE = f"[hq]\nhost = {GW}\nuser = admin\n\n[east]\nhost = {GW2}\nport = 2222\n\n[west]\nhost = {GW3}\nuser = w\n"

    def setUp(self):
        super().setUp()
        self.ini = self.dir / "gw.ini"
        self.ini.write_text(self.FILE)
        self.targets = {}

    def all(self, *args, raws=None, **kw):
        raws = raws or {}

        def fetch(t, *a):
            self.targets[t.host] = t
            time.sleep(0.05 if t.host == GW else 0)  # the first one is the last to answer
            raw = raws.get(t.host, BOTH)
            if isinstance(raw, Exception):
                raise raw
            return raw.replace("gw-hq", {GW: "gw-hq", GW2: "gw-east", GW3: "gw-west"}[t.host])
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "fetch_raw", fetch), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--all-gateways", "--gateways", str(self.ini), "-u", "me", *args])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()


class AllStatus(AllCli):
    def test_one_table_in_file_order(self):
        with mock.patch.dict("os.environ", {"CP_VPN_HOST": "192.0.2.1"}):
            code, out, err = self.all(raws={GW2: ONE})
        self.assertEqual((code, err), (1, ""))
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("Gateways: 3   Peers up: 5/6   20"), out)
        self.assertEqual(lines[2].split()[:4], ["GATEWAY", "STATUS", "NAME", "PEER"])
        self.assertEqual([x.split()[:3] for x in lines[4:]], [
            ["hq", "UP", "branch01"], ["hq", "UP", "branch02"], ["east", "DOWN", "branch02"],
            ["east", "UP", "branch01"], ["west", "UP", "branch01"], ["west", "UP", "branch02"]])
        self.assertEqual(self.all()[0], 0)

    def test_connection_settings(self):
        self.all("-p", "2200", "-i", "key")
        self.assertEqual([(t.user, t.port, t.identity, t.batch) for t in map(self.targets.get, (GW, GW2, GW3))],
                         [("admin", 2200, "key", True), ("me", 2222, "key", True), ("w", 2200, "key", True)])

    def test_some_without_data(self):
        code, out, err = self.all(raws={GW2: NO_ROUTE, GW3: capture(tlist="Error")})
        self.assertEqual((code, err), (2, ""))
        self.assertIn("Gateways: 3 (2 without data)   Peers up: 2/2", out)
        self.assertIn("east (203.0.113.20): no data: could not collect from admin@203.0.113.20: no route", out)
        self.assertIn("west (203.0.113.30): no data: it returned no complete tunnel list", out)
        self.assertNotIn("DOWN", out)
        code, out, _ = self.all(raws=dict.fromkeys((GW, GW2, GW3), NO_ROUTE))
        self.assertEqual(code, 2)
        self.assertNotIn("STATUS", out)

    def test_filters(self):
        code, out, err = self.all("--peer", "branch02", raws={GW: ALONE, GW2: ONE})
        self.assertEqual((code, err), (1, ""))
        self.assertIn("Peers up: 1/2 (3 not shown)", out)
        self.assertIn("hq (203.0.113.10): no peers left to show", out)
        self.assertEqual(self.all("--ignore", "branch02", raws={GW2: ONE})[0], 0)
        code, out, err = self.all("--peer", "nobody")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("'nobody' is not a peer of any of these gateways", err)
        self.assertIn("nobody", self.all("--ignore", "nobody")[2])
        self.assertEqual(self.all("--peer", "branch01", "--ignore", PEER)[0], 2)

    def test_json(self):
        code, out, _ = self.all("--json", raws={GW2: NO_ROUTE})
        self.assertEqual(code, 2)
        data = json.loads(out)["gateways"]
        self.assertEqual([(g["name"], g["host"], bool(g["error"])) for g in data],
                         [("hq", GW, False), ("east", GW2, True), ("west", GW3, False)])
        self.assertIsNone(data[1]["status"])
        self.assertEqual(data[2]["status"]["gateway"], "gw-west")
        self.assertEqual(data[2]["status"]["peers"][0]["status"], "UP")

    def test_narrow_terminal(self):
        found = [("hq", GW, build(ONE), ""), ("east", GW2, None, "no route to the host, and more words")]
        for width in (60, 90):
            text = render.all_text(found, color=False, width=width)
            self.assertLessEqual(max(map(len, text.splitlines())), width)
            self.assertIn("branch02", text)

    def test_watch(self):
        with mock.patch.object(cli.time, "sleep", side_effect=KeyboardInterrupt):
            code, out, _ = self.all("--watch", "5")
        self.assertEqual(code, 0)

    def test_what_makes_no_sense(self):
        for args, word in (((GW,), GW), (("--host", GW), GW), (("--from-file", "x"), "--from-file"),
                           (("--save-raw", "x"), "--save-raw")):
            code, out, err = self.all(*args)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("--all-gateways cannot be used with", err)
            self.assertIn(word, err)

    def test_the_file(self):
        for text, word in (("", "has no gateways"), ("[x]\n", "no 'host"), (None, "does not exist")):
            self.ini.unlink() if text is None else self.ini.write_text(text)
            code, out, err = self.all()
            self.assertEqual((code, out), (2, ""))
            self.assertIn(word, err)
        self.ini.write_text(self.FILE + f"\n[again]\nhost = {GW}\nport = 22\n")
        self.assertIn("Gateways: 3 ", self.all()[1])

    def test_no_user(self):
        code, _, err = self.run_cli(base=("--all-gateways", "--gateways", str(self.ini)))
        self.assertEqual(code, 2)
        self.assertIn("no user for [east]", err)

    def test_at_most_eight_at_once(self):
        now, most, lock = [0], [0], threading.Lock()

        def work(n):
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            time.sleep(0.01)
            with lock:
                now[0] -= 1
            return n
        self.assertEqual(cli._at_once(work, list(range(40))), list(range(40)))
        self.assertLessEqual(most[0], 8)


class AllState(AllCli):
    def st(self, *args, **raws):
        raws = {{"hq": GW, "east": GW2, "west": GW3}[k]: v for k, v in raws.items()}
        return self.all("--state", str(self.file), *args, raws=raws)

    def test_one_file_and_only_changes(self):
        code, out, err = self.st()
        self.assertEqual((code, err, out.count("first run")), (0, "", 3))
        self.assertEqual(self.st(), (0, "", ""))
        code, out, _ = self.st(east=ONE)
        self.assertEqual(code, 1)
        self.assertRegex(out, r"^gw-east \(203\.0\.113\.20\), 20.*\n  branch02 \(198\.51\.100\.30\): UP -> DOWN\n$")

    def test_unreachable_is_told_once_and_forgets_nothing(self):
        self.st(east=ONE)
        code, out, err = self.st(east=NO_ROUTE, west=ONE)
        self.assertEqual((code, err), (2, ""))
        self.assertIn("gw-east (203.0.113.20)", out)
        self.assertIn("no data", out)
        self.assertIn("\n\ngw-west (203.0.113.30)", out)
        self.assertNotIn("removed", out)
        self.assertEqual(self.st(east=NO_ROUTE, west=ONE), (2, "", ""))
        out = self.st(east=ONE, west=ONE)[1]
        self.assertIn("answers again", out)
        self.assertNotIn("branch", out)

    def test_the_same_file_works_for_one_gateway(self):
        self.st()
        self.assertEqual(self.state(), (0, "", ""))
        self.assertIn("UP -> DOWN", self.state(raw=ONE)[1])
        self.assertEqual(self.st(hq=ONE), (1, "", ""))

    def test_json_is_one_document(self):
        self.st()
        data = json.loads(self.st("--json", east=ONE, west=NO_ROUTE)[1])["gateways"]
        self.assertEqual([(g["name"], g["gateway"], g["changes"][0]["type"]) for g in data],
                         [("east", "gw-east", "status"), ("west", "gw-west", "unreachable")])
        self.assertEqual(self.st("--json", east=ONE, west=NO_ROUTE)[1], "")

    def test_peer_of_one_gateway(self):
        self.assertEqual(self.st("--peer", "branch02", hq=ALONE)[0::2], (0, ""))
        code, _, err = self.st("--peer", "nobody")
        self.assertEqual(code, 2)
        self.assertIn("not a peer of any of these gateways", err)

    def test_why_and_cplog_for_the_right_gateway(self):
        sent = []

        def send(t, items, management, address):
            sent.append((t.host, [x["message"] for x in items]))
            return cplog.Result([x["id"] for x in items], "no tool" if t.host == GW3 else "")
        with mock.patch.object(cplog, "send", send), \
                mock.patch.object(cli, "fetch_diag", side_effect=lambda t, *a, **k: LOGGED) as diag:
            code, _, err = self.st("--why", "--cplog")
            self.assertEqual(code, 2)
            self.assertIn("west: --cplog: no tool", err)
            sent.clear()
            out = self.st("--why", "--cplog", east=ONE)[1]
        self.assertEqual([c[0][0].host for c in diag.call_args_list], [GW2])
        self.assertIn("just idle", out)
        messages = {h: m for h, m in sent}
        self.assertIn("just idle. Gateway: gw-east", messages[GW2][0])
        self.assertNotIn(GW, messages)

    def test_a_gateway_that_cannot_log_does_not_hide_other_errors(self):
        errors = {GW3: cplog.NO_TOOL}
        with mock.patch.object(cplog, "send", lambda t, items, *a: cplog.Result(
                [] if errors.get(t.host) else [x["id"] for x in items], errors.get(t.host, ""))):
            code, _, err = self.st("--cplog")
            self.assertEqual((code, err.count("no send_cplog")), (2, 1))  # told: this once it counts
            self.assertEqual(self.st("--cplog"), (0, "", ""))
            self.assertEqual(self.st("--cplog", west=ONE)[0::2], (1, ""))
            self.assertEqual(self.st("--cplog", west=ONE), (1, "", ""))
            errors[GW2] = "connection lost"
            self.assertEqual(self.st("--cplog", east=ONE)[0], 2)
            self.assertEqual(self.st("--cplog", east=ONE), (2, "", ""))
            self.assertEqual(self.st("--cplog", west=NO_ROUTE)[0], 2)
            del errors[GW2]
            self.assertEqual(self.st("--cplog")[0], 0)

    def test_messages_in_the_order_of_the_gateways(self):
        def send(t, items, management, address):
            time.sleep({GW: 0.3, GW2: 0.15}.get(t.host, 0))  # the last one answers first
            return cplog.Result([], "no tool")
        with mock.patch.object(cplog, "send", send):
            err = self.st("--cplog")[2]
        names = [x.split(": ")[1] for x in err.splitlines() if "no tool" in x]
        self.assertEqual(names, ["hq", "east", "west"], err)
