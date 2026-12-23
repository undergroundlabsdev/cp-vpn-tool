# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
""""Probably just idle" only if the evidence is complete and shows no failure, and other
findings of the review of 1.3.0."""
from __future__ import annotations

import json
import re
import unittest
from datetime import datetime
from unittest import mock

from cp_vpn import cli, cplog, render, state
from cp_vpn.anonymize import anonymize
from cp_vpn.collect import MARKER
from cp_vpn.diagnose import _reported, _unseen, diagnose, in_short
from cp_vpn.message import remote_message
from cp_vpn.model import build

from . import test_alerts
from .test_alerts import IKE_ONLY, NO_ROUTE, AllCli
from .test_collect_diag import GatewayCase
from .test_cplog import CplogCli
from .test_filters_state import BOTH, GW, ONE, PEER, PEER2, T1, Cli, capture, tunnel
from .test_fwlog import CASES

IDLE = "probably just idle"
SWITCHED = (" 7Nov2026  1:30:00 6 N/A  1  ctl 203.0.113.10 > daemon  LogId: <max_null>; log_sys_message: Log file has "
            "been switched to: 2026-11-07_013000.log; ProductName: VPN-1 & FireWall-1;\n")


def early(case, clock="1:00"):
    return re.sub(r" 1:3\d:", f" {clock}:", CASES[case])


class LogCase(GatewayCase):
    """What the gateway's log says, read by the real script with a stand-in for fw."""

    def capture(self, records, old=None, rc=0, base=ONE):
        (self.tmp / "records").write_text(records)
        (self.tmp / "old").write_text(old or "")
        self.stub("fw", '#!/bin/bash\n[ "$1" = log ] || exit 0\n'
                        f'case "${{!#}}" in *.log) cat "{self.tmp}/old" ;; *) cat "{self.tmp}/records" ;; esac\n'
                        f'exit {rc}\n')
        if old is not None:
            (self.log / "2026-11-07_013000.log").write_text("")
        return base.replace(f"{MARKER} end\n", "") + f"{MARKER} fwlog\n{self.fetch()['fwlog']}\n{MARKER} end\n"

    def why(self, *args, **kw):
        return in_short(diagnose(self.capture(*args, **kw), PEER2))


class IdleOnlyIfSure(LogCase):
    def test_a_failure_in_words_not_known(self):
        for said in ("Sending notification to peer: Invalid ID information", "Exchange failed: certificate has expired",
                     "Could not validate peer certificate: Invalid certificate"):
            text = re.sub(r"exchange: .*?; CookieI", f"exchange: {said}; CookieI", CASES["key-r82"])
            raw = self.capture(text, base=BOTH.replace("Connected", "Disconnected"))
            d = diagnose(raw, PEER2)
            self.assertEqual(in_short(d), f'The cause is not known; the gateway logged at 1:36:16: "{said}"')
            self.assertIn(said, " ".join(d.evidence))
            out = anonymize(raw)
            peer, = re.findall(r"peer gateway: ([0-9.]+)", out)
            self.assertIn("The cause is not known; ", in_short(diagnose(out, peer)))
            self.assertIn(IDLE, self.why(text + CASES["works-r82"]))

    def test_ikev1(self):
        text = re.sub(r"IKE:: Auth exchange: .*?; CookieI",
                      "IKE:: Main Mode Received Notification from Peer: no proposal chosen; CookieI", CASES["key-r82"])
        self.assertIn('at 1:36:16: "Main Mode Received Notification from Peer: no proposal chosen"', self.why(text))
        done = re.sub(r"IKE:: Auth exchange: .*?; CookieI", "IKE:: Quick Mode completion [UDP (IPv4)].; CookieI",
                      CASES["works-r82"])
        self.assertIn(IDLE, self.why(text + done))

    def test_harmless_records(self):
        line = CASES["works-r82"].splitlines()[1] + "\n"
        for said in ("Informational exchange: Received delete IKE SA request for: 1a 2b", "Main Mode completion [UDP]",
                     "Follow Up Exchange [1/1] (for Child SA rekey) completed successfully",
                     "Auth exchange: Received notification from peer: Initial contact.(+)"):
            self.assertIn(IDLE, self.why(re.sub(r"IKE:: .*?; CookieI", f"IKE:: {said}; CookieI", line)), said)

    def test_the_peer_gateway_is_not_named(self):
        self.assertNotIn(IDLE, self.why(CASES["dh-r82"].replace("peer gateway", "gateway")))
        self.assertNotIn(IDLE, self.why(CASES["dh-r82"].replace(" 7Nov", "99Nov")))

    def test_many_records_of_other_peers(self):
        other = CASES["dh-r82"].splitlines()[0].replace(PEER2, "192.0.2.77") + "\n"
        self.assertIn("authentication rejected", self.why(early("key-r82") + other * 500))

    def test_too_many_records_of_the_peer(self):
        ok = CASES["works-r82"].splitlines()[1] + "\n"
        delete = re.sub(r"IKE:: .*?; CookieI", "IKE:: Informational exchange: Received delete IKE SA; CookieI", ok)
        self.assertIn("more about this peer than cp-vpn reads", self.why(early("key-r82") + delete * 300))
        self.assertIn(IDLE, self.why(ok * 300))

    def test_the_log_was_switched(self):
        ok = CASES["works-r82"]
        self.assertIn("switched to a new file", self.why(SWITCHED + ok))  # and the old one is gone
        self.assertIn("authentication rejected", self.why(SWITCHED, old=early("key-r82", "1:20")))
        self.assertIn(IDLE, self.why(SWITCHED + ok, old=CASES["other"]))

    def test_the_log_directory_is_a_link(self):
        """As it is on real gateways."""
        self.log.rename(self.tmp / "real")
        self.log.symlink_to(self.tmp / "real")
        self.assertIn("authentication rejected", self.why(SWITCHED, old=early("key-r82", "1:20")))

    def test_fw_log_fails(self):
        self.assertIn("could not be read", self.why(CASES["works-r82"], rc=1))

    def test_a_log_without_ike(self):
        """Another server may get those."""
        self.assertEqual(self.why(CASES["other"]),
                         "No failure was found, but the gateway's own log has nothing about IKE")

    def test_an_old_failure_and_a_new_attempt(self):
        attempt = CASES["works-r82"].splitlines()[0] + "\n"
        for before in ("", early("key-r82", "0:30")):
            self.assertIn("the outcome of the last attempt, at 01:37:16, is not in its logs",
                          self.why(before + attempt))

    def test_only_an_old_failure(self):
        self.assertEqual(self.why(early("key-r82", "0:30")),
                         "No recent failure was found; the last one was at 00:30:16: authentication rejected")

    def test_a_failure_of_another_day(self):
        self.assertIn("the last one was at 2026-11-05 01:36:16: ", self.why(CASES["key-r82"].replace(" 7Nov", " 5Nov")))

    def test_a_success_that_does_not_name_its_subnets(self):
        refused = re.sub(r"exchange: .*?; CookieI", "exchange: Received notification from peer: Traffic selectors "
                         "unacceptable.(+) MyTSi: <192.168.10.0 - 192.168.10.255> MyTSr: <172.16.30.0 - "
                         "172.16.30.255>; CookieI", CASES["phase2-r8220"])
        text = self.why(refused + CASES["works-r82"])
        self.assertNotIn("Likely", text)
        self.assertIn("the last one was at 01:36:16: encryption domains (subnets) do not match; a later negotiation "
                      "succeeded", text)
        self.assertIn("Likely cause: encryption domains", self.why(CASES["works-r82"].replace(" 1:37:", " 1:35:")
                                                                   + refused))

    def test_the_tunnel_list_did_not_come(self):
        cut = ONE.replace(f"{MARKER} tlist\n", f"{MARKER} tlist\ncpvpn: timed out: vpn tu tlist\n")
        d = diagnose(self.capture(CASES["works-r82"], base=cut), PEER2)
        self.assertEqual(d.status, "UNKNOWN")
        self.assertIn("The cause is not known, as the gateway returned no complete tunnel list", in_short(d))
        self.assertIn("unclear: the gateway returned no complete tunnel list", d.cause)
        self.assertIn("authentication rejected", self.why(CASES["key-r82"], base=cut))

    def test_plain_diagnose_without_the_tunnel_list(self):
        cut = self.tmp / "cut"
        cut.write_text(self.capture("", base=re.sub(rf"(?s)({MARKER} tlist\n).*?({MARKER})", r"\1\n\2", BOTH)))
        for args in ([PEER2], ["--all"]):
            with mock.patch("sys.stdout"), mock.patch.object(cli, "_say") as say:
                self.assertEqual(cli.main(["diagnose", *args, "--from-file", str(cut)]), 2, args)
            self.assertIn("no complete tunnel list", str(say.call_args_list))

    def test_the_message_for_the_other_side(self):
        def message(records, base=ONE):
            return remote_message(diagnose(self.capture(records, base=base), PEER2))
        none = "recorded no failed negotiation"
        cut = ONE.replace(f"{MARKER} tlist\n", f"{MARKER} tlist\ncpvpn: timed out: vpn tu tlist\n")
        self.assertIn("There may be a problem with the VPN tunnel", message(CASES["works-r82"], cut))
        self.assertNotIn(none, message(CASES["works-r82"], cut))
        self.assertIn(none, message(CASES["works-r82"]))
        self.assertIn("not known; the last failure that our gateway recorded was at 00:30:16: authentication rejected",
                      message(early("key-r82", "0:30")))
        odd = CASES["key-r82"].replace("Authentication failed", "Invalid ID information")
        self.assertIn('not known; our gateway logged at 1:36:16: "Sending notification to peer: Invalid ID',
                      message(odd))

    def test_same_moment_but_another_outcome(self):
        def one(text):
            return _reported(self.capture(text).split("fwlog\n")[1])[-1:]
        failed, worked = one(CASES["key-r82"]), one(CASES["works-r82"].replace("1:37:17", "1:36:20"))
        self.assertEqual(len(_unseen(failed, worked)), 1)
        self.assertEqual(len(_unseen(worked, failed)), 1)
        self.assertEqual(_unseen(failed, failed), [])


def logged(records):
    """ONE with these records, as the script on the gateway prints them."""
    lines = [re.sub(r"^ *(\S+) +(\S+) .*? (reject|keyinst|drop) .*?( src: .*?)(; user: .*)?$", r"\1 \2 \3\4", x)
             for x in records.splitlines()]
    return ONE.replace(f"{MARKER} end\n", "") + f"{MARKER} fwlog\n" + "\n".join(
        lines + [f"records: {len(lines)}", f"{MARKER} end\n"])


class WhyTests(CplogCli):
    def told(self, raw, diag):
        with mock.patch.object(cli, "fetch_diag", return_value=diag):
            return self.cplog("--why", raw=raw)[1]

    def test_a_failure_from_before_it_was_last_up(self):
        up = BOTH.replace("1794033518", str(1794033518 - 60))  # 1:37:38 on the gateway
        self.told(up, "")
        text = self.told(ONE, logged(CASES["dh-r82"]))
        self.assertNotIn("Likely", text)
        self.assertIn("No recent failure was found; the last one was at 01:36:17, before the tunnel was last seen up: "
                      "IKE (phase 1) Diffie-Hellman group mismatch", text)
        self.told(BOTH.replace("1794033518", str(1794033518 - 180)), "")
        self.assertIn("Likely cause: IKE (phase 1) Diffie-Hellman", self.told(ONE, logged(CASES["dh-r82"])))
        self.assertEqual(json.loads(self.file.read_text())["format"], 1)

    def test_one_peer_is_gone_meanwhile(self):
        third = "198.51.100.40"
        peers = (PEER, PEER2, third)
        t2, t3 = (tunnel(ip, n, "192.168.10.0/24", r) for ip, n, r in ((PEER2, "branch02", "172.16.30.0/24"),
                                                                    (third, "b3", "172.16.50.0/24")))
        self.told(capture([T1, t2, t3], peers=peers).replace("1794033518", str(1794033518 - 180)), "")
        text = self.told(capture([T1], peers=peers), logged(CASES["dh-r82"]))
        self.assertIn("Likely cause: IKE (phase 1) Diffie-Hellman", text)
        self.assertIn("The cause is not known, as the gateway did not list this peer any more", text)


class RemindTests(Cli):
    def at(self, minutes, raw, *args):
        now = datetime.fromtimestamp(1.8e9 + minutes * 60).astimezone()
        with mock.patch.object(cli.time, "time", return_value=now.timestamp()), \
                mock.patch.object(state, "_now", return_value=now.isoformat(timespec="seconds")):
            return self.state("--remind", "30m", *args, raw=raw)[1]

    def test_since_when_it_has_this_status(self):
        self.at(0, ONE)
        self.assertIn("DOWN -> IKE-ONLY", self.at(60, IKE_ONLY))
        since = datetime.fromtimestamp(1.8e9 + 3600)
        self.assertIn(f"still IKE-ONLY, since {since:%Y-%m-%d %H:%M:%S}", self.at(95, IKE_ONLY))

    def test_not_before_answers_again(self):
        two = ("--confirm", "2")
        self.at(0, ONE)
        self.at(5, NO_ROUTE)
        self.assertEqual(self.at(40, ONE, *two), "")
        text = self.at(45, ONE, *two)
        self.assertLess(text.index("answers again"), text.index("still DOWN"))


class LogTests(unittest.TestCase):
    def test_changes_before_reminders(self):
        changes = [{"type": "reminder", "ip": f"10.0.0.{i}", "name": "", "to": "DOWN", "since": "2026-11-07T01:00:00"}
                   for i in range(25)]
        changes += [{"type": "status", "ip": "10.9.9.9", "name": "", "from": "DOWN", "to": "UP"},
                    {"type": "status", "ip": "10.9.9.8", "name": "", "from": "UP", "to": "DOWN"}]
        logs = [x["message"] for x in cplog.logs(changes, build(BOTH), GW)]
        self.assertIn("10.9.9.8 is DOWN", logs[0])
        self.assertIn("10.9.9.9 is UP", logs[1])
        self.assertTrue(logs[-1].startswith("Reminders at the same time: 8 still DOWN. Peers: 10.0.0.17,"), logs[-1])

    def test_no_way_to_start_ssh(self):
        with mock.patch.object(cplog, "fetch_raw", side_effect=OSError("Resource temporarily unavailable")):
            self.assertEqual(cplog.send(None, [{"id": "1", "severity": "low", "action": "", "message": ""}], "", GW),
                             cplog.Result([], "Resource temporarily unavailable"))

    def test_both_in_the_summary(self):
        changes = [{"type": kind, "ip": f"10.0.{len(kind)}.{i}", "name": "", "from": "UP", "to": "DOWN",
                    "since": "2026-11-07T01:00:00"} for kind in ("reminder", "status") for i in range(25)]
        last = cplog.logs(changes, build(BOTH), GW)[-1]
        self.assertTrue(last["message"].startswith("6 more VPN changes at the same time: 6 now DOWN. Reminders: "
                                                   "25 still DOWN. Peers: 10.0.6.19,"), last["message"])


class AllTests(AllCli):
    st = test_alerts.AllState.st

    def test_one_gateway_with_an_unreadable_clock(self):
        for clock in ("99999999999999999999 2026 -0500", "x"):
            raw = BOTH.replace("1794033518 2026 -0500", clock)
            with mock.patch.object(cli, "fetch_raw", return_value=raw), mock.patch.object(cli, "_say") as say:
                self.assertEqual(cli.main([GW, "-u", "admin"]), 2)
            self.assertIn("cannot be read", say.call_args[0][0])

    def test_whatever_goes_wrong_with_one_gateway(self):
        clock = BOTH.replace("1794033518 2026 -0500", "99999999999999999999 2026 -0500")
        for bad in (OSError("Resource temporarily unavailable"), OverflowError("x"), KeyError("k"), clock):
            if self.file.exists():
                self.file.unlink()
            self.st()
            code, out, err = self.st(hq=ONE, east=bad)
            self.assertEqual(code, 2)
            self.assertIn("UP -> DOWN", out)
            self.assertIn("no data: ", out)
        self.assertEqual(self.all(raws={"203.0.113.20": clock})[0], 2)


class Escapes(unittest.TestCase):
    def test_names_from_the_gateway(self):
        esc = "\x1b[31m\x1b]0;x\x07\x9b2J"
        raw = capture([T1.replace("branch01", f"br{esc}01").replace("ESP Tunnel", f"ESP{esc} Tunnel")],
                      names=((PEER2, f"br{esc}02"),)).replace(f"{MARKER} hostname\n", f"{MARKER} hostname\n{esc}")
        snap = build(raw)
        snap.version += esc
        for p in snap.peers:
            p.communities = [f"lab{esc}"]
        for width in (None, 40, 100):
            for text in (render.text(snap, color=False, width=width),
                         render.all_text([(f"hq{esc}", GW, snap, "")], color=False, width=width),
                         render.diagnosis(diagnose(raw, PEER2), width)):
                self.assertNotRegex(text, r"[\x1b\x07\x9b]")
        self.assertIn("br01", render.text(snap, color=False))
        self.assertIn("\x1b[31mDOWN\x1b[0m", render.text(snap))
        with mock.patch.object(cli, "fetch_raw", return_value=raw), mock.patch("builtins.print") as out:
            cli.main([GW, "-u", "admin", "--peer", "nobody"])
        self.assertNotIn("\x1b", out.call_args[0][0])


del GatewayCase, CplogCli, Cli, AllCli, LogCase
if __name__ == "__main__":
    unittest.main()
