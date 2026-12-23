# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Run the diagnose collector under a local bash, with stub gateway commands."""

import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cp_vpn import collect
from cp_vpn.collect import (MARKER, MAX_DEBUG_SECONDS, REMOTE_SCRIPT, CollectError, Target,
                            capture_problems, diag_script, fetch_diag, split_sections)
from cp_vpn.diagnose import diagnose
from tests import not_on_check_point

ROOT = Path(__file__).resolve().parent.parent

# Behaves as measured on R82.20: prints nothing, always exits with 0, and only
# the daemon logs tell what happened. iked0 refuses ikeon. IGNORE="off:iked1"
# makes one daemon ignore one command.
VPN_STUB = """#!/bin/bash
trap 'echo "$*" >> "$CALLS"' EXIT  # when it is done: tests end, and delete its logs, after the last call
[ "$1" = debug ] || { echo "stub vpn $*"; exit 0; }
[ ! -f "$HOOK" ] || . "$HOOK"
say() { echo "[$d 100 200]@gw[20 Dec  6:04:10][tunnel] VPN-1 daemon: $1" >> "$FWDIR/log/$d.elg"; }
for d in vpnd iked0 iked1; do
  case " $IGNORE " in *" $2:$d "*) continue ;; esac
  on="$STATE/$d.on" ike="$STATE/$d.ike"
  case $2 in
    on)     touch "$on"; say "starting debug - Sun Dec 20 06:04:10 2026" ;;
    off)    [ ! -f "$on" ] || say "stopping debug - Sun Dec 20 06:04:41 2026"; rm -f "$on" ;;
    ikeon)  if [ $d = iked0 ]; then
              [ ! -f "$on" ] || say "invalid command line command received -1 - ignoring it"
            else
              touch "$ike"; [ ! -f "$on" ] || say "start IKE logging"
            fi ;;
    ikeoff) if [ -f "$on" ]; then
              if [ -f "$ike" ]; then say "stop IKE logging"; else say "stop IKE logging - was already off"; fi
            fi
            rm -f "$ike" ;;
  esac
done
exit 0
"""
PS_STUB = """#!/bin/bash
printf '%s\\n' "/usr/bin/init" "vpnd 0" "iked 0" "iked 1" "grep iked"
"""
# Runs the script locally, as sshd would on the gateway.
SSH_STUB = """#!/bin/bash
echo "$*" >> "$SSH_ARGS"
exec bash -s
"""


STOP = ["debug ikeoff", "debug off"]
START = [*STOP, "debug on", "debug ikeon"]  # from a known state
CONFIRMED = """on iked0: confirmed
on iked1: confirmed
on vpnd: confirmed
ikeon iked0: not confirmed (refused)
ikeon iked1: confirmed
ikeon vpnd: confirmed
waiting: 1
ikeoff iked0: confirmed
ikeoff iked1: confirmed
ikeoff vpnd: confirmed
off iked0: confirmed
off iked1: confirmed
off vpnd: confirmed"""


def problems(raw):
    return "\n".join(capture_problems(raw))


def run_script(script):
    """Run a script as fetch_diag does: stdin stays open. Returns its stdout."""
    with subprocess.Popen(["bash", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        p.stdin.write(script.encode())
        p.stdin.flush()
        return p.stdout.read().decode()


def _remove(path):
    """Path.unlink(missing_ok=True), which is 3.8."""
    try:
        path.unlink()
    except FileNotFoundError:
        pass

@not_on_check_point
class GatewayCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.bin, self.log = self.tmp / "bin", self.tmp / "fw" / "log"
        self.bin.mkdir()
        self.log.mkdir(parents=True)
        self.calls = self.tmp / "calls"
        self.ssh_args = self.tmp / "ssh_args"
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.stub("vpn", VPN_STUB)
        self.stub("ps", PS_STUB)
        self.stub("fw", '#!/bin/bash\necho "stub fw $*"\n')
        self.stub("cpstat", '#!/bin/bash\necho "stub cpstat $*"\n')
        self.stub("ssh", SSH_STUB)
        env = mock.patch.dict(os.environ, {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "FWDIR": str(self.tmp / "fw"),
            "CALLS": str(self.calls),
            "SSH_ARGS": str(self.ssh_args),
            "HOOK": str(self.tmp / "hook"),
            "STATE": str(self.state),
            "IGNORE": "",
            "XDG_CACHE_HOME": str(self.tmp / "cache"),
        })
        env.start()
        self.addCleanup(env.stop)
        quick = mock.patch.object(collect, "CONFIRM_SECONDS", 1)
        quick.start()
        self.addCleanup(quick.stop)

    def stub(self, name, text):
        path = self.bin / name
        path.write_text(text)
        path.chmod(0o755)

    def debug_calls(self):
        lines = self.calls.read_text().splitlines() if self.calls.exists() else []
        return [c for c in lines if c.startswith("debug")]

    def daemons_in_debug(self):
        return sorted(f.name for f in self.state.iterdir())

    def wait_for(self, check, seconds=8):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if check():
                return True
            time.sleep(0.05)
        return False

    def start(self, script):
        """Start the script with stdin held open; wait until debug is on."""
        p = subprocess.Popen(["bash", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        p.stdin.write(script.encode())
        p.stdin.flush()
        self.assertTrue(self.wait_for(lambda: "debug ikeon" in self.debug_calls()))
        return p

    def fetch(self, debug_seconds=0, **kw):
        return split_sections(fetch_diag(Target("gw", "u"), "Peer01", debug_seconds, **kw))


class SectionTests(GatewayCase):
    def test_has_every_section(self):
        (self.log / "iked0.ikev2trace").write_text("<iked0/>\n")
        (self.log / "vpnd.ikev2trace").write_text("<vpnd/>")  # no final newline
        (self.log / "iked0.ikev1trace").write_text("<v1/>\n")
        (self.log / "other.ikev2trace").write_text("<other/>\n")
        sec = self.fetch()
        self.assertEqual(list(sec), ["clock_before", "tlist_before", "hostname", "clock", "version",
                                     "inbound_spi_before", "tlist", "ike", "cpstat",
                                     "routing", "communities", "inbound_spi", "gateways",
                                     "addresses", "ikev2trace", "ikev1trace", "ikedlog", "fwlog"])
        self.assertEqual(sec["tlist"], "stub vpn tu tlist")
        self.assertEqual(sec["inbound_spi"], "stub fw tab -t inbound_SPI -u")
        self.assertEqual(set(sec["ikev2trace"].split()), {"<iked0/>", "<vpnd/>"})
        self.assertEqual(sec["ikev1trace"].split(), ["<v1/>"])

    def test_gateway_objects(self):
        # As in $FWDIR/database/netobj_objects.C: only the top level of each object
        # counts, not the addresses of its interfaces.
        (self.tmp / "fw" / "database").mkdir()
        (self.tmp / "fw" / "database" / "netobj_objects.C").write_text(
            "(\n"
            "\t: (net-a\n\t\t:type (network)\n\t\t:ipaddr (10.0.1.0)\n\t)\n"
            "\t: (Peer-GW1 \n\t\t:ipaddr (192.0.2.1)\n\t\t:interfaces (\n"
            "\t\t\t: (\n\t\t\t\t:ipaddr (10.9.9.9)\n\t\t\t)\n\t\t)\n\t\t:type (gateway)\n\t)\n"
            "\t: (east-cluster\n\t\t:type (gateway_cluster)\n\t\t:ipaddr (192.0.2.2)\n\t)\n"
            "\t: (no-address\n\t\t:type (gateway)\n\t)\n"
            "\t: (host-b\n\t\t:type (host)\n\t\t:ipaddr (10.0.2.1)\n\t)\n"
            ")\n")
        status = subprocess.run(["bash", "-s"], input=REMOTE_SCRIPT, stdout=subprocess.PIPE,
                                universal_newlines=True, timeout=10).stdout
        for sec in (self.fetch(), split_sections(status)):
            self.assertEqual(sec["gateways"], "192.0.2.1 Peer-GW1\n192.0.2.2 east-cluster")

    def test_two_traffic_samples(self):
        self.stub("vpn", """#!/bin/bash
[ "$*" = "tu tlist" ] || { echo "stub vpn $*"; exit 0; }
echo "$(date +%s) $SAMPLE"
""")
        for state, debug, low, high in (("| Connected |", 0, 2, 5), ("| Disconnected |", 0, 0, 1),
                                        ("| Connected |", 3, 3, 9)):
            with self.subTest(state=state, debug=debug), mock.patch.dict(os.environ, SAMPLE=state), \
                    mock.patch.object(collect, "SAMPLE_SECONDS", 2):
                sec = self.fetch(debug)
                first, second = (int(sec[name].split()[0]) for name in ("tlist_before", "tlist"))
                self.assertTrue(low <= second - first <= high, second - first)
                self.assertLessEqual(abs(int(sec["clock_before"].split()[0]) - first), 1)

    def test_status_command_takes_one_sample(self):
        self.assertNotIn("sleep", REMOTE_SCRIPT)
        self.assertNotIn("tlist_before", REMOTE_SCRIPT)
        self.assertNotIn("clock_before", REMOTE_SCRIPT)

    def test_only_listing_forms_of_vpn_tu(self):
        for script in (diag_script(), diag_script(30), REMOTE_SCRIPT):
            commands = re.findall(r"vpn tu[^\n]*", script)
            self.assertTrue(commands)
            for c in commands:
                self.assertRegex(c, r"^vpn tu (tlist|list ike) 2>&1 </dev/null\)?$")

    def test_missing_logs_are_empty_sections(self):
        sec = self.fetch()
        self.assertEqual((sec["ikev2trace"], sec["ikev1trace"], sec["ikedlog"]), ("", "", ""))

    def test_files_are_newest_last(self):
        for name, age in (("iked0", 10), ("iked1", 30), ("vpnd", 20)):
            f = self.log / f"{name}.ikev2trace"
            f.write_text(name + "\n")
            os.utime(f, (time.time() - age,) * 2)
        self.assertEqual(self.fetch()["ikev2trace"].split(), ["iked1", "vpnd", "iked0"])

    def test_trace_keeps_only_the_last_2_mb(self):
        (self.log / "iked0.ikev2trace").write_text("OLD\n" + "x" * 99 + "\n" + "y\n" * 1_000_000)
        trace = self.fetch()["ikev2trace"]
        self.assertNotIn("OLD", trace)
        self.assertLessEqual(len(trace), 2_000_001)
        self.assertGreater(len(trace), 1_999_000)

    def test_ikedlog_keeps_recent_failure_lines(self):
        (self.log / "iked0.elg").write_text(
            "all fine\n" + "".join(f"{i} NO_PROPOSAL_CHOSEN\n" for i in range(2500)))
        lines = self.fetch()["ikedlog"].splitlines()
        self.assertEqual(len(lines), 2000)
        self.assertEqual(lines[-1], "2499 NO_PROPOSAL_CHOSEN")

    def test_ikedlog_wording(self):
        wanted = ["TS_UNACCEPTABLE", "AUTHENTICATION_FAILED", "INVALID_KE_PAYLOAD", "Timeout",
                  "No proposal chosen", "authentication failed",
                  "rexmission_opaque::Xmit: Sent 236 bytes using UDP (IPv4) to 10.50.101.101 (1/12)"]
        (self.log / "vpnd.elg").write_text("\n".join(["boring", *wanted, "boring"]))
        self.assertEqual(self.fetch()["ikedlog"].splitlines(), wanted)

    def test_log_cannot_forge_a_marker(self):
        # splitlines() also breaks on \r, \x0b, \x0c, \x1c, \x85 and U+2028.
        evil = "".join(f"timeout{sep}{MARKER} tlist\nforged\n"
                       for sep in ("", "\n", "\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028"))
        evil += f"{MARKER} end\n@@CPVPN{MARKER} end\n"
        for name in ("iked0.ikev2trace", "iked0.ikev1trace", "iked0.elg"):
            (self.log / name).write_bytes(evil.encode())
        raw = fetch_diag(Target("gw", "u"), "Peer01")
        self.assertEqual(raw.count(MARKER), 19)  # 18 sections and the end
        self.assertEqual(split_sections(raw)["tlist"], "stub vpn tu tlist")

    def test_non_utf8_log(self):
        (self.log / "iked0.elg").write_bytes(b"\xff\x00 timeout\n")
        self.assertIn("timeout", self.fetch()["ikedlog"])

    def test_peer_is_not_sent(self):
        peer = "x'; touch pwned; '"
        with mock.patch.object(collect, "_run_diag", return_value=(f"{MARKER} end\n", "", 0)) as run:
            fetch_diag(Target("gw", "u"), peer)
        self.assertNotIn("pwned", repr(run.call_args))

    def test_connection_failure(self):
        self.stub("ssh", "#!/bin/bash\necho 'Connection refused' >&2\nexit 255\n")
        with self.assertRaisesRegex(CollectError, "u@gw: Connection refused"):
            self.fetch()

    def test_timeout(self):
        self.stub("ssh", "#!/bin/bash\nexec sleep 30\n")
        with mock.patch.object(collect, "DIAG_TIMEOUT", -14):
            with self.assertRaisesRegex(CollectError, "timed out"):
                self.fetch()


class DebugTests(GatewayCase):
    def test_off_by_default(self):
        self.fetch()
        self.assertEqual(self.debug_calls(), [])
        self.assertNotIn("vpn debug", diag_script())

    def test_seconds_are_validated(self):
        for bad in ("30", 1.5, True, None, -1, MAX_DEBUG_SECONDS + 1, "1; reboot"):
            with self.subTest(bad), self.assertRaises(ValueError):
                fetch_diag(Target("gw", "u"), "Peer01", bad)
        self.assertFalse(self.ssh_args.exists())

    def test_normal_run(self):
        seen = []
        sec = self.fetch(1, on_debug=lambda: seen.append((self.debug_calls(), self.daemons_in_debug())))
        # told while debug is on
        self.assertEqual(seen, [(START, ["iked0.on", "iked1.ike", "iked1.on", "vpnd.ike", "vpnd.on"])])
        self.assertEqual(self.debug_calls(), START + STOP)
        self.assertEqual(sec["debug"], CONFIRMED)
        self.assertEqual(self.daemons_in_debug(), [])
        self.assertIn("ikedlog", sec)

    def test_debug_is_off_before_collection(self):
        self.fetch(1)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(calls[:8], ["tu tlist", *START, *STOP, "tu tlist"])

    def test_watchdog_is_cancelled_after_a_normal_run(self):
        self.assertIn(f"{MARKER} end", run_script(diag_script(1, margin=1)))
        time.sleep(2.5)
        self.assertEqual(self.debug_calls(), START + STOP)

    def test_debug_that_was_on_before_is_off_afterwards(self):
        for cmd in ("on", "ikeon"):
            subprocess.run(["vpn", "debug", cmd], check=True)
        raw = run_script(diag_script(1))
        self.assertEqual((problems(raw), self.daemons_in_debug()), ("", []))

    def test_start_without_effect_is_reported(self):
        # The commands exit with 0, so only the missing log lines give it away.
        with mock.patch.dict(os.environ, IGNORE="on:vpnd on:iked0 on:iked1 ikeon:vpnd ikeon:iked1"):
            said = problems(run_script(diag_script(1, margin=1)))
        self.assertIn("could not confirm that VPN daemon debug was on (iked0, iked1, vpnd)", said)
        self.assertIn("could not confirm that the IKE trace was on", said)
        self.assertIn("could not confirm that VPN debug is off", said)  # unknown is not off

    def check_stop_without_effect(self, ignored):
        with mock.patch.dict(os.environ, IGNORE=ignored):
            raw = run_script(diag_script(1, margin=4))
        self.assertIn("could not confirm that VPN debug is off (iked1)", problems(raw))
        self.assertIn("run these on the gateway: vpn debug ikeoff; vpn debug off", problems(raw))
        self.assertTrue(self.wait_for(lambda: self.debug_calls()[:8] == START + STOP + STOP))

    def test_ikeoff_without_effect_is_reported_and_watchdog_retries_both(self):
        self.check_stop_without_effect("ikeoff:iked1")

    def test_off_without_effect_is_reported_and_watchdog_retries_both(self):
        self.check_stop_without_effect("off:iked1")

    def test_old_markers_confirm_nothing(self):
        old = "[iked1 100 200]@gw[19 Dec  6:04:10][tunnel] VPN-1 daemon: "
        (self.log / "iked1.elg").write_text(
            f"{old}starting debug - x\n{old}start IKE logging\n{old}stop IKE logging\n{old}stopping debug - x\n")
        with mock.patch.dict(os.environ, IGNORE="on:iked1 off:iked1"):
            raw = run_script(diag_script(1, margin=1))
        self.assertIn("on iked1: not confirmed", raw)
        self.assertIn("off iked1: not confirmed", raw)

    def test_only_running_daemons_are_expected_to_answer(self):
        self.stub("ps", "#!/bin/bash\necho /opt/fw1/bin/vpnd 0\n")  # a version without iked
        debug = split_sections(run_script(diag_script(1)))["debug"]
        self.assertEqual(debug.splitlines(), ["on vpnd: confirmed", "ikeon vpnd: confirmed", "waiting: 1",
                                              "ikeoff vpnd: confirmed", "off vpnd: confirmed"])

    def test_no_watchdog_means_no_debug(self):
        self.stub("setsid", "#!/bin/bash\nexit 1\n")
        raw = fetch_diag(Target("gw", "u"), "Peer01", 5)
        self.assertEqual(self.debug_calls(), STOP)
        self.assertIn("watchdog", problems(raw))

    def test_no_problem_without_debug(self):
        self.assertEqual(capture_problems(f"{MARKER} hostname\ngw\n{MARKER} end\n"), [])

    def test_signals_switch_off(self):
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGPIPE):
            with self.subTest(sig.name):
                _remove(self.calls)
                p = self.start(diag_script(60))
                p.send_signal(sig)
                p.wait(8)
                self.assertEqual(self.debug_calls(), START + STOP)
                p.stdin.close()

    def test_closed_connection_switches_off_early(self):
        p = self.start(diag_script(60))
        p.stdin.close()
        p.wait(8)
        self.assertEqual(self.debug_calls(), START + STOP)

    def test_watchdog_covers_a_killed_script(self):
        p = self.start(diag_script(60))
        p.kill()
        p.wait()
        began = time.monotonic()
        p.stdout.read()  # nothing may keep the connection open
        self.assertLess(time.monotonic() - began, 1)
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP))

    def test_no_read_with_a_timeout(self):
        # It crashed bash 4.4.20 on a real gateway while debug was on.
        self.assertNotRegex(diag_script(30), r"\bread\b[^\n]*\s-\w*t")

    def test_fd_3_is_not_redirected_for_a_function_or_a_command_in_one(self):
        # It makes bash 4.4.20 free memory twice. On a real gateway, commands then
        # got garbage for arguments ("timeout: invalid time interval") or did not
        # start, depending on the rest of the script.
        for script in (diag_script(), diag_script(30)):
            lines = [line.strip() for line in script.splitlines()
                     if re.search(r"3[<>]", line) and not line.strip().startswith("#")]
            self.assertEqual([x for x in lines if "exec" not in x], [])
            self.assertIn("{ exec 3<&0 </dev/null; cpvpn_main; exit; }", lines)

    def test_watchdog_covers_a_hanging_script(self):
        p = self.start(diag_script(1, margin=1))
        p.send_signal(signal.SIGSTOP)  # alive, but no trap or timer of its own can run
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP))
        self.assertIsNone(p.poll())

    def test_a_call_counts_when_it_is_done(self):
        """The watchdog runs on after a test has seen its last call. If the command was
        still writing its logs then, it did so while the directory was being deleted."""
        (self.tmp / "hook").write_text("sleep 0.3\n")
        p = self.start(diag_script(1, margin=1))
        p.send_signal(signal.SIGSTOP)
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP, 15))
        self.assertEqual(self.daemons_in_debug(), [])

    def test_watchdog_outlives_a_signal_to_the_process_group(self):
        p = subprocess.Popen(["bash", "-s"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             start_new_session=True)
        p.stdin.write(diag_script(1, margin=1).encode())
        p.stdin.flush()
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START))
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        p.stdin.close()
        self.assertTrue(self.wait_for(lambda: self.debug_calls() == START + STOP))

    def test_killed_client_switches_off(self):
        code = ("from cp_vpn.collect import *\n"
                "fetch_diag(Target('gw', 'u'), 'Peer01', 60)")
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            with self.subTest(sig.name):
                _remove(self.calls)
                p = subprocess.Popen([sys.executable, "-c", code], cwd=ROOT,
                                     stderr=subprocess.DEVNULL)
                self.assertTrue(self.wait_for(lambda: self.debug_calls() == START))
                p.send_signal(sig)
                p.wait(10)
                self.assertTrue(self.wait_for(
                    lambda: self.debug_calls() == START + STOP))


class NewLogLinesTests(GatewayCase):
    """After --debug, ikedlog holds only lines written since debug was started."""

    def ikedlog(self, on_ikeon, debug_seconds=1):
        """Collect; the shell code runs in $L, the log directory, once debug is on."""
        (self.tmp / "hook").write_text(
            f'[ "$*" != "debug ikeon" ] || ( cd "$FWDIR/log"; {on_ikeon} )\n')
        raw = run_script(diag_script(debug_seconds))
        self.assertEqual(problems(raw), "")  # confirmed across rotation too
        return [line for line in split_sections(raw)["ikedlog"].splitlines()
                if line and "VPN-1 daemon: " not in line]

    def setUp(self):
        super().setUp()
        (self.log / "iked0.elg").write_text("old timeout\n")

    def test_appended(self):
        self.assertEqual(self.ikedlog("echo new timeout >> iked0.elg"), ["new timeout"])

    def test_nothing_new(self):
        self.assertEqual(self.ikedlog(":"), [])

    def test_new_file(self):
        self.assertEqual(self.ikedlog("echo new timeout >> iked1.elg"), ["new timeout"])

    def test_rotated(self):
        self.assertEqual(self.ikedlog(
            "echo one timeout >> iked0.elg; mv iked0.elg iked0.elg.0; echo two timeout > iked0.elg"),
            ["one timeout", "two timeout"])

    def test_rotated_twice_with_an_older_rotation_present(self):
        (self.log / "iked0.elg.0").write_text("ancient timeout\n")
        self.assertEqual(self.ikedlog(
            "r() { mv iked0.elg.1 iked0.elg.2 2>/dev/null; mv iked0.elg.0 iked0.elg.1; mv iked0.elg iked0.elg.0; };"
            "echo one timeout >> iked0.elg; r; echo two timeout > iked0.elg; r; echo three timeout > iked0.elg"),
            ["one timeout", "two timeout", "three timeout"])

    def test_copied_and_truncated(self):
        (self.log / "iked0.elg").write_text("old timeout\n" * 500)
        self.assertEqual(self.ikedlog(
            "echo one timeout >> iked0.elg; cp iked0.elg iked0.elg.0; echo a timeout > iked0.elg"),
            ["one timeout", "a timeout"])

    def test_without_debug_existing_lines_are_read(self):
        self.assertEqual(self.ikedlog(":", debug_seconds=0), ["old timeout"])
        self.assertEqual(self.debug_calls(), [])


FIX = Path(__file__).parent / "fixtures"
ELG = (FIX / "elg_no_proposal.txt").read_text()  # real, R82.20
KEPT = re.compile(
    r"setLog: |getIKEPeerObj: entering|has failed\. status|processNotification: |Xmit: Sent"
    r"|received ipaddr .* found fwobj: |>>> PROCESS INCOMING MESSAGE|IncomingUDPPacket: handled"
    r"|Activating exchange|>>> EXCHANGE: |incoming_data: Received |^[^\[]")


def entry(text, daemon="iked1", topic="[ikev2]", at="6:04:20"):
    return f"[{daemon} 147822 4064277824]@gw[20 Dec  {at}]{topic} {text}\n"


def routine(peer="10.9.9.9", text="Child SA exchange: Completed."):
    """A keepalive or rekey that worked, with the chatter around it."""
    return "".join([
        entry(f"fwisakmpd_process_incoming_data: Received UDP (IPv4) packet from {peer} (port: 500)", topic="[tunnel]"),
        entry("        >>> EXCHANGE: 7"),
        entry("        >>> PROCESS INCOMING MESSAGE"),
        entry("vpn1SADB::storeIkeSA: timeout: 86400, current ttl: 83829"),
        entry("vpn1SADB::storeIkeSA: Storing with existing timeout = 83829."),
        entry("Exchange::processNotification: Initial contact"),
        entry("Exchange::setLog: Setting log message:"), f"{text}\n..\n",
        entry(f"ikev2Mediator::getIKEPeerObj: entering: ipaddr {peer}"),
        entry(f"rexmission_opaque::Xmit: Sent 236 bytes using UDP (IPv4) to {peer} (1/12)"),
        entry("HandleIncomingUDPPacket: handled 1", topic="[tunnel]"),
    ])


IDLE = "".join([  # a keepalive as it usually is: nothing of interest
    entry("fwisakmpd_process_incoming_data: Received UDP (IPv4) packet from 10.9.9.9 (port: 500)", topic="[tunnel]"),
    entry("        >>> EXCHANGE: 7"), entry("        >>> PROCESS INCOMING MESSAGE"),
    entry("tnlmon_job_invoker: vpnd_ioctl for getting job list has failed", topic="[tunnel]"),
    entry("CCplogUtils::FillVarArg: str: No proposal chosen.", topic="[CPLOG]"), "Received: No proposal chosen.\n",
    entry("HandleIncomingUDPPacket: handled 1", topic="[tunnel]")])


def failure(peer="10.50.101.101", number=97982, daemon="iked1"):
    return ELG.replace("10.50.101.101", peer).replace("97982", str(number)).replace(
        "cpvpn-diag-peer01", f"gw-{peer}").replace("[iked1 ", f"[{daemon} ")


class FilterTests(GatewayCase):
    def ikedlog(self, **logs):
        for name, text in logs.items():
            (self.log / f"{name}.elg").write_text(text)
        return self.fetch()["ikedlog"]

    def diagnose(self, log, peer="10.50.101.101", trace=""):
        routes = "".join(f"<{h}, {h}; {h}, 00000000, 00000000, 00000006, 00000001>\n"
                         for h in ("0a326565", "0a010101", "0a020202", "0a090909"))
        now = int(datetime(2026, 12, 20, 6, 4, 50, tzinfo=timezone(timedelta(hours=-5))).timestamp())
        return diagnose(f"{MARKER} clock\n{now} 2026 -0500\n{MARKER} routing\n{routes}"
                        f"{MARKER} ikev2trace\n{trace}\n{MARKER} ikedlog\n{log}\n{MARKER} end\n", peer)

    def test_real_failure_is_kept_whole_and_in_order(self):
        out = self.ikedlog(iked1=ELG).splitlines()
        names = set()
        want = []
        for line in ELG.splitlines():
            if "found fwobj: " in line:
                if line.split("received ipaddr", 1)[1] in names:
                    continue
                names.add(line.split("received ipaddr", 1)[1])
            if KEPT.search(line) and line.strip():
                want.append(line)
        got = [line for line in out if line.strip()]
        self.assertEqual(got, [line for line in want if line in got])  # whole, in order
        missing = [line for line in want if line not in got]
        # Only separators with nothing of interest next to them may be left out.
        self.assertTrue(all(">>> EXCHANGE" in m or "handled" in m for m in missing), missing)

    def test_outcome_of_successful_negotiations_is_kept(self):
        done = entry("ikeExchangeFlowHandler::exchangeCompleted: Exchange 'Auth for responder' (id: 7) "
                     "completed successfully")
        worked = routine().replace(entry("HandleIncomingUDPPacket: handled 1", topic="[tunnel]"),
                                   entry("        >>> EXCHANGE: 'Auth for responder' (7)") + done)
        idle = IDLE.replace(entry("HandleIncomingUDPPacket: handled 1", topic="[tunnel]"),
                            done.replace("Auth", "Informational"))
        out = self.ikedlog(iked1=idle * 3 + worked + idle * 3)
        self.assertIn(done, out)
        self.assertIn("Setting log message", out)
        self.assertNotIn("Informational", out)

    def test_packet_of_another_ike_version_is_kept(self):
        line = entry("fwisakmpd_process_incoming_data: Received a packet of an unsupported ike version for "  # real
                     "peer 10.50.101.101 (packet version: ikev1, configured version: ikev2)", topic="[tunnel]")
        self.assertIn(line, self.ikedlog(iked1=IDLE + line + IDLE))

    def test_log_alone_gives_the_same_diagnosis_as_the_trace(self):
        log = self.ikedlog(iked1=IDLE * 20 + ELG + IDLE * 20)
        by_log = self.diagnose(log)
        by_trace = self.diagnose("", trace=(FIX / "elg_no_proposal_trace.txt").read_text())
        self.assertEqual((by_log.stage, by_log.cause, by_log.fix, by_log.candidates),
                         (by_trace.stage, by_trace.cause, by_trace.fix, by_trace.candidates))
        self.assertEqual(by_log.stage, "IKE_SA_INIT")
        self.assertEqual(self.diagnose(log, "cpvpn-diag-peer01"), by_log)  # by name, without SAs

    def test_chatter_is_left_out(self):
        self.assertEqual(self.ikedlog(iked1=IDLE * 50), "")
        out = self.ikedlog(iked1=IDLE * 50 + routine() + IDLE * 50)
        self.assertNotIn("storeIkeSA", out)
        self.assertLess(len(out.splitlines()), 15)

    def test_filtering_never_changes_the_diagnosis(self):
        rng = random.Random(1)
        peers = {"10.1.1.1": failure("10.1.1.1", 1), "10.2.2.2": failure("10.2.2.2", 2, "iked0")}
        # Cut short, so that only separators keep the rest from being tied to it.
        cut = failure("10.2.2.2", 3)
        cut = cut[:cut.index("ikeExchangeFlowHandler::exchangeCompleted")].rsplit("\n", 1)[0] + "\n"
        orphan = entry("ikeExchangeFlowHandler::exchangeCompleted: Exchange 'Initial for initiator' "
                       "(id: 9) has failed. status=timeout (final), state=message sent")
        resend = "".join(entry(f"rexmission_opaque::Xmit: Sent 236 bytes using UDP (IPv4) to 10.9.9.9 ({n}/12)",
                               at=f"6:04:{20 + n}") for n in range(1, 5))
        pieces = [IDLE, IDLE, routine(), routine("10.1.1.1"), cut, orphan, resend, *peers.values()]
        for round_ in range(12):
            full = "".join(rng.choices(pieces, k=12))
            small = self.ikedlog(iked1=full)
            for peer in (*peers, "10.9.9.9"):
                with self.subTest(round=round_, peer=peer):
                    self.assertEqual(self.diagnose(small, peer), self.diagnose(full, peer))

    def test_over_the_limit_whole_old_stretches_go_routine_ones_first(self):
        started = entry("VPN-1 daemon: starting debug - x", topic="[tunnel]")
        out = self.ikedlog(iked1=started + failure("10.1.1.1") + routine() * 1000)
        self.assertLessEqual(len(out.splitlines()), 2000)
        self.assertGreater(len(out.splitlines()), 1900)
        self.assertIn(started, out)
        self.assertEqual(self.diagnose(out, "10.1.1.1"), self.diagnose(failure("10.1.1.1"), "10.1.1.1"))

        out = self.ikedlog(iked1="".join(failure("10.2.2.2", n) for n in range(500)) + failure("10.1.1.1", 999))
        self.assertLessEqual(len(out.splitlines()), 2000)
        self.assertIn("(id: 999) has failed", out)
        self.assertNotIn("(id: 0) has failed", out)
        # Every failure that is left still has its message and its peer.
        self.assertEqual(out.count("has failed"), out.count("setLog: "))
        self.assertEqual(out.count("has failed"), out.count("getIKEPeerObj: "))

    def test_thread_without_separators(self):
        out = self.ikedlog(vpnd=entry("IKEv1 negotiation timed out", daemon="vpnd") * 5000)
        self.assertEqual(len(out.splitlines()), 2000)

    def test_keys_are_masked(self):
        out = self.ikedlog(iked1="".join([
            entry("no response, SKEYID = 00112233445566778899aabbccddeeff00112233"),
            entry("no response, sk_ei: 0011aabb"),
            entry("no response, 00 11 22 33 44 55 66 77 88 99 aa bb"),
            entry("no response, shared secret: two words"),
            entry("no response, password=hunter2"),
            entry("no response, " + "QUJD" * 16 + "=="),
            entry("no response, AUTH: Pre-shared secret. SPIs 8f95a285d867f39a 2001:db8:0:1:2:3:4:5")]))
        for secret in ("0011", "00 11", "two", "words", "hunter2", "QUJD"):
            self.assertNotIn(secret, out)
        self.assertIn("AUTH: Pre-shared secret. SPIs 8f95a285d867f39a 2001:db8:0:1:2:3:4:5", out)


    def test_value_derived_from_the_pre_shared_key_stays_on_the_gateway(self):
        # Real wording, made-up value. The other lines are there to have the
        # line kept for its names, its place or different punctuation.
        value = "E0467A33C1D2"
        line = f"get_shared_secret: comm peer -> {value}"
        (self.tmp / "hook").write_text(f"""[ "$*" != "debug ikeon" ] || cat >> "$FWDIR/log/iked1.elg" <<'X'
{entry(line, topic="")}{entry(line.replace("comm", "timeout-invalid id"), topic="")}\
{entry(line.replace(":", " (no response)"), topic="")}\
{entry("Exchange::setLog: Setting log message:")}{line}
{line.replace(":", "")}
{failure()}X
""")
        with mock.patch.dict(os.environ, IGNORE=""):
            raw = fetch_diag(Target("gw", "u"), "Peer01", 1)
        self.assertIn("has failed. status=doomed", raw)
        self.assertNotIn(value, raw)

    def test_key_material_in_traces_is_masked(self):
        # AUTH is computed with the pre-shared key; IKEv1 hashes allow guessing it.
        trace = (FIX / "trace_ikev2_sample.txt").read_text()
        data = "9f 6b 32 36 b4 87 ac ef 27 53 90 c2"
        for ext in ("ikev2trace", "ikev1trace"):
            (self.log / f"iked1.{ext}").write_text(trace.replace("[removed]", data))
        sec = self.fetch()
        for ext in ("ikev2trace", "ikev1trace"):
            self.assertNotIn("9f 6b", sec[ext])
            self.assertNotIn("90 c2", sec[ext])
            self.assertEqual(sec[ext].strip(), trace.replace("[removed]", "<masked>").strip())


class BadCommandTests(GatewayCase):
    """Commands that read stdin or hang must not stop the rest of the script."""

    def test_command_that_reads_stdin(self):
        for name in ("vpn", "fw", "cpstat"):
            self.stub(name, f'#!/bin/bash\necho "{name} $*" >> "$CALLS"\ncat >> "$CALLS"\necho "read {name}"\n')
        with subprocess.Popen(["bash", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            out = p.communicate(REMOTE_SCRIPT.encode(), timeout=10)[0].decode()
        for raw in (out, run_script(diag_script()), run_script(diag_script(1))):
            sec = split_sections(raw)
            self.assertIn(f"{MARKER} end", raw)
            self.assertEqual((sec["tlist"], sec["ike"], sec["cpstat"], sec["routing"]),
                             ("read vpn", "read vpn", "read cpstat", "read fw"))
        calls = self.calls.read_text()
        self.assertEqual(calls.count("vpn debug ikeoff"), 2)  # start and stop
        self.assertNotIn("sec ", calls)  # no script line was swallowed

    def hang(self, pattern):
        """A vpn that ignores TERM and hangs when its arguments match."""
        self.stub("vpn", '#!/bin/bash\necho "$*" >> "$CALLS"\n'
                         f'case "$*" in {pattern}) trap "" TERM; while :; do sleep 1; done ;; esac\n')

    def test_hanging_status_command(self):
        self.hang('"tu tlist"')
        raw = run_script(diag_script(1, command_seconds=1))
        self.assertIn(f"{MARKER} end", raw)
        self.assertEqual(split_sections(raw)["routing"], "stub fw tab -t vpn_routing -u")
        self.assertEqual(self.debug_calls(), START + STOP)
        self.assertEqual(capture_problems(raw)[0], "the gateway command 'vpn tu tlist' timed out; its data is incomplete")

    def test_hanging_ikeon(self):
        self.hang('"debug ikeon"')
        raw = run_script(diag_script(1, command_seconds=1))
        self.assertIn(f"{MARKER} end", raw)
        self.assertEqual(self.debug_calls(), START + STOP)
        self.assertIn("could not confirm that the IKE trace was on", problems(raw))

    def test_hanging_ikeoff(self):
        self.hang('"debug ikeoff"')
        # The margin leaves room for the hung command's own limit (1 s, then 5 s to KILL)
        # and for waiting for the log lines (1 s).
        raw = run_script(diag_script(1, margin=10, command_seconds=1))
        self.assertIn(f"{MARKER} end", raw)
        self.assertEqual(self.debug_calls()[:6], START + STOP)
        self.assertIn("could not confirm that VPN debug is off", problems(raw))
        self.assertTrue(self.wait_for(lambda: self.debug_calls()[:8] == START + STOP + STOP, 20))


if __name__ == "__main__":
    unittest.main()
