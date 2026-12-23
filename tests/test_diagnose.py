# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cp_vpn.diagnose import diagnose

FIX = Path(__file__).parent / "fixtures"
# Real: gwr8220 (R82.20) calling a peer that had no connection loaded for it.
REAL_FAIL = (FIX / "trace_no_proposal.txt").read_text()
# Real: the daemon log (iked1.elg, `vpn debug on`) of another such attempt, from
# the arrival of the reply on, and the trace of the same attempt. Key material,
# SPIs and pointers are removed. The [process pid thread]@host prefix had been
# cut off when the lines were saved, and was put back.
ELG = (FIX / "elg_no_proposal.txt").read_text()
ELG_TRACE = (FIX / "elg_no_proposal_trace.txt").read_text()
ELG_NOW = datetime(2026, 12, 20, 6, 5, 0, tzinfo=timezone(timedelta(hours=-5)))
NOW = datetime(2026, 12, 20, 5, 54, 30, tzinfo=timezone(timedelta(hours=-5)))
IP, NAME = "10.50.101.101", "cpvpn-diag-peer01"
ROUTES = """\
<0a326565, 0a326565; 0a326565, 00000000, 00000000, 00000006, 00000001, 0a326565, 0a326565>
<c000020b, c000020b; c000020b, 00000000, 00000000, 00000005, 00000001, c000020b, c000020b>
"""
TLIST_UP = f"""\
+---+---+---+
| Peer: {IP} - {NAME} | MSA: 1 | i: 1 |
| Tunnel created: Dec 20 05:54:20 | IPsec, IKEv2 | |
| Tunnel expiration: Dec 20 06:54:20 | Connected | |
+---+---+---+
"""
# What R82.20 lists for a while after a failed attempt.
TLIST_LARVAL = f"""\
+---+---+---+
| Peer: {IP} - {NAME} | MSA: 1 | i: 0 ref: -- 39/60 |
| Tunnel created: | IPsec, IKEv1 | |
+---+---+---+
"""


NO_TUNNELS = "There are no tunnels"


def raw(trace="", log="", tlist="", now=NOW):
    return (f"@@CPVPN@@ hostname\ngw\n@@CPVPN@@ clock\n{int(now.timestamp())} {now.year} -0500\n"
            f"@@CPVPN@@ tlist\n{tlist or NO_TUNNELS}\n@@CPVPN@@ routing\n{ROUTES}\n"
            f"@@CPVPN@@ ikev2trace\n{trace}\n@@CPVPN@@ ikedlog\n{log}\n@@CPVPN@@ end\n")


def synthetic(type_, notify="", at="05:54:00", status="failure (final)", direction="Outbound",
              reply=True, ip=IP, name=NAME, request=""):
    """Hand-written exchange in the real layout, with real notify names except
    "Cookie", "INVALID_MAJOR_VERSION" and those that are unknown on purpose."""
    def msg(resp, body):
        return (f'<Message Valid="Yes" Initiator="{"No" if resp else "Yes"}" '
                f'Response="{"Yes" if resp else "No"}">\n'
                f"<arrivalTime>2026-12-20T{at}</arrivalTime>\n<Payloads>\n{body}\n</Payloads>\n</Message>\n")
    note = f'<Payload Type="Notify">\n<Type>{notify}</Type>\n</Payload>' if notify else ""
    return (f'<Exchange serial="1" Peer="{name}" Dir="{direction}" Type="{type_}">\n<peerIP>{ip}</peerIP>\n'
            + msg(False, request) + (msg(True, note) if reply else "")
            + f"<final_status>{status}</final_status>\n</Exchange>\n")


def ts(local, remote):
    """Request payloads asking for one subnet pair, given as address ranges."""
    return "\n".join(f'<Payload Type="{kind}">\n<TrafficSelector Type="TS_IPV4_ADDR_RANGE">\n'
                     f"<range>{r}</range>\n</TrafficSelector>\n</Payload>"
                     for kind, r in (("TSi", local), ("TSr", remote)))


def message(response, at, notify=""):
    """One more synthetic message, to put inside an exchange."""
    note = f'<Payload Type="Notify">\n<Type>{notify}</Type>\n</Payload>\n' if notify else ""
    return (f'<Message Response="{"Yes" if response else "No"}">\n<arrivalTime>2026-12-20T{at}'
            f"</arrivalTime>\n<Payloads>\n{note}</Payloads>\n</Message>\n")


def extend(exchange, *messages):
    return exchange.replace("<final_status>", "".join(messages) + "<final_status>")


def xmit(*sends, proto="UDP"):
    """Synthetic resend lines, in the wording R82.20 logs: (time, attempt of 12)."""
    return "".join(f"[iked1 1 2]@gw[20 Dec  {at}][ikev2] rexmission_opaque::Xmit: "
                   f"Sent 236 bytes using {proto} (IPv4) to {IP} ({n}/12)\n" for at, n in sends)


# The first five sends of a message at the real pace. At 05:54:30, the time in
# raw(), the sixth is not due yet.
SENDING = [("5:54:20", 1), ("5:54:21", 2), ("5:54:23", 3), ("5:54:25", 4), ("5:54:27", 5)]


def tunnel(created, local="10.1.1.0/24", remote="10.2.1.0/24"):
    return f"""\
+---+---+---+
| Peer: {IP} - {NAME} | MSA: 1 | i: 1 |
| Local TS: {local} | | |
| Remote TS: {remote} | | |
| Tunnel created: Dec 20 {created} | IPsec, IKEv2 | |
| Tunnel expiration: Dec 20 06:50:00 | Connected | |
+---+---+---+
"""


CHILD, OK = "[IPsec] Create Child SA", "success (final)"
PAIR_A = ts("10.1.1.0 - 10.1.1.255", "10.2.1.0 - 10.2.1.255")
PAIR_B = ts("10.1.9.0 - 10.1.9.255", "10.2.1.0 - 10.2.1.255")


def auth(method):
    return f'<Payload Type="Auth">\n<Method>{method}</Method>\n</Payload>'


class RealFailure(unittest.TestCase):
    def test_no_proposal(self):
        d = diagnose(raw(REAL_FAIL), NAME)
        self.assertEqual((d.status, d.stage), ("DOWN", "IKE_SA_INIT"))
        self.assertIn("proposal rejected", d.cause)
        self.assertEqual(d.evidence, ['"No proposal chosen" from peer, 05:53:52',
                                      "we offered AES-256, HMAC-SHA2-256, Group 19 (phase 1)"])
        # What was really wrong in the lab has to be among the candidates.
        self.assertIn("the peer has no connection configured for this gateway", d.candidates)

    def test_by_ip_and_case(self):
        for who in (IP, NAME.upper()):
            self.assertEqual(diagnose(raw(REAL_FAIL), who).peer, f"{NAME} ({IP})")


class RealLog(unittest.TestCase):
    """The daemon log is the only evidence for peers whose iked has no trace."""

    def test_same_verdict_from_trace_log_and_both(self):
        trace, log, both = (diagnose(raw(now=ELG_NOW, **kw), NAME) for kw in (
            {"trace": ELG_TRACE}, {"log": ELG}, {"trace": ELG_TRACE, "log": ELG}))
        self.assertEqual((log.stage, log.status), ("IKE_SA_INIT", "DOWN"))
        self.assertEqual(log.evidence, ['"No proposal chosen" from peer, 06:04:20',
                                        "we offered AES-256, HMAC-SHA2-256, Group 19 (phase 1)"])
        self.assertEqual(log, trace)
        self.assertEqual(log, both)

    def test_needed_lines_are_enough(self):
        # The collector has to keep these line forms; see _logged().
        keep = ("::processNotification: ", "::setLog: Setting", "::getIKEPeerObj: ", "found fwobj: ",
                "::exchangeCompleted: Exchange ", ">>> PROCESS INCOMING", "HandleIncomingUDPPacket: handled")
        lines = [x for x in ELG.splitlines() if not x.startswith("[iked1") or any(k in x for k in keep)]
        self.assertLess(len(lines), 40)
        self.assertEqual(diagnose(raw(log="\n".join(lines), now=ELG_NOW), NAME),
                         diagnose(raw(log=ELG, now=ELG_NOW), NAME))

    def test_old_failure_in_the_log(self):
        d = diagnose(raw(log=ELG, now=ELG_NOW + timedelta(days=2)), IP)
        self.assertEqual(d.stage, "")
        self.assertIn("old", d.evidence[0])

    def test_tunnel_made_after_the_failure(self):
        d = diagnose(raw(log=ELG, tlist=tunnel("06:04:40"), now=ELG_NOW), IP)
        self.assertIn("no problem found", d.cause)

    def test_other_peers_log_is_ignored(self):
        d = diagnose(raw(log=ELG.replace(IP, "192.0.2.11"), now=ELG_NOW), IP)
        self.assertEqual(d.stage, "")

    def test_failure_without_a_peer_is_not_used(self):
        log = "\n".join(x for x in ELG.splitlines() if "getIKEPeerObj" not in x)
        self.assertEqual(diagnose(raw(log=log, now=ELG_NOW), IP).stage, "")

    def test_cut_off_log(self):
        for part in (ELG[:ELG.index("INTEG:")], ELG[ELG.index("INTEG:"):]):
            self.assertEqual(diagnose(raw(log=part, now=ELG_NOW), IP).stage, "")


def elg(*lines, at="5:54:00", who="iked0 147821 4064683328"):
    """Synthetic daemon log, in the layout of the real one."""
    return "".join(f"[{who}]@gw[20 Dec  {at}][ikev2] {x}\n" for x in lines)


def log_failure(kind="Initial for initiator", notify="", text="", ip=IP, id_=7,
                state="received message", **kw):
    """Synthetic, in real wording. Other cases come from the fixtures in diag/."""
    lines = [f"Exchange::processNotification: {notify}"] if notify else []
    return elg(*lines, f"Exchange::setLog: Setting log message:\n{text}\n",
               f"ikev2Mediator::getIKEPeerObj: entering: ipaddr {ip}",
               f"ikeExchangeFlowHandler::exchangeCompleted: Exchange '{kind}' (id: {id_}) has failed. "
               f"status=doomed (final), state={state}", **kw)


class Log(unittest.TestCase):
    def test_interleaved_processes_and_threads(self):
        mine = log_failure(notify="Authentication failed", kind="Auth for initiator")
        for other in ("iked1 147822 4064277824", "iked0 147821 4064683999"):
            theirs = log_failure(notify="No proposal chosen", ip="192.0.2.11", who=other)
            # Keep continuation lines with the line they belong to.
            a, b = (x.replace("\n[iked", "\0[iked").split("\0") for x in (mine, theirs))
            mixed = "\n".join(x for pair in zip(b, a) for x in pair)
            with self.subTest(other=other):
                d = diagnose(raw(log=mixed), IP)
                self.assertEqual((d.stage, d.cause), ("IKE_AUTH", "authentication rejected"))
                self.assertEqual(diagnose(raw(log=mixed), "192.0.2.11").stage, "IKE_SA_INIT")

    def test_earlier_packet_does_not_name_the_peer(self):
        # A log message for one exchange, then the failure of another.
        lines = log_failure(notify="No proposal chosen").splitlines(keepends=True)
        for boundary in ("        >>> PROCESS INCOMING MESSAGE", "HandleIncomingUDPPacket: handled 1",
                         "IKEv2_Sched_Activate: Activating exchange 8 ('DPD for initiator')",
                         "        >>> EXCHANGE: 8",
                         "fwisakmpd_process_incoming_data: Received UDP (IPv4) packet from 192.0.2.11 "
                         "(port: 500) len: 36"):
            log = "".join(lines[:-1]) + elg(boundary) + lines[-1]
            self.assertEqual(diagnose(raw(log=log), IP).stage, "", boundary)
        late = "".join(lines[:-1]) + lines[-1].replace("5:54:00", "5:54:20")
        self.assertEqual(diagnose(raw(log=late), IP).stage, "")

    def test_two_peers_named_is_no_tie(self):
        log = log_failure(notify="No proposal chosen")
        log = elg("Exchange::setLog: Setting log message:\nx",
                  "ikev2Mediator::getIKEPeerObj: entering: ipaddr 192.0.2.11") + log.split("\n\n", 1)[1]
        self.assertEqual(diagnose(raw(log=log), IP).stage, "")

    def test_newest_of_trace_and_log(self):
        t = synthetic("Authentication", "Authentication failed", at="05:53:00")
        d = diagnose(raw(t, log=log_failure(notify="No proposal chosen")), IP)
        self.assertEqual(d.stage, "IKE_SA_INIT")
        t = synthetic("Authentication", status=OK, at="05:54:10")
        self.assertEqual(diagnose(raw(t, log=log_failure(notify="No proposal chosen")), IP).stage, "")

    def test_same_id_in_another_process_is_another_attempt(self):
        # Each iked counts for itself; synthetic() always uses serial 1.
        t = synthetic("Initial", status=OK, ip="192.0.2.11", name="other")
        d = diagnose(raw(t, log=log_failure(notify="No proposal chosen", id_=1)), IP)
        self.assertEqual(d.stage, "IKE_SA_INIT")

    def test_one_child_failure_not_two(self):
        t = synthetic(CHILD, "Traffic selectors unacceptable", request=PAIR_A)
        log = log_failure("Create child SA (I)", "Traffic selectors unacceptable", id_=1)
        d = diagnose(raw(t, log=log), IP)
        self.assertFalse(any("also failed" in e for e in d.evidence))
        self.assertEqual(d, diagnose(raw(t), IP))

    def test_error_received_while_answering(self):
        d = diagnose(raw(log=log_failure("Auth for responder", "Something new")), IP)
        self.assertIn('"Something new" from peer', d.evidence)

    def test_phase_2_proposal(self):
        text = ("Received notification from peer: No proposal chosen.\n\nMy Proposal List: (Phase 2)\n-----\n"
                "Proposal Methods:\nENC: AES-256. \nINTEG: HMAC-SHA2-256. \n..")
        d = diagnose(raw(log=log_failure("Create child SA (I)", text=text)), IP)
        self.assertEqual(d.stage, "CHILD_SA")
        self.assertIn("we offered AES-256, HMAC-SHA2-256 (phase 2)", d.evidence)

    def test_no_reply_only_if_the_log_says_so(self):
        d = diagnose(raw(log=log_failure(state="waiting for arriving message")), IP)
        self.assertIn("does not answer", d.cause)
        for kind, state in (("Initial for initiator", "waiting for DH"),
                            ("Initial for responder", "message sent"), ("Initial", "new state")):
            with self.subTest(kind=kind, state=state):
                d = diagnose(raw(log=log_failure(kind, state=state, text="Some reason.")), IP)
                self.assertIn("not recognised", d.cause)
                self.assertTrue(any('"Some reason."' in e for e in d.evidence))


class Offer(unittest.TestCase):
    def test_peers_offer_is_not_ours(self):
        t = ELG_TRACE.replace('Dir="Outbound"', 'Dir="Inbound"')
        d = diagnose(raw(t, now=ELG_NOW), IP)
        self.assertIn("the peer offered AES-256, HMAC-SHA2-256, Group 19 (phase 1)", d.evidence)


class RealSuccess(unittest.TestCase):
    def test_every_exchange_of_a_working_tunnel(self):
        # Real: keepalive, full negotiation with ML-KEM, rekey, delete.
        t = (FIX / "trace_ikev2_sample.txt").read_text()
        now = datetime(2026, 12, 9, 0, 6, 30, tzinfo=NOW.tzinfo)
        d = diagnose(raw(t, now=now), "192.0.2.11")
        self.assertEqual(d.stage, "")
        self.assertEqual(d.evidence, ["last negotiation succeeded, 2026-12-09 00:06:00"])


def capture(name, *without):
    """A real failure from the lab, cut down to what the rules read, with SPIs
    and key material removed."""
    text = (FIX / "diag" / f"{name}.txt").read_text()
    for section in without:
        text, n = re.subn(rf"(?ms)^(@@CPVPN@@ {section}\n).*?(?=^@@CPVPN@@ )", r"\1", text)
        assert n == 1, section
    return text


NOT_RETRIED = "wait about a minute"


class LabScenarios(unittest.TestCase):
    """Verdicts for real captures, where possible from either source alone."""

    def check(self, name, status, stage, cause, sources=("both", "trace", "log")):
        found = {}
        for source in sources:
            with self.subTest(source=source):
                without = {"both": [], "trace": ["ikedlog"], "log": ["ikev2trace"]}[source]
                d = found[source] = diagnose(capture(name, *without), IP)
                self.assertEqual((d.status, d.stage), (status, stage))
                self.assertIn(cause, d.cause)
                self.assertNotIn("not recognised", d.cause)
                self.assertFalse([e for e in d.evidence if "Crash Detection" in e or "Initial contact" in e])
                if stage:
                    self.assertIn(NOT_RETRIED, d.fix)
        return found

    def test_baseline(self):
        self.check("baseline", "UP", "", "no problem found: the tunnel is up")

    def test_wrong_id(self):  # not a failure: the gateway takes any ID with a key
        self.check("wrong-id", "UP", "", "no problem found: the tunnel is up", ["both"])

    def test_peer_down(self):
        for d in self.check("peer-down", "DOWN", "IKE_SA_INIT", "the peer does not answer").values():
            self.assertTrue(any("UDP 500 is blocked" in c for c in d.candidates))

    def test_udp500_blocked(self):
        self.check("udp500-blocked", "DOWN", "IKE_SA_INIT", "the peer does not answer")

    def test_udp4500_blocked(self):
        found = self.check("udp4500-blocked", "DOWN", "IKE_AUTH", "UDP 4500 is probably blocked", ["both", "log"])
        for d in found.values():
            self.assertFalse([x for x in d.candidates if "peer is down" in x or "UDP 500" in x])
            self.assertIn("IKE_SA_INIT on UDP 500 was answered, 07:54:52", d.evidence)
        # The trace does not tell the port.
        d = self.check("udp4500-blocked", "DOWN", "IKE_AUTH", "the peer does not answer", ["trace"])["trace"]
        self.assertIn("UDP 4500", d.candidates[0])

    def test_ike_encryption(self):
        d = self.check("ike-encryption", "DOWN", "IKE_SA_INIT", "phase 1) proposal rejected")["both"]
        self.assertIn("differs: encryption (AES-256 here, AES-128 on the peer)", d.evidence)

    def test_ike_dh(self):
        found = self.check("ike-dh", "DOWN", "IKE_SA_INIT", "phase 1) Diffie-Hellman group mismatch")
        for source in ("both", "trace"):
            self.assertIn("differs: Diffie-Hellman group (Group 19 here, Group 14 on the peer)",
                          found[source].evidence)
        self.assertIn("we offered AES-256, HMAC-SHA2-256, Group 19 (phase 1)", found["log"].evidence)

    def test_ike_version(self):
        found = self.check("ike-version", "DOWN", "IKE_SA_INIT", "IKE version mismatch", ["both", "log"])
        for d in found.values():
            self.assertEqual(d.evidence[0], "the peer sent IKEv1, but this gateway is configured for "
                                            "IKEv2, 07:09:42")
        # The trace only has our own attempt, so the version is one candidate.
        d = self.check("ike-version", "DOWN", "IKE_SA_INIT", "proposal rejected", ["trace"])["trace"]
        self.assertTrue(any("other IKE version" in c for c in d.candidates))

    def test_ike_version_decides_over_a_later_refused_proposal(self):
        text = capture("ike-version").replace("7:09:05", "7:09:50").replace("07:09:05", "07:09:50")
        self.assertEqual(diagnose(text, IP).cause, "IKE version mismatch")

    def test_ike_version_does_not_explain_later_silence(self):
        text = capture("ike-version")
        late = synthetic("Initial", reply=False, at="07:09:50", name=NAME)
        text = text.replace("@@CPVPN@@ ikedlog\n", late + "@@CPVPN@@ ikedlog\n")
        self.assertEqual(diagnose(text, IP).cause, "the peer does not answer")

    def test_wrong_psk(self):
        for d in self.check("wrong-psk", "DOWN", "IKE_AUTH", "authentication rejected").values():
            self.assertIn("pre-shared key", d.candidates[0])
            self.assertEqual(len(d.candidates), 2)  # no certificates

    def test_esp_encryption(self):
        d = self.check("esp-encryption", "IKE-ONLY", "CHILD_SA", "encryption or integrity mismatch")["both"]
        self.assertIn("differs: encryption (AES-256 here, AES-128 on the peer)", d.evidence)

    def test_pfs(self):
        d = self.check("pfs", "IKE-ONLY", "CHILD_SA", "PFS (phase 2) Diffie-Hellman group mismatch")["both"]
        self.assertIn("differs: Diffie-Hellman group (Group 19 here, Group 14 on the peer)", d.evidence)

    def test_pfs_is_not_claimed_from_our_attempt_alone(self):
        # "No proposal chosen" for our request could be about encryption too.
        text = capture("pfs")
        text = text[:text.index('<Exchange serial="98688"')] + "@@CPVPN@@ end\n"
        d = diagnose(text, IP)
        self.assertEqual((d.stage, d.cause), ("CHILD_SA", "IPsec (phase 2) proposal rejected"))
        self.assertEqual(len(d.candidates), 2)
        self.assertIn("we offered AES-256, HMAC-SHA2-256, Group 19 (phase 2)", d.evidence)

    def test_subnet(self):
        found = self.check("subnet", "IKE-ONLY", "CHILD_SA", "subnets) do not match")
        for d in found.values():
            self.assertIn("we asked for 10.50.184.0/24 <-> 10.131.101.0/24", d.evidence)
        for source in ("both", "trace"):
            self.assertIn("differs: subnets behind the peer (10.131.101.0/24 here, 10.131.102.0/24 on the peer)",
                          found[source].evidence)

    def test_late_resend_of_an_abandoned_request(self):
        # 107 s after its first send, and 1 s after the peer answered.
        self.check("subnet-late-resend", "IKE-ONLY", "CHILD_SA", "subnets) do not match")


def two_samples(name, then, pair=None):
    """SYNTHETIC, for cases the lab did not produce: tlist_before is made from
    tlist by changing the counters, {"In": "32.93 KB", ...}, and is 5 s older."""
    text = capture(name)
    tlist = re.search(r"(?ms)^@@CPVPN@@ tlist\n(.*?)(?=^@@CPVPN@@ )", text).group(1)
    for way, value in then.items():
        tlist, n = re.subn(rf"({way} Stat:)\s*[\d.]+\s+\w+,", rf"\1 {value},", tlist)
        assert n == 1, way
    epoch = int(re.search(r"@@CPVPN@@ clock\n(\d+)", text).group(1))
    return f"@@CPVPN@@ clock_before\n{epoch - 5} 2026 -0500\n@@CPVPN@@ tlist_before\n{tlist}" + text


class Traffic(unittest.TestCase):
    """Tunnels that are up. The traffic-* captures are real: what the tool got
    from R82.20 with a ping every half second (none for traffic-none)."""

    def test_not_measured(self):
        for name in ("esp-blocked", "peer-dies", "mtu"):
            with self.subTest(name):
                d = diagnose(capture(name), IP)
                self.assertEqual((d.status, d.stage), ("UP", ""))
                self.assertIn("not measured", d.cause)

    def check(self, name, evidence):
        d = diagnose(capture(name), IP)
        self.assertEqual((d.status, d.stage), ("UP", ""))  # a sign, not a proven failure
        self.assertEqual(d.evidence, ["10.50.184.0/24 <-> 10.131.101.0/24: " + evidence])
        return d

    def test_one_way(self):
        for name in ("traffic-esp-blocked", "traffic-peer-dies"):
            with self.subTest(name):
                d = self.check(name, "840 bytes out, nothing in, within 5 s")
                self.assertIn("may not get through", d.cause)
                for word in ("ESP", "the peer is gone", "no route back", "nothing to send"):
                    self.assertTrue(any(word in c for c in d.candidates), word)

    def test_both_ways(self):
        d = self.check("traffic-both-ways", "758 bytes out, 758 bytes in, within 5 s")
        self.assertEqual(d.cause, "no problem found: the tunnel is up")
        self.assertIn("with --mtu", d.fix)
        self.assertEqual(d.candidates, [])

    def test_no_traffic_is_no_fault(self):
        d = self.check("traffic-none", "no traffic within 6 s")
        self.assertIn("no problem found", d.cause)
        self.assertIn("no traffic was seen", d.cause)
        self.assertEqual(d.candidates, [])

    def test_only_incoming_is_not_called_a_fault(self):
        # The peer pinged an address behind this gateway that nobody uses.
        d = self.check("traffic-only-in", "0 bytes out, 837 bytes in, within 5 s")
        self.assertEqual(d.cause, "no problem found: the tunnel is up")

    def test_a_packet_or_two_prove_nothing(self):
        # Seen live: one ping went out just after the tunnel came up.
        d = diagnose(two_samples("esp-blocked", {"Out": "52.92 KB"}), IP)
        self.assertIn("82 bytes out, 0 bytes in", d.evidence[0])
        self.assertIn("no problem found", d.cause)
        self.assertIn("too little traffic", d.cause)
        self.assertEqual(d.candidates, [])

    def test_coarse_or_reset_counters_prove_nothing(self):
        big = two_samples("esp-blocked", {"Out": "1.00 KB"}).replace("32.93 KB", "2.10 GB")
        self.assertNotIn("may not get through", diagnose(big, IP).cause)
        reset = two_samples("esp-blocked", {"In": "99.00 KB", "Out": "1.00 KB"})
        self.assertIn("not measured", diagnose(reset, IP).cause)

    def test_another_peers_traffic_does_not_count(self):
        text = two_samples("esp-blocked", {"Out": "52.51 KB"})
        box = re.search(r"(?ms)^\| Peer:.*?^\+-[^\n]*\n", text).group(0)
        other = box.replace(IP, "10.9.9.9").replace("52.51", "10.00").replace("53.00", "20.00")
        text = text.replace("@@CPVPN@@ tlist\n", "@@CPVPN@@ tlist\n" + other)
        self.assertIn("502 bytes out", diagnose(text, IP).evidence[0])
        self.assertEqual(len(diagnose(text, IP).evidence), 1)


class Rules(unittest.TestCase):
    def check(self, trace, stage, cause, **kw):
        d = diagnose(raw(trace, **kw), IP)
        self.assertEqual(d.stage, stage)
        self.assertIn(cause, d.cause)
        return d

    def test_stages(self):
        child = "[IPsec] Create Child SA"
        for type_, notify, stage, cause in [
            ("Initial", "Invalid Key Exchange payload", "IKE_SA_INIT", "phase 1) Diffie-Hellman"),
            ("Initial", "INVALID_MAJOR_VERSION", "IKE_SA_INIT", "IKE version"),
            ("Authentication", "Authentication failed", "IKE_AUTH", "authentication rejected"),
            (child, "Traffic selectors unacceptable", "CHILD_SA", "subnets"),
            (child, "Invalid Key Exchange payload", "CHILD_SA", "PFS"),
            (child, "No proposal chosen", "CHILD_SA", "phase 2) proposal"),
        ]:
            with self.subTest(type_=type_, notify=notify):
                self.check(synthetic(type_, notify), stage, cause)

    def test_tunnel_refused_inside_successful_auth(self):
        d = self.check(synthetic("Authentication", "No proposal chosen", status="success (final)"),
                       "CHILD_SA", "encryption or integrity mismatch")
        self.assertFalse(any("PFS" in c for c in d.candidates))

    def test_auth_candidates_depend_on_method(self):
        psk = self.check(synthetic("Authentication", "Authentication failed",
                                   request=auth("Shared Secret")), "IKE_AUTH", "rejected")
        self.assertIn("pre-shared key", psk.candidates[0])
        cert = self.check(synthetic("Authentication", "Authentication failed",
                                    request=auth("RSA signature")), "IKE_AUTH", "rejected")
        self.assertIn("certificate", cert.candidates[0])

    def test_rejected_by_this_gateway(self):
        d = self.check(synthetic("Initial", "No proposal chosen", direction="Inbound"),
                       "IKE_SA_INIT", "rejected")
        self.assertIn("from this gateway", d.evidence[0])

    def test_no_reply(self):
        d = self.check(synthetic("Initial", reply=False), "IKE_SA_INIT", "does not answer")
        self.assertTrue(any("UDP 500" in c for c in d.candidates))

    def test_still_resending(self):
        self.assertIn("unclear", diagnose(raw(log=xmit(("5:54:29", 1))), IP).cause)
        d = diagnose(raw(log=xmit(*SENDING)), IP)
        self.assertIn("does not answer", d.cause)
        self.assertIn("sent 5 of 12 times", d.evidence[0])

    def test_unknown_failure_is_not_guessed(self):
        d = self.check(synthetic("Authentication", "Something new"), "IKE_AUTH", "unclear")
        self.assertIn('"Something new" from peer', d.evidence)


class Retries(unittest.TestCase):
    """INVALID_KE_PAYLOAD and COOKIE ask for another try (RFC 7296 1.2, 2.6)."""

    def test_retry_in_the_same_exchange(self):
        t = extend(synthetic("Initial", "Invalid Key Exchange payload", status=OK),
                   message(False, "05:54:00"), message(True, "05:54:00"))
        d = diagnose(raw(t), IP)
        self.assertEqual(d.stage, "")

    def test_retry_in_a_second_exchange(self):
        t = synthetic("Initial", "Invalid Key Exchange payload") + synthetic("Initial", status=OK)
        d = diagnose(raw(t), IP)
        self.assertEqual(d.stage, "")
        # An answered first message is not yet a tunnel.
        self.assertFalse(any("negotiation succeeded" in e for e in d.evidence))

    def test_unanswered_retry_is_not_a_group_mismatch(self):
        for notify in ("Invalid Key Exchange payload", "Cookie"):
            with self.subTest(notify=notify):
                t = extend(synthetic("Initial", notify), message(False, "05:54:01"))
                d = diagnose(raw(t), IP)
                self.assertIn("does not answer", d.cause)


class SeveralTunnels(unittest.TestCase):
    def test_refused_pair_is_not_hidden_by_another(self):
        t = (synthetic(CHILD, "Traffic selectors unacceptable", at="05:54:00", request=PAIR_A)
             + synthetic(CHILD, status=OK, at="05:54:10", request=PAIR_B))
        d = diagnose(raw(t, tlist=tunnel("05:54:10", local="10.1.9.0/24")), IP)
        self.assertEqual((d.status, d.stage), ("UP", "CHILD_SA"))
        self.assertEqual(d.evidence[1], "we asked for 10.1.1.0/24 <-> 10.2.1.0/24")
        self.assertTrue(any("other subnets" in e for e in d.evidence))

    def test_same_pair_fixed_from_either_side(self):
        bad = synthetic(CHILD, "Traffic selectors unacceptable", at="05:54:00", request=PAIR_A)
        mirrored = ts("10.2.1.0 - 10.2.1.255", "10.1.1.0 - 10.1.1.255")
        for good in (synthetic(CHILD, status=OK, at="05:54:10", request=PAIR_A),
                     synthetic(CHILD, status=OK, at="05:54:10", request=mirrored, direction="Inbound")):
            self.assertEqual(diagnose(raw(bad + good), IP).stage, "")

    def test_success_counts_only_for_the_subnets_agreed(self):
        # RFC 7296 2.9: the responder may narrow a wide request.
        wide = ts("10.1.0.0 - 10.1.255.255", "10.2.1.0 - 10.2.1.255")
        good = synthetic(CHILD, status=OK, at="05:54:10", request=wide)
        good = good.replace("<Payloads>\n\n</Payloads>", f"<Payloads>\n{PAIR_B}\n</Payloads>")
        bad = synthetic(CHILD, "Traffic selectors unacceptable", at="05:54:00", request=PAIR_A)
        self.assertEqual(diagnose(raw(bad + good), IP).stage, "CHILD_SA")

    def test_mismatch_fixed_on_one_side_is_over_for_both(self):
        # Seen live: after the peer's subnet was corrected, the pair it had asked
        # for before was never asked for again, and was reported for an hour.
        refused = "Traffic selectors unacceptable"
        wrong = ts("10.2.7.0 - 10.2.7.255", "10.1.1.0 - 10.1.1.255")
        ours = synthetic("Authentication", refused, at="05:53:00", request=PAIR_A)
        theirs = synthetic("Authentication", refused, at="05:53:10", request=wrong, direction="Inbound")
        up = tunnel("05:54:10")
        d = diagnose(raw(ours + theirs, tlist=up), IP)
        self.assertEqual((d.status, d.stage), ("UP", ""))
        self.assertTrue(any("05:53:10" in e and "10.2.7.0/24" in e for e in d.evidence), d.evidence)
        # Not over: nothing shows that both requests were about the same tunnel,
        self.assertEqual(diagnose(raw(theirs, tlist=up), IP).stage, "CHILD_SA")
        # or the peer asked for it again after that.
        again = theirs.replace("05:53:10", "05:54:20")
        self.assertEqual(diagnose(raw(ours + again, tlist=up), IP).stage, "CHILD_SA")
        self.assertEqual(diagnose(raw(ours + theirs), IP).stage, "CHILD_SA")

    def test_every_refused_pair_is_listed(self):
        t = (synthetic(CHILD, "Traffic selectors unacceptable", at="05:54:00", request=PAIR_A)
             + synthetic(CHILD, "Traffic selectors unacceptable", at="05:54:10", request=PAIR_B))
        d = diagnose(raw(t), IP)
        self.assertIn("10.1.9.0", d.evidence[1])
        self.assertTrue(any("10.1.1.0" in e for e in d.evidence[2:]))

    def test_first_message_alone_does_not_clear_an_auth_failure(self):
        t = (synthetic("Authentication", "Authentication failed", at="05:54:00")
             + synthetic("Initial", status=OK, at="05:54:20"))
        self.assertEqual(diagnose(raw(t), IP).stage, "IKE_AUTH")


class TunnelIsUp(unittest.TestCase):
    def test_failure_before_the_tunnel_is_over(self):
        # Debug was switched off before the attempt that worked.
        d = diagnose(raw(REAL_FAIL, tlist=tunnel("05:54:20")), IP)
        self.assertIn("no problem found", d.cause)

    def test_failed_rekey(self):
        t = synthetic(CHILD, "No proposal chosen",
                      request='<Payload Type="Notify">\n<Type>Rekey SA</Type>\n</Payload>\n' + PAIR_A)
        d = diagnose(raw(t, tlist=tunnel("05:00:00")), IP)
        self.assertEqual((d.status, d.stage), ("UP", "CHILD_SA"))
        self.assertIn("PFS", d.candidates[0])  # the rest was agreed when it came up
        self.assertTrue(any("still listed as up" in e and "06:50:00" in e for e in d.evidence))

    def test_failed_ike_rekey_is_phase_1(self):
        # RFC 7296 1.3.2: rekeying the IKE SA itself carries no subnets.
        t = synthetic("[IKE] Create Child SA", "No proposal chosen",
                      request='<Payload Type="SecurityAssociation">\n</Payload>')
        d = diagnose(raw(t, tlist=tunnel("05:00:00")), IP)
        self.assertIn("phase 1", d.cause)
        self.assertFalse(any("PFS" in c for c in d.candidates))


class DeadPeer(unittest.TestCase):
    def test_unanswered_keepalive(self):
        d = diagnose(raw(synthetic("DPD", reply=False), tlist=tunnel("05:00:00")), IP)
        self.assertEqual((d.status, d.stage), ("UP", "DPD (keepalive)"))
        self.assertIn("does not answer", d.cause)
        self.assertFalse(any("address is wrong" in c for c in d.candidates))

    def test_answered_keepalive_is_not_a_negotiation(self):
        bad = synthetic("Initial", "No proposal chosen", at="05:54:00")
        d = diagnose(raw(bad + synthetic("DPD", status=OK, at="05:54:20")), IP)
        self.assertEqual(d.stage, "IKE_SA_INIT")

    def test_any_later_message_shows_the_peer_is_alive(self):
        t = (synthetic("DPD", reply=False, at="05:54:00")
             + synthetic("Informational", status=OK, at="05:54:20", direction="Inbound"))
        self.assertEqual(diagnose(raw(t), IP).stage, "")

    def test_negotiation_without_reply_after_connecting(self):
        d = diagnose(raw(synthetic(CHILD, reply=False, request=PAIR_A)), IP)
        self.assertIn("does not answer", d.cause)
        self.assertFalse(any("address is wrong" in c for c in d.candidates))


class Resends(unittest.TestCase):
    def test_stopped_early_may_have_been_answered(self):
        d = diagnose(raw(log=xmit(("5:40:01", 1), ("5:40:03", 2), ("5:40:07", 3))), IP)
        self.assertIn("unclear", d.cause)
        self.assertIn("a reply may have come", d.evidence[0])

    def test_gave_up(self):
        d = diagnose(raw(log=xmit(("5:40:01", 11), ("5:40:30", 12))), IP)
        self.assertIn("does not answer", d.cause)

    def test_old_give_up_with_tunnel_up_is_only_mentioned(self):
        d = diagnose(raw(log=xmit(("5:30:01", 12)), tlist=tunnel("05:00:00")), IP)
        self.assertIn("no problem found", d.cause)
        self.assertIn("sent 12 of 12 times", d.evidence[0])

    def test_new_attempt_after_giving_up_is_no_reply(self):
        d = diagnose(raw(log=xmit(("5:53:00", 12), ("5:54:28", 1))), IP)
        self.assertIn("does not answer", d.cause)

    def test_next_message_means_the_last_was_answered(self):
        d = diagnose(raw(log=xmit(("5:54:10", 4), ("5:54:20", 1))), IP)
        self.assertNotIn("does not answer", d.cause)

    def test_traced_reply_after_the_last_resend(self):
        t = synthetic("Initial", "No proposal chosen", at="05:54:20")
        d = diagnose(raw(t, log=xmit(("5:54:10", 3), ("5:54:19", 4))), IP)
        self.assertIn("rejected", d.cause)

    def test_peer_answered_the_first_message(self):
        t = synthetic("Initial", status=OK, at="05:54:20")
        d = diagnose(raw(t, log=xmit(*SENDING, proto="NAT-T")), IP)
        self.assertEqual(d.stage, "IKE_AUTH")
        self.assertTrue(any("UDP 4500" in c for c in d.candidates))

    def test_tunnel_listed_but_peer_silent(self):
        d = diagnose(raw(log=xmit(*SENDING), tlist=tunnel("05:00:00")), IP)
        self.assertEqual(d.status, "UP")
        self.assertIn("does not answer", d.cause)


class WhoRejected(unittest.TestCase):
    def test_candidates_name_the_right_side(self):
        d = diagnose(raw(synthetic("Initial", "No proposal chosen", direction="Inbound")), IP)
        self.assertIn("this gateway has no connection configured for the peer", d.candidates)

    def test_auth_error_sent_afterwards(self):
        # RFC 7296 2.21.2: the initiator reports a bad IKE_AUTH reply in a
        # separate INFORMATIONAL request.
        note = '<Payload Type="Notify">\n<Type>Authentication failed</Type>\n</Payload>'
        t = (synthetic("Authentication", status=OK, direction="Inbound", at="05:54:00")
             + synthetic("Informational", status=OK, direction="Inbound", at="05:54:01", request=note))
        d = diagnose(raw(t), IP)
        self.assertEqual(d.stage, "IKE_AUTH")
        self.assertIn("from peer", d.evidence[0])

    def test_later_auth_error_does_not_tell_the_method(self):
        note = '<Payload Type="Notify">\n<Type>Authentication failed</Type>\n</Payload>'
        d = diagnose(raw(synthetic("Informational", status=OK, request=note)), IP)
        self.assertIn("from this gateway", d.evidence[0])
        self.assertTrue(any("pre-shared key" in c for c in d.candidates))
        self.assertTrue(any("certificate" in c for c in d.candidates))

    def test_full_reply_not_accepted_here(self):
        # Ordinary notifies in a complete reply are not the peer's refusal.
        t = synthetic("Authentication", "Quick Crash Detection Token")
        t = t.replace('<Payload Type="Notify">', auth("Shared Secret") + '\n<Payload Type="Notify">')
        self.assertIn("did not accept", diagnose(raw(t), IP).cause)

    def test_peer_reply_not_accepted_here(self):
        d = diagnose(raw(synthetic("Authentication", request=auth("Shared Secret"))), IP)
        self.assertEqual(d.stage, "IKE_AUTH")
        self.assertIn("unclear: this gateway did not accept the peer's reply", d.cause)
        self.assertIn("this gateway's", d.fix)

    def test_unknown_exchange_type_is_reported(self):
        d = diagnose(raw(synthetic("Main Mode", "Something")), IP)
        self.assertEqual(d.stage, "Main Mode")
        self.assertIn("unclear", d.cause)


class ReviewFocus(unittest.TestCase):
    def test_unknown_peer(self):
        with self.assertRaisesRegex(LookupError, "nosuch.*known peers"):
            diagnose(raw(REAL_FAIL), "nosuch")

    def test_truncated_trace(self):
        d = diagnose(raw("ound</x>\n</Exchange>\n" + REAL_FAIL + REAL_FAIL[:900]), IP)
        self.assertEqual(d.stage, "IKE_SA_INIT")

    def test_failure_then_success(self):
        t = REAL_FAIL + synthetic("Authentication", status="success (final)", at="05:54:20")
        d = diagnose(raw(t, tlist=TLIST_UP), IP)
        self.assertEqual((d.status, d.stage), ("UP", ""))
        self.assertIn("no problem found", d.cause)

    def test_old_failure_is_not_current(self):
        d = diagnose(raw(REAL_FAIL, now=NOW + timedelta(days=2)), IP)
        self.assertEqual(d.stage, "")
        self.assertIn("unclear", d.cause)
        self.assertIn("old", d.evidence[0])

    def test_other_peers_failure_is_ignored(self):
        t = synthetic("Initial", "No proposal chosen", ip="192.0.2.11", name="other")
        d = diagnose(raw(t), IP)
        self.assertEqual(d.stage, "")

    def test_no_trace_suggests_debug(self):
        d = diagnose(raw(), IP)
        self.assertIn("unclear", d.cause)
        self.assertIn("--debug", d.fix)

    def test_larval_entry_is_down(self):
        self.assertEqual(diagnose(raw(REAL_FAIL, tlist=TLIST_LARVAL), IP).status, "DOWN")
        expiry = "| Tunnel expiration: | Disconnected | |\n+---+---+---+\n"
        placeholder = TLIST_LARVAL.rsplit("+---", 1)[0].rsplit("\n+", 1)[0].rstrip("+-\n") + "\n" + expiry
        self.assertEqual(diagnose(raw(REAL_FAIL, tlist=placeholder), IP).status, "DOWN")


if __name__ == "__main__":
    unittest.main()
