# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""What diagnose takes from the gateway's own Check Point log.

tests/fixtures/fwlog.txt has records as `fw log -n -p -l` prints them on R81.20, R82
and R82.20, for faults made on purpose. No debug was on: the IKE trace and the daemon
log had nothing about them. Only the addresses, names and times are changed."""
from __future__ import annotations

import re
from pathlib import Path
from unittest import mock

from cp_vpn import collect
from cp_vpn.anonymize import anonymize
from cp_vpn.collect import MARKER, split_sections
from cp_vpn.diagnose import diagnose, in_short

from .test_collect_diag import GatewayCase
from .test_filters_state import ONE, PEER, PEER2

# The capture ONE is of 7 Nov 2026 01:38:38 on the gateway, and these are of the minutes before it.
CASES = dict(re.findall(r"^## (\S+)\n((?:(?!## ).*\n)+)", (Path(__file__).parent / "fixtures/fwlog.txt").read_text(),
                        re.M))


class FwlogTests(GatewayCase):
    def section(self, records):
        (self.tmp / "records").write_text(records)
        self.stub("fw", f'#!/bin/bash\nif [ "$1" = log ]; then echo "$*" >> "$CALLS"; cat "{self.tmp}/records"; fi\n')
        return self.fetch()["fwlog"]

    def raw(self, records, trace=""):
        return ONE.replace(f"{MARKER} end\n", "") + (f"{MARKER} ikev2trace\n{trace}\n{MARKER} fwlog\n"
                                                     f"{self.section(records)}\n{MARKER} end\n")

    def why(self, *cases, more=""):
        return in_short(diagnose(self.raw("".join(CASES[c] for c in cases) + more), PEER2))

    def test_only_recent_ike_records_are_fetched(self):
        out = self.section(CASES["other"] + CASES["dh-r82"]).splitlines()
        self.assertEqual(out[-1], f"records: {len((CASES['other'] + CASES['dh-r82']).splitlines())}")
        self.assertEqual(len(out), 1 + len(CASES["dh-r82"].splitlines()))
        self.assertNotIn("OriginSicName", "".join(out))
        call, = [c for c in self.calls.read_text().splitlines() if c.startswith("log")]
        self.assertRegex(call, r"^log -n -p -l -s [A-Z][a-z]{2} \d\d, \d{4} \d\d:\d\d:\d\d$")

    def test_newest_of_many(self):
        line = CASES["dh-r82"].splitlines()[0]
        out = self.section("".join(f"{line.replace('1:36:16', '1:%02d:%02d' % divmod(n, 60))}\n" for n in range(900)))
        lines = out.splitlines()
        self.assertEqual((len(lines), lines[-1]), (202, "records: 900"))
        self.assertEqual(lines[-2], f"dropped: {PEER2}")
        self.assertEqual([x.split()[1] for x in (lines[0], lines[-3])], ["1:11:40", "1:14:59"])

    def test_cut_off_by_the_time_limit(self):
        """The oldest records come first: what is fixed since would look as if it was not."""
        out = self.section(CASES["dh-r82"] + "\ncpvpn: timed out: fw log\n")
        self.assertEqual(out, "timed out")
        late = "\ncpvpn: timed out: fw log\n"
        self.assertEqual(self.why("other", more=late),
                         "The cause is not known, as the gateway's log could not be read in time")
        d = diagnose(self.raw(CASES["other"] + late), PEER2)
        self.assertEqual(d.cause, "unclear: the gateway's log could not be read in time")
        self.assertIn("a failure in it would not be seen", " ".join(d.evidence))
        up = diagnose(self.raw(CASES["other"] + late), PEER)
        self.assertIn("a failure in it would not be seen", " ".join(up.evidence))

    def test_a_log_that_really_takes_too_long(self):
        self.stub("fw", '#!/bin/bash\n[ "$1" != log ] || { echo " 7Nov2026  1:36:16 6 N/A"; exec sleep 20; }\n')
        with mock.patch.object(collect, "COMMAND_SECONDS", 1):
            self.assertEqual(self.fetch()["fwlog"], "timed out")

    def test_no_log_of_its_own(self):
        d = diagnose(self.raw(""), PEER2)
        self.assertIn("this gateway has no log records of its own to check", d.evidence)

    def test_dh_mismatch(self):
        self.assertEqual(self.why("dh-r82"), "Likely cause: IKE (phase 1) Diffie-Hellman group mismatch "
                                             "(offered here: AES-256, HMAC-SHA2-256, Group 14)")
        self.assertEqual(self.why("proposal-r82"), "Likely cause: IKE (phase 1) proposal rejected "
                                                   "(offered here: AES-256, HMAC-SHA2-256, Group 14)")
        self.assertEqual(self.why("proposal-r8120"), "Likely cause: IKE (phase 1) proposal rejected (offered here: "
                                                     "AES-256, HMAC-SHA2-256, Group 19)")

    def test_wrong_key(self):
        for case in ("key-r8120", "key-r82"):
            self.assertEqual(self.why(case), "Likely cause: authentication rejected (the pre-shared key differs; "
                                             "the IKE ID sent is not the one the other side expects)", case)

    def test_the_other_faults(self):
        for case, cause in (("phase2-r8220", "IPsec (phase 2) encryption or integrity mismatch"),
                            ("subnets-r8220", "encryption domains (subnets) do not match"),
                            ("version-r8220", "IKE version mismatch"),
                            ("no-answer-r8220", "the peer does not answer")):
            self.assertIn(f"Likely cause: {cause}", self.why(case), case)

    def test_works_again(self):
        self.assertIn("just idle", self.why("dh-r82", "works-r82"))
        before = CASES["works-r82"].replace(" 1:37:", " 1:35:")
        self.assertIn("Diffie-Hellman", self.why("dh-r82", more=before))

    def test_nothing_was_recorded(self):
        self.assertIn("probably just idle", self.why("other", more=CASES["dh-r82"].replace(PEER2, "192.0.2.77")))
        self.assertEqual(in_short(diagnose(self.raw(""), PEER2)),
                         "No failure was found, but this gateway has no log records of its own to check")

    def test_other_peer_and_odd_lines(self):
        other = CASES["dh-r82"].replace(PEER2, "192.0.2.77")
        odd = "31Feb2026 1:1:1 x src: a; scheme:: IKE\n" + other
        for text in (other, odd):
            self.assertIn("just idle", in_short(diagnose(self.raw(text), PEER2)))

    def test_anonymized(self):
        for case, records in CASES.items():
            raw = self.raw(records)
            out = anonymize(raw)
            text = split_sections(out)["fwlog"]
            self.assertNotRegex(text, r"203\.0\.113\.10|198\.51\.100\.30|lab-vpn|Cookie", case)
            peer, = re.findall(r"^Peer +(\S+) , branch", out, re.M)[:1] or [None]
            new = {m for m in re.findall(r"peer gateway: ([\d.]+)", text)}
            a = diagnose(raw, PEER2)
            for ip in new:
                b = diagnose(out, ip)
                self.assertEqual((a.cause, a.fix, a.candidates, a.facts.ours),
                                 (b.cause, b.fix, b.candidates, b.facts.ours), case)
