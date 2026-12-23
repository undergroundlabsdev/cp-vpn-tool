# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""A tunnel that is listed as connected, but has no inbound SA.

Seen on R82: if `vpn tu del` runs in the moment a tunnel comes up, the outbound SA stays,
and further resets do not remove it."""
from __future__ import annotations

import copy
import json
import unittest

from cp_vpn import render
from cp_vpn.anonymize import anonymize
from cp_vpn.collect import MARKER, REMOTE_SCRIPT, TUI_SCRIPT, diag_script
from cp_vpn.diagnose import diagnose
from cp_vpn.model import build
from cp_vpn.tui import reset_effect

from .test_filters_state import GW, PEER, PEER2, capture, hexip, tunnel

SPI1, SPI2 = "22a7c0de", "c90b8421"


def with_spi(text, shown, state="Out SPI: 8bf9f0e0, In SPI: "):
    return text.replace("| Tunnel created", f"| MSPI: a (i: 0, p: 0, d: 1) | {state}{shown} | |\n| Tunnel created")


def table(*entries):
    return "localhost:\n-------- inbound_SPI --------\n" + "\n".join(
        f"<{spi}; 04a56000, 00000000, {hexip(GW)}, {hexip(peer)}; 2649/3610>" for spi, peer in entries)


T1 = with_spi(tunnel(PEER, "branch01", "192.168.10.0/24", "172.16.20.0/24"), "22a7..")
T2 = with_spi(tunnel(PEER2, "branch02", "192.168.10.0/24", "172.16.30.0/24"), "c90b8421")
ALL = table((SPI1, PEER), (SPI2, PEER2))
LEFT = table((SPI2, PEER2))


def raw(before=LEFT, after=LEFT, tunnels=(T1, T2)):
    text = capture(tunnels)
    for name, body in (("inbound_spi_before", before), ("inbound_spi", after)):
        if body is not None:
            text = text.replace(f"{MARKER} end\n", f"{MARKER} {name}\n{body}\n{MARKER} end\n")
    return text


def notes(text):
    return {p.ip: [t.note for t in p.tunnels] for p in build(text).peers}


class LeftoverTests(unittest.TestCase):
    def test_noted_and_still_up(self):
        snap = build(raw())
        self.assertEqual({p.ip: p.status for p in snap.peers}, {PEER: "UP", PEER2: "UP"})
        found = notes(raw())
        self.assertEqual(found[PEER2], [""])
        self.assertIn("no inbound SA", found[PEER][0])
        self.assertIn("02:14:34", found[PEER][0])

    def test_not_during_a_rekey(self):
        for name, before, after in (("healthy", ALL, ALL),
                                    ("the SA came after the first look", LEFT, ALL),
                                    ("it was deleted before the second look", ALL, LEFT)):
            self.assertEqual(notes(raw(before, after))[PEER], [""], name)

    def test_only_if_it_can_be_told(self):
        late = "\ncpvpn: timed out: fw tab -t inbound_SPI -u"
        for name, before, after in (("a capture of 1.2.0", None, LEFT), ("no table", LEFT, None),
                                    ("empty", "", ""), ("not loaded", "Table not loaded", "Table not loaded"),
                                    ("cut off", LEFT + late, LEFT), ("cut off later", LEFT, LEFT + late),
                                    ("lines of an unknown kind", LEFT, LEFT + "\n<22a7c0de, 1, 2; 3>")):
            self.assertEqual(notes(raw(before, after))[PEER], [""], name)
        for name, t in (("R81.20 and R82.20 show no inbound SPI", T1.replace(", In SPI: 22a7..", "")),
                        ("not connected", T1.replace("Connected", "Disconnected"))):
            self.assertEqual(notes(raw(tunnels=(t, T2)))[PEER], [""], name)

    def test_the_only_tunnel_of_the_gateway(self):
        """The table is empty then, as seen live. cpstat has a count of its own."""
        def one(count, after=table()):
            return raw(table(), after, (T1,)).replace(
                "cpstat\n", f"cpstat\nIPsec current Inbound SAs:                    {count}\n")
        self.assertIn("no inbound SA", notes(one(0))[PEER][0])
        self.assertIn("no inbound SA", str(notes(anonymize(one(0)))))
        self.assertEqual(notes(one(1))[PEER], [""])
        self.assertEqual(notes(one(0, ALL))[PEER], [""])
        self.assertEqual(notes(raw(table(), table(), (T1,)))[PEER], [""])

    def test_a_dead_tunnel_next_to_a_good_one(self):
        good = with_spi(tunnel(PEER, "branch01", "192.168.10.0/24", "172.16.21.0/24"), "b93c..")
        both = table((SPI2, PEER2), ("b93c5546", PEER))
        self.assertEqual([bool(n) for n in notes(raw(both, both, (T1, good, T2)))[PEER]], [True, False])

    def test_where_it_is_shown(self):
        snap = build(raw())
        text = render.text(snap, color=False)
        self.assertEqual(text.count("note: no inbound SA"), 1)
        tunnels = [t for p in json.loads(render.as_json(snap))["peers"] for t in p["tunnels"]]
        self.assertEqual(sorted(bool(t["note"]) for t in tunnels), [False, True])
        text = render.all_text([("hq", GW, snap, "")], color=False)
        self.assertIn("hq: branch01 (198.51.100.20), tunnel 192.168.10.0/24 <-> 172.16.20.0/24: no inbound SA", text)
        self.assertNotIn("no inbound SA", render.all_text([("hq", GW, build(raw(ALL, ALL)), "")], color=False))

    def test_diagnose(self):
        d = diagnose(raw(), PEER)
        self.assertEqual(d.status, "UP")
        self.assertIn("listed as up, but it has no inbound SA", d.cause)
        self.assertIn("a reset does not remove", d.fix)
        self.assertIn("no problem found", diagnose(raw(), PEER2).cause)
        self.assertIn("no problem found", diagnose(raw(ALL, ALL), PEER).cause)

    def test_a_failure_is_not_put_right_by_a_dead_tunnel(self):
        log = (f"7Nov2026 1:14:00 src: {GW}; dst: {PEER}; peer gateway: {PEER}; scheme:: IKEv2; IKE:: Auth exchange: "
               "Received notification from peer: Authentication failed.; CookieI: 1; CookieR: 2\nrecords: 1")
        for before, cause in ((ALL, "no problem found"), (LEFT, "authentication rejected")):
            text = raw(before, before).replace(f"{MARKER} end\n", f"{MARKER} fwlog\n{log}\n{MARKER} end\n")
            self.assertIn(cause, diagnose(text, PEER).cause)

    def test_anonymized(self):
        out = anonymize(raw())
        self.assertEqual(*(sorted(len(n) for some in notes(text).values() for n in some) for text in (out, raw())))

    def test_the_table_is_read_on_both_sides_of_the_tunnel_list(self):
        for script in (REMOTE_SCRIPT, TUI_SCRIPT, diag_script()):
            at = [script.index(f"sec {s}; ") for s in ("inbound_spi_before", "tlist", "inbound_spi")]
            self.assertEqual(at, sorted(at))

    def test_after_a_reset_in_the_tui(self):
        dead, = [p for p in build(raw()).peers if p.ip == PEER]
        before = copy.deepcopy(dead)
        before.tunnels[0].note, before.tunnels[0].out_spi = "", "12345678"
        level, text = reset_effect(False, before, dead)
        self.assertEqual(level, "warn")
        self.assertIn("a dead tunnel is left: no inbound SA", text)
