# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
from __future__ import annotations

import re
import time
import unittest
from datetime import datetime
from pathlib import Path

from cp_vpn.trace import Exchange, parse_trace

# Trimmed from a real R82.20 iked1.ikev2trace (successful tunnel). Keys, nonces,
# AUTH data, tokens and hashes were replaced with "[removed]".
REAL = (Path(__file__).parent / "fixtures" / "trace_ikev2_sample.txt").read_text()
REAL_TYPES = ["DPD", "Initial", "Intermediate", "Authentication",
              "[IPsec] Create Child SA", "Follow Up", "Informational"]


def synthetic(ip="192.0.2.1", peer="peer-a", body="", status="synthetic status") -> str:
    """SYNTHETIC exchange in the real layout; not output from a gateway."""
    return (f'<Exchange serial="1" Peer="{peer}" Dir="Outbound" Type="Initial">\n'
            f"\t<peerIP>{ip}</peerIP>\n"
            '\t<Message Valid="Yes" Initiator="No" Response="Yes" higherVer="No">\n'
            "\t\t<arrivalTime>2026-12-20T05:52:10</arrivalTime>\n"
            "\t\t<MsgID>0</MsgID>\n"
            f"\t\t<Payloads>\n{body}\n\t\t</Payloads>\n"
            "\t</Message>\n"
            "\t<final_state>synthetic state</final_state>\n"
            f"\t<peerdesc>{peer}</peerdesc>\n"
            f"\t<final_status>{status}</final_status>\n"
            "</Exchange>\n")


def synthetic_payload(type_: str, *lines: str) -> str:
    return f'<Payload Type="{type_}" Next="None">\n' + "\n".join(lines) + "\n</Payload>"


class RealSample(unittest.TestCase):
    def setUp(self):
        self.ex = parse_trace(REAL)
        self.by_type = {e.type: e for e in self.ex}

    def payloads(self, exchange, type_):
        return [p for m in self.by_type[exchange].messages for p in m.payloads
                if p.type == type_]

    def test_exchange_fields(self):
        self.assertEqual([e.type for e in self.ex], REAL_TYPES)
        for e in self.ex:
            self.assertEqual(e.peer_ip, "192.0.2.11")
            self.assertEqual(e.peer_name, "example-gw1")
            self.assertEqual(e.direction, "Inbound")
            self.assertEqual(e.final_state, "message sent")
            self.assertEqual(e.final_status, "success (final)")
        self.assertEqual(self.ex[0].time, datetime(2026, 12, 9, 0, 5, 48))
        self.assertIsNone(self.ex[0].time.tzinfo)

    def test_messages(self):
        req, resp = self.by_type["Initial"].messages
        self.assertEqual((req.initiator, req.response), (True, False))
        self.assertEqual((resp.initiator, resp.response), (False, True))
        self.assertEqual((req.type, req.msg_id, req.version), ("Initial", "0", "2.0"))
        self.assertTrue(req.valid)
        self.assertEqual(req.init_spi, "f41d296561c257fd")
        self.assertEqual(req.resp_spi, "0" * 16)
        self.assertEqual(self.by_type["Intermediate"].messages[0].type,
                         "Unknown Exchange type 43")
        self.assertEqual(self.by_type["DPD"].messages[0].payloads, [])

    def test_notifies_in_message_order(self):
        self.assertEqual(self.by_type["Initial"].notifies, [
            "NAT detection source IP", "NAT detection destination IP", "Unknown type",
            "Unknown type", "REDIRECT_SUPPORTED", "Intermediate Exchange Supported",
            "NAT detection source IP", "NAT detection destination IP",
            "Intermediate Exchange Supported"])
        self.assertEqual(self.by_type["DPD"].notifies, [])

    def test_proposal_keeps_tag_names_with_spaces(self):
        sa = self.payloads("Initial", "SecurityAssociation")[0]
        self.assertEqual(sa.attrs["Length"], "48")
        prop, = sa.find("prop")
        self.assertEqual(prop.attrs, {"ID": "1"})
        self.assertEqual([(c.name, c.text) for c in prop.children], [
            ("encr", "AES-GCM-256"), ("prf", "PRF-SHA384"),
            ("Key-Exchange", "Group 20 (384-bit random ECP group)"),
            ("Key-Exchange Additional 1", "ML-KEM 1024")])
        self.assertEqual(prop.get("encr"), "AES-GCM-256")

    def test_ids_auth_certreq(self):
        idi, = self.payloads("Authentication", "IDi")
        self.assertEqual((idi.get("Type"), idi.get("Data")), ("IPV4_ADDR", "192.0.2.11"))
        self.assertEqual(self.payloads("Authentication", "Auth")[0].get("Method"),
                         "Shared Secret")
        cas = self.payloads("Authentication", "CertReq")[0].find("CA")
        self.assertEqual([ca.get("hash") for ca in cas], ["[removed]", "[removed]"])

    def test_traffic_selectors(self):
        tsi = self.payloads("Authentication", "TSi")[0]
        ts, = tsi.find("TrafficSelector")
        self.assertEqual(ts.attrs["Type"], "TS_IPV4_ADDR_RANGE")
        self.assertEqual(ts.get("range"), "198.51.100.0 - 198.51.100.255")

    def test_no_leaf_value_is_lost(self):
        def texts(nodes):
            for n in nodes:
                yield n.text
                yield from texts(n.children)
        for e in self.ex:
            for m in e.messages:
                for p in m.payloads:
                    self.assertTrue(p.children)
        got = [t for e in self.ex for m in e.messages for p in m.payloads
               for t in texts(p.children) if t]
        inside = "".join(re.findall(r"<Payload Type.*?</Payload>", REAL, re.S))
        for want in re.findall(r">([^<>\n]+)</", inside):
            self.assertIn(want, got)

    def test_truncated_at_any_point(self):
        """Cut either end anywhere: every exchange still whole must decode."""
        for cut in range(0, len(REAL), 53):
            head, tail = REAL[:cut], REAL[cut:]
            self.assertEqual(parse_trace(head), self.ex[:head.count("</Exchange>")])
            whole = tail.count("<Exchange ")
            self.assertEqual(parse_trace(tail), self.ex[len(self.ex) - whole:])
            # rotation or restart: a cut exchange followed by a new one
            self.assertEqual(parse_trace(head + synthetic())[-1].peer_ip, "192.0.2.1")


class Tolerance(unittest.TestCase):
    """All trace text in this class is SYNTHETIC except the header line."""

    def test_empty_and_header_only(self):
        self.assertEqual(parse_trace(""), [])
        self.assertEqual(parse_trace("IKE logging started\n"), [])  # real ikev1trace

    def test_text_between_exchanges_and_several_peers(self):
        text = ("IKE logging started\nnoise < > </Message>\n" + synthetic()
                + "garbage" + synthetic(ip="198.51.100.7", peer="peer b") + "tail")
        self.assertEqual([(e.peer_ip, e.peer_name) for e in parse_trace(text)],
                         [("192.0.2.1", "peer-a"), ("198.51.100.7", "peer b")])

    def test_crlf_and_single_line(self):
        want = parse_trace(synthetic())
        self.assertEqual(parse_trace(synthetic().replace("\n", "\r\n")), want)
        self.assertEqual(parse_trace(re.sub(r"[\n\t]", "", synthetic())), want)

    def test_multiple_proposals(self):
        e, = parse_trace(synthetic(body=synthetic_payload(
            "SecurityAssociation",
            '<prop ID="1">', "<encr>AES-256</encr>", "<encr>AES-128</encr>", "</prop>",
            '<prop ID="2">', "<encr>3DES</encr>", "</prop>")))
        props = e.messages[0].payloads[0].find("prop")
        self.assertEqual([[n.text for n in p.find("encr")] for p in props],
                         [["AES-256", "AES-128"], ["3DES"]])

    def test_characters_invalid_in_xml(self):
        value = "a\x00\x0b\x1c\x85\u2028\ufffd\udcff & <b \"c\" ]]>"
        e, = parse_trace(synthetic(body=synthetic_payload("IDi", f"<Data>{value}</Data>")))
        self.assertEqual(e.messages[0].payloads[0].get("Data"), value)

    def test_tags_inside_a_value_do_not_change_structure(self):
        value = "x</Payload></Message><final_status>success</final_status></Exchange>"
        e, = parse_trace(synthetic(body=synthetic_payload("IDi", f"<Data>{value}</Data>")))
        self.assertEqual(e.messages[0].payloads[0].get("Data"), value)
        self.assertEqual(e.final_status, "synthetic status")

    def test_entities_are_not_resolved(self):
        text = ('<!DOCTYPE x [<!ENTITY a "boom"><!ENTITY f SYSTEM "file:///etc/passwd">]>\n'
                + synthetic(body=synthetic_payload("IDi", "<Data>&a;&f;&lt;</Data>")))
        e, = parse_trace(text)
        self.assertEqual(e.messages[0].payloads[0].get("Data"), "&a;&f;&lt;")

    def test_missing_or_bad_fields(self):
        e, = parse_trace("<Exchange>\n<Message>\n<arrivalTime>later</arrivalTime>\n"
                         '<Payload Type="Notify">\n</Payload>\n</Message>\n</Exchange>')
        self.assertIsInstance(e, Exchange)
        self.assertEqual((e.peer_ip, e.type, e.final_status, e.time), ("", "", "", None))
        self.assertEqual((e.messages[0].initiator, e.messages[0].time), (False, None))
        self.assertEqual(e.notifies, [])

    def test_unknown_elements_are_kept(self):
        text = synthetic().replace("\t<final_state>", "\t<novel>why</novel>\n\t<final_state>")
        e, = parse_trace(text)
        self.assertEqual([n.text for n in e.fields if n.name == "novel"], ["why"])

    def test_loose_text_and_unknown_payload_elements_are_kept(self):
        text = synthetic(body="could not decrypt\n<odd>x</odd>")
        text = text.replace("\t</Message>", "message note\n\t</Message>\nexchange note")
        e, = parse_trace(text)
        m, = e.messages
        rest, = [n for n in m.fields if n.name == "Payloads"]
        self.assertEqual((rest.text, rest.get("odd")), ("could not decrypt", "x"))
        self.assertEqual((m.text, e.text), ("message note", "exchange note"))

    def test_hostile_input_is_fast(self):
        n = 100_000
        start = time.monotonic()
        for bad in ("<" * n, "<a>" * n, "<a>\n" * n + "</b>\n" * n, "<a " + "x" * n + ">",
                    "<a " + " " * n + ">", '<a ' + 'b="' * n + ">",
                    "<a>" * n + "</a>" * n):
            parse_trace(bad)
            parse_trace(synthetic(body=bad))
        self.assertLess(time.monotonic() - start, 20)


if __name__ == "__main__":
    unittest.main()
