# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
import tempfile
import types
import unittest
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cp_vpn import __version__, cli, parse, render
from cp_vpn.cli import main, parse_args, parse_diagnose_args
from cp_vpn.collect import MARKER, CollectError, split_sections
from cp_vpn.model import DOWN, IKE_ONLY, PARTIAL, UP, build
from cp_vpn.names import NameCache

FIX = Path(__file__).parent / "fixtures"
LAB = (FIX / "lab_one_up.txt").read_text()
TZ = timezone(timedelta(hours=-5))
NOW = datetime(2026, 11, 7, 1, 38, 38, tzinfo=TZ)


def with_sections(raw: str, **replace: str) -> str:
    """Return a capture with some sections' bodies swapped out."""
    sec = split_sections(raw)
    sec.update(replace)
    return "".join(f"{MARKER} {k}\n{v}\n" for k, v in sec.items()) + f"{MARKER} end\n"


EMPTY_TLIST = "\n(0) Site-to-Site tunnels are up:\nIPsec           0\nNAT-T           0\n"

TWO_TUNNELS = """
+-----------------------------------------------+----------------------------------+---------------------+
| Peer: 10.50.101.101 - Peer01                  | MSA: ffffc9004fd1b030            | i: 1  ref:     3    |
| Methods: ESP Tunnel AES-256 SHA512            |                                  |                     |
| Local TS:  192.168.113.0/24                   |                                  |                     |
| Remote TS: 10.50.201.0/24                     |                                  |                     |
| MSPI:   80003f (i:  1, p:  0, d:  1)          | Out SPI: c6ece846, In SPI: e27e..|                     |
| Tunnel created:      Nov  7 01:14:34          | IPsec                            |                     |
| Tunnel expiration:   Nov  7 02:14:34          | Connected                        |                     |
+-----------------------------------------------+----------------------------------+---------------------+
| Peer: 10.50.101.101 - Peer01                  | MSA: ffffc9004fd1b099            | i: 2  ref:     3    |
| Methods: ESP Tunnel AES-128 SHA256            |                                  |                     |
| Local TS:  192.168.113.0/24                   |                                  |                     |
|            192.168.104.0/24                   |                                  |                     |
| Remote TS: 10.50.202.0/24                     |                                  |                     |
| MSPI:   800040 (i:  2, p:  0, d:  1)          | Out SPI: aaaa0001, In SPI: bbbb..|                     |
| Tunnel created:      Nov  7 01:30:00          | NAT-T                            |                     |
| Tunnel expiration:   Nov  7 01:50:00          | Negotiating                      |                     |
+-----------------------------------------------+----------------------------------+---------------------+
"""


class ParseTests(unittest.TestCase):
    def test_tlist_lab(self):
        (t,) = parse.parse_tlist(split_sections(LAB)["tlist"], NOW)
        self.assertEqual((t.peer_ip, t.peer_name), ("10.50.101.101", "Peer01"))
        self.assertEqual(t.methods, "ESP Tunnel AES-256 SHA512")
        self.assertEqual(t.local_ts, ["192.168.113.0/24"])
        self.assertEqual(t.remote_ts, ["10.50.201.0/24"])
        self.assertEqual((t.out_spi, t.transport, t.state), ("c6ece846", "IPsec", "Connected"))
        self.assertEqual(t.expires - t.created, timedelta(hours=1))

    def test_tlist_continuation_rows(self):
        a, b = parse.parse_tlist(TWO_TUNNELS, NOW)
        self.assertEqual(b.local_ts, ["192.168.113.0/24", "192.168.104.0/24"])
        self.assertEqual((b.transport, b.state), ("NAT-T", "Negotiating"))
        self.assertEqual(a.remote_ts, ["10.50.201.0/24"])

    def test_tlist_year_rollover(self):
        jan1 = datetime(2027, 1, 1, 0, 10, tzinfo=TZ)
        text = TWO_TUNNELS.replace("Nov  7 01:14:34", "Dec 31 23:50:00")
        t = parse.parse_tlist(text, jan1)[0]
        self.assertEqual(t.created.year, 2026)

    def test_ike(self):
        (sa,) = parse.parse_ike(split_sections(LAB)["ike"])
        self.assertEqual((sa.peer_ip, sa.peer_name, sa.version),
                         ("10.50.101.101", "Peer01", "IKEv2"))

    def test_routing_and_communities(self):
        sec = split_sections(LAB)
        routes = parse.parse_routing(sec["routing"])
        self.assertEqual(len(routes), 4)
        self.assertIn(parse.Route("10.50.201.0", "10.50.201.255", "10.50.101.101", 5), routes)
        names = parse.parse_communities(sec["communities"])
        self.assertEqual(names[5], "VPN-Test01")
        self.assertEqual(names[1], "MyIntranet")

    def test_cpstat(self):
        c = parse.parse_cpstat(split_sections(LAB)["cpstat"])
        self.assertEqual(c["IKE current SAs"], "1")
        self.assertEqual(c["IKE no response from peer (initiator errors)"], "13")

    def test_garbage_does_not_raise(self):
        self.assertEqual(parse.parse_tlist("| nonsense |\n+--+", NOW), [])
        self.assertEqual(parse.parse_ike("Peer x"), [])
        self.assertEqual(parse.parse_routing("Table not loaded"), [])


class ModelTests(unittest.TestCase):
    def test_lab_up(self):
        snap = build(LAB)
        self.assertEqual(snap.gateway, "gw01")
        self.assertEqual(snap.local_domain, ["10.50.103.103/32", "192.168.113.0/24"])
        (p,) = snap.peers
        self.assertEqual((p.status, p.communities, p.remote_domain),
                         (UP, ["VPN-Test01"], ["10.50.201.0/24"]))
        self.assertTrue(snap.all_up)

    def test_down_peer_still_listed(self):
        snap = build(with_sections(LAB, tlist=EMPTY_TLIST, ike=""))
        (p,) = snap.peers
        self.assertEqual((p.ip, p.status, p.name), ("10.50.101.101", DOWN, ""))
        self.assertFalse(snap.all_up)

    def test_ike_only(self):
        snap = build(with_sections(LAB, tlist=EMPTY_TLIST))
        self.assertEqual(snap.peers[0].status, IKE_ONLY)

    def test_partial(self):
        snap = build(with_sections(LAB, tlist=TWO_TUNNELS))
        self.assertEqual(snap.peers[0].status, PARTIAL)
        self.assertEqual(len(snap.peers[0].tunnels), 2)

    def test_unconfigured_live_peer(self):
        snap = build(with_sections(LAB, routing=""))
        (p,) = snap.peers
        self.assertFalse(p.configured)
        self.assertTrue(snap.all_up)  # nothing configured is down

    def test_json_round_trip(self):
        d = json.loads(render.as_json(build(LAB)))
        self.assertEqual(d["peers"][0]["tunnels"][0]["expires"], "2026-11-07T02:14:34-05:00")


class OutputTests(unittest.TestCase):
    def test_text_render(self):
        out = render.text(build(LAB), color=False)
        self.assertIn("UP      Peer01  10.50.101.101  VPN-Test01  IKEv2  1        35m", out)
        self.assertIn("192.168.113.0/24 <-> 10.50.201.0/24", out)
        self.assertIn("Encryption errors:          52", out)
        self.assertNotIn("\033[", out)

    def test_brief_is_the_table_only(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--from-file", str(FIX / "lab_one_up.txt"), "--brief"]), 0)
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[-1].startswith("UP      Peer01  10.50.101.101"), lines[-3:])
        self.assertNotIn("Counters", out.getvalue())

    def test_no_counters_no_heading(self):
        out = render.text(build(with_sections(LAB, cpstat="")), color=False)
        self.assertNotIn("Counters", out)
        self.assertTrue(out.endswith("SPI out c6ece846 in e27e.."), out[-200:])

    def test_name_cache(self):
        with tempfile.TemporaryDirectory() as d:
            cache = NameCache(Path(d) / "names.json")
            cache.apply(build(LAB))
            down = build(with_sections(LAB, tlist=EMPTY_TLIST, ike=""))
            cache.apply(down)
            self.assertEqual(down.peers[0].name, "Peer01")

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            down = Path(d) / "down.txt"
            down.write_text(with_sections(LAB, tlist=EMPTY_TLIST, ike=""))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--from-file", str(FIX / "lab_one_up.txt")]), 0)
                self.assertEqual(main(["--from-file", str(down)]), 1)


class RealCaptureTests(unittest.TestCase):
    """Status captures saved with --save-raw from the lab gateways, both ends of
    one tunnel: gw-03 runs R81.20, gw-01 runs R82."""

    R8120 = FIX / "r8120_lab_up.txt"
    R82 = FIX / "r82_lab_up.txt"

    def tunnel(self, path: Path) -> dict:
        (p,) = json.loads(render.as_json(build(path.read_text())))["peers"]
        (t,) = p["tunnels"]
        return t

    def test_r8120_selectors_are_labelled_my_and_peer(self):
        # R81.20 prints "My TS:" / "Peer TS:" where R82 prints "Local TS:" / "Remote TS:".
        t = self.tunnel(self.R8120)
        self.assertEqual((t["local_ts"], t["remote_ts"]), (["10.50.193.0/24"], ["10.50.183.0/24"]))
        self.assertEqual((t["peer_ip"], t["out_spi"], t["state"]), ("10.50.103.103", "c3599a0d", "Connected"))

    def test_r8120_status_text(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--from-file", str(self.R8120), "--no-color"]), 0)
        self.assertIn("  tunnel 10.50.193.0/24 <-> 10.50.183.0/24\n", out.getvalue())
        self.assertNotIn("?", out.getvalue())

    def test_r82_still_works(self):
        t = self.tunnel(self.R82)
        self.assertEqual((t["local_ts"], t["remote_ts"]), (["10.50.183.0/24"], ["10.50.193.0/24"]))
        self.assertIn("tunnel 10.50.183.0/24 <-> 10.50.193.0/24", render.text(build(self.R82.read_text()), color=False))

    def test_diagnose_reads_r8120_selectors(self):
        # Subnet matching (_settled) and the per-tunnel traffic counters.
        from cp_vpn import diagnose
        tlist = split_sections(self.R8120.read_text())["tlist"]
        (t,) = parse.parse_tlist(tlist, NOW)
        self.assertEqual(diagnose._cidrs(diagnose._tunnel_pair(t)), "10.50.193.0/24 <-> 10.50.183.0/24")
        self.assertEqual(list(diagnose._counters(tlist, "10.50.103.103")), [("10.50.193.0/24", "10.50.183.0/24")])
        r82 = split_sections(self.R82.read_text())["tlist"]
        self.assertEqual(list(diagnose._counters(r82, "10.50.103.131")), [("10.50.183.0/24", "10.50.193.0/24")])

    def test_cpstat_ipsec_nic_lines_are_separate_keys(self):
        names = ["Number of IPsec NIC's", "Current SA's", "Total SA's", "Decrypted bytes by NIC",
                 "Encrypted bytes by NIC", "Decrypted packets by NIC", "Encrypted packets by NIC"]
        for path, value in ((self.R8120, "0"), (self.R82, "-")):
            c = parse.parse_cpstat(split_sections(path.read_text())["cpstat"])
            nic = {k: v for k, v in c.items() if k.startswith("IPsec NIC")}
            self.assertEqual(nic, {f"IPsec NIC: {n}": value for n in names}, path.name)
            self.assertEqual(c["IKE current SAs"], "1")


class MeshCaptureTests(unittest.TestCase):
    """Captures from the three lab gateways, all meshed with one another:
    gw-03 (R81.20, made by `diagnose`), gw-01 (R82) and gwr8220 (R82.20).
    gw-03 and gwr8220 talk IKEv1, every other pair IKEv2. gwr8220 also has
    a peer that is down with no SAs (10.50.101.101), and one at a documentation
    address (192.0.2.11, renamed example-gw1)."""

    R8120 = FIX / "r8120_mesh.txt"
    R82 = FIX / "r82_mesh.txt"
    R8220 = FIX / "r8220_mesh.txt"

    def peers(self, path: Path) -> dict:
        return {p.ip: p for p in build(path.read_text()).peers}

    def test_r8120_bare_ike_sa_is_ikev1(self):
        # R81.20 prints "IKE SA <...>" for IKEv1 and "IKEv2 SA <...>" for IKEv2;
        # R82.20, at the other end of the same IKEv1 SA, prints "IKEv1 SA".
        sas = {sa.peer_name: (sa.version, sa.cookies)
               for sa in parse.parse_ike(split_sections(self.R8120.read_text())["ike"])}
        self.assertEqual(sas, {"peer-gw-01": ("IKEv2", "a03977dea9486b91,7e8a3d74c059c19e"),
                               "peer-gwr8220": ("IKEv1", "5b9ad5c83379b15e,36437444af2d4e06")})
        (other_end,) = [sa for sa in parse.parse_ike(split_sections(self.R8220.read_text())["ike"])
                        if sa.peer_ip == "10.50.103.131"]
        self.assertEqual((other_end.version, other_end.cookies), sas["peer-gwr8220"])

    def test_r8120_status_shows_ikev1(self):
        p = self.peers(self.R8120)["10.50.104.144"]
        self.assertEqual([sa.version for sa in p.ike_sas], ["IKEv1"])
        out = render.text(build(self.R8120.read_text()), color=False)
        self.assertRegex(out, r"UP +peer-gwr8220 +10\.50\.104\.144 +cpvpn-lab-03-8220 +IKEv1 ")
        self.assertIn("  IKEv1 SA <5b9ad5c83379b15e,36437444af2d4e06>\n", out)

    def test_r8120_diagnose_sees_the_ikev1_sa(self):
        from cp_vpn.diagnose import diagnose
        self.assertEqual(diagnose(self.R8120.read_text(), "peer-gwr8220").status, UP)
        self.assertEqual(build(self.R8120.read_text()).counters["IKE current SAs"],
                         str(sum(len(p.ike_sas) for p in self.peers(self.R8120).values())))


    def test_r82_cut_inbound_spi_is_completed_from_the_kernel_table(self):
        # R82's tlist cuts the inbound SPI to fit ("68ae.."); `fw tab -t inbound_SPI`
        # has it whole, with the peer's address.
        spis = {(t.local_ts[0], t.out_spi, t.in_spi) for p in self.peers(self.R82).values() for t in p.tunnels}
        self.assertEqual(spis, {("10.50.103.103", "163186b3", "68ae0f9f"),
                                ("10.50.183.0/24", "c04f8583", "9218d5bc"),
                                ("10.50.183.0/24", "f7885eab", "20f2e129")})
        out = render.text(build(self.R82.read_text()), color=False)
        self.assertIn("SPI out 163186b3 in 68ae0f9f\n", out)
        self.assertNotIn("..", out)

    def test_inbound_spi_table(self):
        table = split_sections(self.R8120.read_text())["inbound_spi"]
        self.assertEqual(parse.parse_inbound_spi(table), [("c04f8583", "10.50.103.103"),
                                                          ("163186b3", "10.50.103.103"),
                                                          ("2dcd4fc8", "10.50.104.144")])
        self.assertEqual(parse.parse_inbound_spi("Table not loaded"), [])

    def test_cut_inbound_spi_stays_cut_unless_one_entry_matches(self):
        raw = self.R82.read_text()
        table = split_sections(raw)["inbound_spi"]
        for name, body, want in (
                ("no table", "", ["68ae..", "9218.."]),
                ("two candidates", table + "\n<68ae0001; b51ce000, 00000000, 0a326767, 0a326783; 1/3610>",
                 ["68ae..", "9218d5bc"]),
                ("other peer", table.replace("0a326783;", "0a326890;"), ["68ae..", "9218.."])):
            with self.subTest(name):
                p = {p.ip: p for p in build(with_sections(raw, inbound_spi=body)).peers}["10.50.103.131"]
                self.assertEqual(sorted(t.in_spi for t in p.tunnels), want)

    def test_r8120_cut_methods_are_left_as_printed(self):
        # R81.20 cuts Methods ("SHA256..") before the DH group, and nothing that is
        # collected has the negotiated group. The ".." stays: it shows the cut.
        methods = {t.methods for p in self.peers(self.R8120).values() for t in p.tunnels}
        self.assertEqual(methods, {"ESP Tunnel PFS AES-256 SHA256.."})

    def test_down_peer_without_sas_is_named_from_the_gateway_objects(self):
        # Only SAs name a peer in tlist and `vpn tu list ike`; the installed
        # policy's gateway objects name it always.
        snap = build(self.R8220.read_text())
        p = {p.ip: p for p in snap.peers}["10.50.101.101"]
        self.assertEqual((p.name, p.status, p.communities, p.ike_sas, p.tunnels),
                         ("cpvpn-diag-peer01", DOWN, ["cpvpn-diag-comm"], [], []))
        self.assertEqual([p.ip for p in snap.peers],  # not the gateway's own object
                         ["10.50.101.101", "192.0.2.11", "10.50.103.103", "10.50.103.131"])
        out = render.text(snap, color=False)
        self.assertRegex(out, r"DOWN +cpvpn-diag-peer01 +10\.50\.101\.101 +cpvpn-diag-comm ")
        self.assertIn("\ncpvpn-diag-peer01 (10.50.101.101)  DOWN\n", out)

    def test_gateway_objects(self):
        names = parse.parse_gateways(split_sections(self.R8120.read_text())["gateways"])
        self.assertEqual(names, {"10.50.104.144": "peer-gwr8220", "10.50.103.103": "peer-gw-01",
                                 "10.50.103.131": "gw-03"})
        self.assertEqual(parse.parse_gateways("awk: cannot open file\n10.0.0.1\n"), {})

    def test_names_from_sas_come_first(self):
        raw = with_sections(self.R82.read_text(), gateways="10.50.103.131 other-name\n10.50.104.144 x")
        self.assertEqual(sorted(p.name for p in build(raw).peers), ["peer-gw-03", "peer-gwr8220"])

    def test_diagnose_finds_a_down_peer_by_its_object_name(self):
        from cp_vpn.diagnose import diagnose
        d = diagnose(self.R8220.read_text(), "cpvpn-diag-peer01")
        self.assertEqual((d.peer, d.status), ("cpvpn-diag-peer01 (10.50.101.101)", DOWN))

    def test_status_names_a_down_peer_with_an_empty_name_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap = build(self.R8220.read_text())
            NameCache(Path(tmp) / "peer_names.json").apply(snap)
            self.assertIn("cpvpn-diag-peer01", [p.name for p in snap.peers])

@dataclass
class FakeDiagnosis:
    """Same fields as cp_vpn.diagnose.Diagnosis."""
    peer: str = "Peer01"
    status: str = "DOWN"
    stage: str = "IKE_AUTH"
    cause: str = "pre-shared key mismatch"
    evidence: list[str] = field(default_factory=lambda: ["AUTHENTICATION_FAILED from peer, 05:52:10"])
    fix: str = "re-enter the shared secret on both sides"
    candidates: list[str] = field(default_factory=list)


class StatusUnchangedTests(unittest.TestCase):
    def test_host_is_still_the_first_argument(self):
        args = parse_args(["10.1.1.1", "-u", "admin", "--brief"])
        self.assertEqual((args.host, args.user, args.brief), ("10.1.1.1", "admin", True))

    def test_main_passes_the_host_on(self):
        with mock.patch.object(cli, "fetch_raw", return_value=LAB) as fetch, \
             mock.patch.object(cli, "NameCache"), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["10.1.1.1", "-u", "admin"]), 0)
        self.assertEqual(fetch.call_args[0][0].host, "10.1.1.1")
        self.assertEqual(out.getvalue(), render.text(build(LAB), color=False) + "\n")

    def test_no_built_in_gateway_or_user(self):
        self.assertFalse(hasattr(cli, "DEFAULT_HOST") or hasattr(cli, "DEFAULT_USER"))
        bare = {k: v for k, v in os.environ.items() if k not in ("CP_VPN_HOST", "CP_VPN_USER")}
        for argv, missing in ((["-u", "admin"], "gateway"), (["10.1.1.1"], "user"), ([], "gateway")):
            with self.subTest(argv), mock.patch.dict(os.environ, bare, clear=True), \
                 mock.patch.object(cli, "on_gateway", return_value=False), \
                 mock.patch.object(cli, "fetch_raw") as fetch, \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as e:
                    main(argv)
            self.assertEqual(e.exception.code, 2)
            self.assertIn(f"no {missing} given", err.getvalue())
            fetch.assert_not_called()

    def test_help_shows_the_diagnose_command(self):
        with mock.patch.dict(os.environ, {"COLUMNS": "80"}), \
             contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit):
            main(["--help"])
        text = out.getvalue()
        usage = text[:text.index("\n\n")]
        self.assertIn("cp-vpn diagnose PEER", usage)
        self.assertIn("diagnose PEER", text[len(usage):])  # in the commands part too
        self.assertIn("cp-vpn diagnose --help", text)
        self.assertIn("Exit status: 0 = every configured peer is up", " ".join(text.split()))
        self.assertLessEqual(max(map(len, text.splitlines())), 80)

    def test_help_shows_the_version(self):
        def run(*argv):
            with mock.patch.dict(os.environ, {"COLUMNS": "80"}), \
                 contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit):
                main(list(argv))
            return out.getvalue()
        version = run("--version").strip()
        self.assertEqual(version, f"cp-vpn {__version__}")
        self.assertIn(version, run("--help"))
        self.assertIn(version, " ".join(run("diagnose", "--help").split()))

    def test_gateway_and_user_from_the_environment(self):
        with mock.patch.dict(os.environ, {"CP_VPN_HOST": "gw", "CP_VPN_USER": "me"}):
            args = parse_args([])
        self.assertEqual((args.host, args.user), ("gw", "me"))

    def test_from_file_needs_no_gateway(self):
        bare = {k: v for k, v in os.environ.items() if k not in ("CP_VPN_HOST", "CP_VPN_USER")}
        with mock.patch.dict(os.environ, bare, clear=True), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--from-file", str(FIX / "lab_one_up.txt")]), 0)

    def test_status_does_not_need_the_diagnose_module(self):
        with mock.patch.dict(sys.modules, {"cp_vpn.diagnose": None}), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--from-file", str(FIX / "lab_one_up.txt")]), 0)


class DiagnoseCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        # The gateway and user come from the environment unless a test says otherwise.
        env = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp.name,
                                           "CP_VPN_HOST": "gw", "CP_VPN_USER": "admin"})
        env.start()
        self.addCleanup(env.stop)
        self.down = with_sections(LAB, tlist=EMPTY_TLIST, ike="")
        self.diagnose = mock.Mock(return_value=FakeDiagnosis())

    def run_cli(self, *argv, raw=None, fetch_error=None):
        """Run `cp-vpn diagnose` -> (exit status, stdout, stderr)."""
        module = types.ModuleType("cp_vpn.diagnose")
        module.diagnose = self.diagnose
        self.fetch = mock.Mock(return_value=raw or self.down, side_effect=fetch_error)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(sys.modules, {"cp_vpn.diagnose": module}), \
             mock.patch.object(cli, "fetch_diag", self.fetch), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(["diagnose", *argv])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_arguments(self):
        gw = ["--host", "gw", "-u", "admin"]
        args = parse_diagnose_args(["Peer01", *gw])
        self.assertEqual((args.peer, args.host, args.user, args.debug), ("Peer01", "gw", "admin", 0))
        self.assertEqual(parse_diagnose_args(["Peer01", *gw, "--debug"]).debug, 30)
        self.assertEqual(parse_diagnose_args(["Peer01", *gw, "--debug", "45"]).debug, 45)

    def test_no_built_in_gateway_or_user(self):
        bare = {k: v for k, v in os.environ.items() if k not in ("CP_VPN_HOST", "CP_VPN_USER")}
        with mock.patch.dict(os.environ, bare, clear=True), \
             mock.patch.object(cli, "on_gateway", return_value=False):
            for argv, missing in ((["Peer01", "-u", "admin"], "gateway"),
                                  (["Peer01", "--host", "gw"], "user")):
                with self.subTest(argv):
                    code, _, err = self.run_cli(*argv)
                    self.assertEqual(code, 2)
                    self.assertIn(f"no {missing} given", err)
                    self.fetch.assert_not_called()
            fixture = str(FIX / "diag" / "baseline.txt")
            self.assertNotEqual(self.run_cli("10.50.101.101", "--from-file", fixture)[0], 2)

    def test_connection_options(self):
        self.run_cli("Peer01", "--host", "gw", "-u", "admin", "-p", "2222", "-i", "key", "-o", "A=b")
        t = self.fetch.call_args[0][0]
        self.assertEqual((t.host, t.user, t.port, t.identity, t.extra_ssh_opts),
                         ("gw", "admin", 2222, "key", ["-o", "A=b"]))

    def test_bad_debug_seconds(self):
        for bad in ("0", "-5", "301", "1.5", "3_0", "\u0663", "Peer01", "5;id"):
            with self.subTest(bad):
                self.assertEqual(self.run_cli("Peer01", "--debug", bad)[0], 2)
                self.fetch.assert_not_called()

    def test_usage_errors(self):
        self.assertEqual(self.run_cli()[0], 2)
        self.assertEqual(self.run_cli("Peer01", "--debug", "--from-file", "x")[0], 2)

    def test_text_output_and_status(self):
        code, out, _ = self.run_cli("Peer01")
        self.assertEqual(code, 1)
        self.assertEqual(out, "Peer01  DOWN   failed at: IKE_AUTH\n"
                              "Cause:    pre-shared key mismatch\n"
                              "Evidence: AUTHENTICATION_FAILED from peer, 05:52:10\n"
                              "Fix:      re-enter the shared secret on both sides\n")
        self.diagnose.assert_called_once_with(self.down, "Peer01")

    def test_up_is_zero(self):
        self.diagnose.return_value = FakeDiagnosis(status="UP", stage="", cause="", evidence=[], fix="")
        self.assertEqual(self.run_cli("Peer01")[:2], (0, "Peer01  UP\n"))

    def test_candidates(self):
        self.diagnose.return_value = FakeDiagnosis(
            stage="", cause="", evidence=["a", "b"], fix="", candidates=["UDP 500 blocked", "peer down"])
        code, out, _ = self.run_cli("Peer01")
        self.assertEqual(code, 1)
        self.assertEqual(out, "Peer01  DOWN\n"
                              "Cause:    unclear\n"
                              "Possible: UDP 500 blocked\n"
                              "          peer down\n"
                              "Evidence: a\n"
                              "          b\n")

    def test_control_characters_are_stripped(self):
        self.diagnose.return_value = FakeDiagnosis(
            peer="De\x1b[31mb", cause="x\x1b]0;title\x07y\nCause: fake", evidence=["a\x9b2Jb\u202ec\rd"],
            candidates=["\x00e\x7f"])
        _, out, _ = self.run_cli("Peer01")
        self.assertTrue(all(c == "\n" or c.isprintable() for c in out), repr(out))
        self.assertIn("Deb  DOWN", out)
        self.assertIn("xy Cause: fake", out)

    def test_json(self):
        self.diagnose.return_value = FakeDiagnosis(evidence=["a\x1b[31m"])
        code, out, _ = self.run_cli("Peer01", "--json")
        self.assertEqual((code, json.loads(out)["cause"]), (1, "pre-shared key mismatch"))
        self.assertNotIn("\x1b", out)

    def test_unknown_peer(self):
        self.diagnose.side_effect = LookupError("no peer matches nope\x1b[2J")
        code, out, err = self.run_cli("nope")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no peer matches nope", err)
        self.assertNotIn("\x1b", err)

    def test_name_of_a_down_peer_comes_from_the_cache(self):
        NameCache().apply(build(LAB))
        self.diagnose.side_effect = lambda raw, peer: (
            FakeDiagnosis(peer=peer) if peer == "10.50.101.101" else self.fail_lookup())
        code, out, _ = self.run_cli("Peer01")
        self.assertEqual(code, 1)
        self.assertIn("Peer01 (10.50.101.101)  DOWN", out)

    @staticmethod
    def fail_lookup():
        raise LookupError("no such peer")

    def test_errors_are_2(self):
        self.assertEqual(self.run_cli("Peer01", fetch_error=CollectError("boom"))[0], 2)
        self.assertEqual(self.run_cli("Peer01", "--from-file", str(self.tmp / "missing"))[0], 2)
        self.assertEqual(self.run_cli("Peer01", fetch_error=KeyboardInterrupt)[0], 2)
        self.diagnose.side_effect = KeyError("bug")
        code, _, err = self.run_cli("Peer01")
        self.assertEqual(code, 2)
        self.assertIn("Traceback", err)  # a bug is not reported as an unknown peer

    def test_save_and_reload(self):
        cap = self.tmp / "cap.txt"
        self.run_cli("Peer01", "--save-raw", str(cap))
        self.assertEqual(cap.read_text(), self.down)
        self.assertEqual(cap.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.run_cli("Peer01", "--from-file", str(cap))[0], 1)
        self.fetch.assert_not_called()
        self.diagnose.assert_called_with(self.down, "Peer01")

    STARTED = "on vpnd: confirmed\nikeon vpnd: confirmed\nwaiting: 20\n"

    def with_debug(self, text):
        return self.down.replace(f"{MARKER} end", f"{MARKER} debug\n{text}\n{MARKER} end")

    def test_debug_messages(self):
        raw = self.with_debug(self.STARTED + "ikeoff vpnd: confirmed\noff vpnd: confirmed")
        _, _, err = self.run_cli("Peer01", "--debug", "20", "--host", "gw", raw=raw)
        self.assertEqual(self.fetch.call_args[0][1:], ("Peer01", 20))
        self.assertIn("switching VPN debug on at gw for 20 seconds", err)
        self.assertIn("send traffic to Peer01", err)
        self.assertNotIn("warning", err)

    def test_failed_stop_is_shown_whatever_the_outcome(self):
        raw = self.with_debug(self.STARTED + "ikeoff vpnd: confirmed\noff vpnd: not confirmed")
        commands = "vpn debug ikeoff; vpn debug off"
        self.diagnose.return_value = FakeDiagnosis(status="UP", stage="", cause="")
        for argv in ([], ["--json"], ["--save-raw", str(self.tmp)]):  # the last cannot be written
            with self.subTest(argv):
                _, out, err = self.run_cli("Peer01", "--debug", *argv, raw=raw)
                self.assertIn(commands, err)
                self.assertNotIn(commands, out)
        self.diagnose.side_effect = LookupError("unknown")
        self.assertIn(commands, self.run_cli("Peer01", "--debug", raw=raw)[2])

    def test_interrupted_debug_says_so(self):
        _, _, err = self.run_cli("Peer01", "--debug", fetch_error=KeyboardInterrupt)
        self.assertIn("vpn debug ikeoff; vpn debug off", err)

    def test_lost_connection_during_debug_says_so(self):
        def err(output):
            return self.run_cli("Peer01", "--debug", fetch_error=CollectError("lost", output))[2]
        debug = f"{MARKER} debug\n{self.STARTED}"
        self.assertIn("vpn debug ikeoff; vpn debug off", err(debug))
        self.assertNotIn("vpn debug", err(debug + "ikeoff vpnd: confirmed\noff vpnd: confirmed\n"))  # confirmed
        self.assertNotIn("vpn debug", err(""))  # never connected

    def test_help_explains_debug(self):
        _, out, _ = self.run_cli("--help")
        out = " ".join(out.split())
        self.assertIn("IKE trace and the VPN daemon debug, for all peers", out)
        self.assertIn("Both are OFF afterwards, even if someone had them on before", out)


# R82.20 prints only the outbound SPI in `vpn tu tlist` (the format of the lab
# captures in fixtures/diag); the SPI value is made up.
R82_20_TLIST = """
+-----------------------------------------------+----------------------------------+---------------------+
| Peer: 10.50.101.101 - Peer01                  | MSA: ffffc9004fd1b030            | i: 0  ref:     8    |
| Methods: ESP Tunnel PFS AES-256 SHA256 grp:19 |                                  | i: 1  ref:     1    |
| Local TS:  192.168.113.0/24                   | In Stat:   40.41 KB, 598.00  Bps | i: 2  ref:     1    |
| Remote TS: 10.50.201.0/24                     | Out Stat:  63.90 KB, 847.00  Bps |                     |
| MSPI:        5 (i:  0, p:  0, d:  1)          | Out SPI: c476cdc6                |                     |
| Tunnel created:      Nov  7 00:52:38          | IPsec, IKEv2                     |                     |
| Tunnel expiration:   Nov  7 01:52:38          | Connected                        |                     |
+-----------------------------------------------+----------------------------------+---------------------+
"""
LONG_LINE = ("    ESP Tunnel PFS AES-256 SHA256 grp:19, IPsec, IKEv2, Connected, up 46m,"
             " SPI out c476cdc6")


class SpiTests(unittest.TestCase):
    def test_no_inbound_spi_from_the_gateway(self):
        (t,) = parse.parse_tlist(R82_20_TLIST, NOW)
        self.assertEqual((t.out_spi, t.in_spi), ("c476cdc6", ""))
        lines = render.text(build(with_sections(LAB, tlist=R82_20_TLIST)), color=False).splitlines()
        self.assertIn(LONG_LINE, lines)  # whole line: no dangling " in "

    def test_inbound_spi_as_the_gateway_gives_it(self):
        # R82 cuts the inbound SPI to fit its own table: "In SPI: e27e.."
        self.assertIn("    ESP Tunnel AES-256 SHA512, IPsec, Connected, up 24m, SPI out c6ece846 in e27e..",
                      render.text(build(LAB), color=False).splitlines())


def squeeze(text: str) -> str:
    """Text without its whitespace: the same before and after wrapping if nothing is lost."""
    return "".join(text.split())


def after_table(text: str) -> str:
    """The per-peer detail and counters, which wrap without moving anything."""
    return text[text.index("\nPeer01 (10.50.101.101)"):]


MANY = with_sections(LAB, tlist=R82_20_TLIST.replace(
    "| Remote TS: 10.50.201.0/24                     |",
    "| Remote TS: 10.50.201.0/24 10.50.202.0/24 10.50.203.0/24 |"))


class WidthTests(unittest.TestCase):
    """render: wrap to a width, never cut; no width means whole lines."""

    def status(self, width, raw=None, **kw):
        return render.text(build(raw or with_sections(LAB, tlist=R82_20_TLIST)), color=False,
                           width=width, **kw)

    def test_no_width_is_whole_lines(self):
        self.assertIn(LONG_LINE, self.status(None).splitlines())
        self.assertEqual(self.status(None), render.text(build(with_sections(LAB, tlist=R82_20_TLIST)),
                                                         color=False))

    def test_wide_enough_is_unchanged(self):
        self.assertEqual(self.status(120), self.status(None))

    def test_spis_move_to_the_next_line(self):
        lines = self.status(80).splitlines()
        i = lines.index("    ESP Tunnel PFS AES-256 SHA256 grp:19, IPsec, IKEv2, Connected, up 46m,")
        self.assertEqual(lines[i + 1], "      SPI out c476cdc6")

    def test_every_width_fits_and_keeps_everything(self):
        full = self.status(None)
        for width in (100, 80, 70, 60, 50, 40):
            with self.subTest(width=width):
                out = self.status(width)
                self.assertLessEqual(max(map(len, out.splitlines())), width, out)
                self.assertEqual(squeeze(after_table(out)), squeeze(after_table(full)))
                for word in ("UP", "Peer01", "10.50.101.101", "VPN-Test01", "IKEv2", "c476cdc6"):
                    self.assertIn(word, out)

    def test_a_separator_at_the_end_of_a_line_fits_too(self):
        # Found live on a 70-column terminal: "..., up 19m," was 71 wide, the
        # comma one past the edge, whenever the line before it filled the width.
        line = LONG_LINE.rsplit(",", 1)[0]  # "    ESP ..., up 46m"
        for width in (len(line), len(line) + 1):
            with self.subTest(width=width):
                out = self.status(width)
                self.assertLessEqual(max(map(len, out.splitlines())), width, out)
        self.assertEqual(render._flow("    ", ["ESP", "IPsec", "up 19m", "SPI out ce3e8d3c"], ", ", 22, 6),
                         ["    ESP, IPsec,", "      up 19m,", "      SPI out ce3e8d3c"])
        self.assertEqual(render._flow("", ["aaaa bbbb cccc", "x"], ", ", 14, 0),
                         ["aaaa bbbb", "cccc, x"])

    def test_every_width_from_30_fits(self):
        snaps = [build(with_sections(LAB, tlist=R82_20_TLIST)), build(LAB), build(MANY)]
        for width in range(30, 131):
            for snap in snaps:
                for detail in (True, False):
                    out = render.text(snap, color=False, width=width, detail=detail)
                    # Only a single word too long for any line (an IKE SA's cookies) may stick out.
                    wide = [x for x in out.splitlines() if len(x) > width and len(x.split()) > 1]
                    self.assertEqual(wide, [], (width, out))

    def test_traffic_selectors_wrap_under_their_field(self):
        lines = render.text(build(MANY), color=False, width=60).splitlines()
        i = next(i for i, line in enumerate(lines) if line.startswith("  tunnel "))
        self.assertTrue(lines[i + 1].startswith(" " * 9) and lines[i + 1].strip(), lines[i:i + 3])

    def test_table_fits_at_80_and_keeps_status_and_peer_whole(self):
        out = self.status(80)
        self.assertIn("STATUS  NAME    PEER           COMMUNITY   IKE    TUNNELS  SA EXPIRES", out)
        self.assertIn("UP      Peer01  10.50.101.101  VPN-Test01  IKEv2  1        14m", out)

    def test_long_names_and_communities_wrap_first(self):
        raw = with_sections(LAB, tlist=R82_20_TLIST.replace("- Peer01 ", "- branch-office-north"),
                            ike=split_sections(LAB)["ike"].replace("Peer01", "branch-office-north"))
        snap = build(raw)
        snap.peers[0].communities = ["VPN-Test01", "Star-Community-East"]
        wide = render.text(snap, color=False, width=None)
        self.assertGreater(max(map(len, wide.splitlines()[:6])), 80)
        lines = render.text(snap, color=False, width=80).splitlines()
        self.assertLessEqual(max(map(len, lines)), 80)
        row = next(line for line in lines if line.startswith("UP "))
        self.assertIn("10.50.101.101", row)      # PEER whole, on the first row
        self.assertIn("IKEv2", row)               # short columns untouched
        self.assertIn("14m", row)
        table = "\n".join(lines[3:lines.index("", 4)])
        self.assertIn("Star-", table)

    def test_narrow_table_becomes_one_block_per_peer(self):
        lines = self.status(60).splitlines()
        self.assertIn("UP  Peer01  10.50.101.101", lines)
        self.assertIn("    community VPN-Test01, IKEv2, 1 tunnel, SA expires 14m", lines)

    def test_tiny_width_does_not_fail(self):
        for width in (1, 10, 20):
            self.assertIn("c476cdc6", self.status(width))
            self.assertIn("Peer01", self.status(width, detail=False))
        for width in (20, 30):  # an address or an SA is never split
            out = self.status(width)
            for word in ("10.50.201.0/24", "<123eabc8ccff62d2,44d25f2166bf9c4d>", "192.168.113.0/24"):
                self.assertIn(word, out.split())

    def test_colour_codes_do_not_count(self):
        snap = build(with_sections(LAB, tlist=R82_20_TLIST))
        out = render.text(snap, color=True, width=80)
        plain = re.sub(r"\033\[[0-9;]*m", "", out)
        self.assertEqual(plain, render.text(snap, color=False, width=80))

    def test_diagnosis_wraps_under_the_label(self):
        d = FakeDiagnosis(evidence=["AUTHENTICATION_FAILED from peer 10.50.101.101 in IKE_AUTH, "
                                    "after 3 attempts at 05:52:10, 05:52:20 and 05:52:30"],
                          candidates=[], fix="re-enter the shared secret on both sides, then "
                                             "send traffic to bring the tunnel up again")
        full = render.diagnosis(d)
        self.assertEqual(render.diagnosis(d, width=None), full)
        for width in (80, 60, 40):
            with self.subTest(width=width):
                out = render.diagnosis(d, width=width)
                lines = out.splitlines()
                self.assertLessEqual(max(map(len, lines)), width, out)
                self.assertEqual(squeeze(out), squeeze(full))
                ev = next(i for i, line in enumerate(lines) if line.startswith("Evidence: "))
                self.assertTrue(lines[ev + 1].startswith(" " * 10) and lines[ev + 1][10] != " ")


class OutputWidthTests(unittest.TestCase):
    def width(self, tty, env, size=(80, 24)):
        stream = mock.Mock(isatty=mock.Mock(return_value=tty))
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("shutil.get_terminal_size", return_value=os.terminal_size(size)):
            return render.output_width(stream)

    def test_terminal(self):
        self.assertEqual(self.width(True, {}, (132, 40)), 132)

    def test_pipe_or_file_is_unlimited(self):
        self.assertIsNone(self.width(False, {}))

    def test_pipe_with_columns(self):
        self.assertEqual(self.width(False, {"COLUMNS": "60"}), 60)
        self.assertIsNone(self.width(False, {"COLUMNS": "wide"}))
        self.assertIsNone(self.width(False, {"COLUMNS": "0"}))

    def test_watch_measures_on_every_refresh(self):
        snap = build(with_sections(LAB, tlist=R82_20_TLIST))
        sleeps = mock.Mock(side_effect=[None, KeyboardInterrupt])
        out = io.StringIO()
        with mock.patch.object(cli, "snapshot_once", return_value=snap), \
                mock.patch.object(render, "output_width", side_effect=[120, 60]) as width, \
                mock.patch.object(cli.time, "sleep", sleeps), contextlib.redirect_stdout(out):
            self.assertEqual(main(["--from-file", "x", "--watch", "1", "--no-color"]), 0)
        self.assertEqual(width.call_count, 2)
        first, second = out.getvalue().split("(refreshing every")[:2]
        self.assertIn(LONG_LINE, first.splitlines())
        self.assertLessEqual(max(map(len, second.splitlines())), 60)


@unittest.skipUnless(sys.platform.startswith("linux"), "needs a Linux pseudo-terminal")
class EndToEndWidthTests(unittest.TestCase):
    """The real program on a terminal of a given size, in a pipe and in a pipe with COLUMNS."""

    def run_cp_vpn(self, *args: str, tty: int = 0, columns: str = "") -> str:
        import fcntl
        import pty
        import struct
        import subprocess
        import termios
        env = {k: v for k, v in os.environ.items() if k not in ("COLUMNS", "LINES")}
        env["NO_COLOR"] = "1"
        if columns:
            env["COLUMNS"] = columns
        cmd = [sys.executable, "-m", "cp_vpn", *args]
        root = str(Path(__file__).parent.parent)
        if not tty:
            return subprocess.run(cmd, cwd=root, env=env, stdout=subprocess.PIPE,
                                  stdin=subprocess.DEVNULL, text=True, timeout=60).stdout
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, tty, 0, 0))
        proc = subprocess.Popen(cmd, cwd=root, env=env, stdout=slave, stdin=subprocess.DEVNULL)
        os.close(slave)
        chunks = []
        while True:
            try:
                chunk = os.read(master, 4096)
            except OSError:  # EIO: the child closed the terminal
                break
            if not chunk:
                break
            chunks.append(chunk)
        os.close(master)
        proc.wait(timeout=60)
        return b"".join(chunks).decode().replace("\r\n", "\n")

    def check(self, *args: str) -> None:
        piped = self.run_cp_vpn(*args)
        self.assertGreater(max(map(len, piped.splitlines())), 80)  # whole lines
        for width in (80, 60):
            with self.subTest(args=args, width=width):
                on_tty = self.run_cp_vpn(*args, tty=width)
                self.assertLessEqual(max(map(len, on_tty.splitlines())), width, on_tty)
                self.assertEqual(self.run_cp_vpn(*args, columns=str(width)), on_tty)
        return piped

    def test_status(self):
        with tempfile.TemporaryDirectory() as d:
            capture = Path(d) / "r82_20.txt"
            capture.write_text(with_sections(LAB, tlist=R82_20_TLIST))
            self.assertIn(LONG_LINE + "\n", self.check("--from-file", str(capture)))
            data = self.run_cp_vpn("--from-file", str(capture), "--json", tty=60)
            self.assertEqual(data, self.run_cp_vpn("--from-file", str(capture), "--json"))
            self.assertEqual(json.loads(data)["peers"][0]["tunnels"][0]["out_spi"], "c476cdc6")

    def test_diagnose(self):
        args = ("diagnose", "--from-file", str(FIX / "diag" / "pfs.txt"), "10.50.101.101")
        self.check(*args)
        data = self.run_cp_vpn(*args, "--json", tty=60)
        self.assertEqual(data, self.run_cp_vpn(*args, "--json"))
        self.assertIn("evidence", json.loads(data))


BARE = {k: v for k, v in os.environ.items() if k not in ("CP_VPN_HOST", "CP_VPN_USER")}


class LocalModeTests(unittest.TestCase):
    """On a gateway, with no gateway given, cp-vpn runs there without SSH."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        env = mock.patch.dict(os.environ, dict(BARE, XDG_CACHE_HOME=tmp.name), clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.gateway = mock.Mock(return_value=True)
        patch = mock.patch.object(cli, "on_gateway", self.gateway)
        patch.start()
        self.addCleanup(patch.stop)
        self.down = with_sections(LAB, tlist=EMPTY_TLIST, ike="")

    def status(self, *argv):
        """Run `cp-vpn` -> (exit status, stdout, stderr, the fetch_raw mock)."""
        fetch = mock.Mock(return_value=LAB)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "fetch_raw", fetch), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue(), fetch

    def diagnose(self, *argv, raw=None):
        """Run `cp-vpn diagnose` -> (exit status, stdout, stderr, the fetch_diag mock)."""
        module = types.ModuleType("cp_vpn.diagnose")
        module.diagnose = mock.Mock(return_value=FakeDiagnosis())
        fetch = mock.Mock(return_value=raw or self.down)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(sys.modules, {"cp_vpn.diagnose": module}), \
             mock.patch.object(cli, "fetch_diag", fetch), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(["diagnose", *argv])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue(), fetch

    def test_local_on_a_gateway(self):
        args = parse_args([])
        self.assertTrue(args.local)
        self.assertIsNone(args.user)
        code, out, err, fetch = self.status()
        self.assertEqual((code, err), (0, ""))
        t = fetch.call_args[0][0]
        self.assertEqual((t.local, t.host, t.user), (True, "", ""))

    def test_local_diagnose_on_a_gateway(self):
        self.assertTrue(parse_diagnose_args(["Peer01"]).local)
        code, _, err, fetch = self.diagnose("Peer01")
        self.assertEqual((code, err), (1, ""))
        t = fetch.call_args[0][0]
        self.assertEqual((t.local, t.host, t.user), (True, "", ""))
        self.assertEqual(fetch.call_args[0][1], "Peer01")

    def test_given_gateway_wins(self):
        def check(fetch):
            t = fetch.call_args[0][0]
            self.assertEqual((t.local, t.host, t.user), (False, "10.1.1.1", "admin"))
        self.assertFalse(parse_args(["10.1.1.1", "-u", "admin"]).local)
        check(self.status("10.1.1.1", "-u", "admin")[3])
        check(self.diagnose("Peer01", "--host", "10.1.1.1", "-u", "admin")[3])
        with mock.patch.dict(os.environ, {"CP_VPN_HOST": "10.1.1.1", "CP_VPN_USER": "admin"}):
            self.assertFalse(parse_args([]).local)
            check(self.status()[3])
            check(self.diagnose("Peer01")[3])
        self.gateway.assert_not_called()

    def test_given_gateway_still_needs_a_user(self):
        code, _, err, fetch = self.status("10.1.1.1")
        self.assertEqual(code, 2)
        self.assertIn("no user given", err)
        fetch.assert_not_called()

    def test_not_a_gateway(self):
        self.gateway.return_value = False
        for run in (self.status, lambda: self.diagnose("Peer01"), lambda: self.status("-u", "admin")):
            code, _, err, fetch = run()
            self.assertEqual(code, 2)
            self.assertIn("no gateway given", err)
            self.assertIn("on a Check Point gateway it runs without one", err)
            fetch.assert_not_called()

    def test_from_file_never_detects(self):
        self.gateway.side_effect = AssertionError("detection ran")
        code, out, _, fetch = self.status("--from-file", str(FIX / "lab_one_up.txt"))
        self.assertEqual(code, 0)
        self.assertNotIn("(local)", out)
        fetch.assert_not_called()
        self.assertFalse(parse_args(["--from-file", "x"]).local)
        code, _, _, fetch = self.diagnose("Peer01", "--from-file", str(FIX / "diag" / "baseline.txt"))
        self.assertEqual(code, 1)
        fetch.assert_not_called()

    def test_connection_options_ignored_locally(self):
        code, _, err, fetch = self.status("-u", "x", "-p", "2", "-i", "key", "-o", "A=b", "-o", "C=d")
        self.assertEqual(code, 0)
        self.assertTrue(fetch.call_args[0][0].local)
        notes = [line for line in err.splitlines() if "ignored" in line]
        self.assertEqual(len(notes), 1, err)
        for opt in ("-u", "-p", "-i", "-o"):
            self.assertIn(opt, notes[0])
        self.assertIn("this gateway", notes[0])
        _, _, err, _ = self.diagnose("Peer01", "-p", "2")
        self.assertIn("-p", err)
        self.assertIn("ignored", err)
        with mock.patch.dict(os.environ, {"CP_VPN_USER": "admin"}):
            code, _, err, fetch = self.status()
            self.assertEqual((code, err), (0, ""))
            self.assertTrue(fetch.call_args[0][0].local)
            self.assertEqual(self.diagnose("Peer01")[2], "")

    def test_port_given_as_the_default_is_still_noted(self):
        self.assertIn("-p", self.status("-p", "22")[2])
        self.assertEqual(parse_args(["10.1.1.1", "-u", "a"]).port, 22)

    def test_local_marked(self):
        snap = build(LAB)
        snap.source = "local"
        head = render.text(snap, color=False).splitlines()[0]
        self.assertTrue(head.startswith(f"Gateway {snap.gateway} (local) ({snap.version})"), head)
        self.assertEqual(json.loads(render.as_json(snap))["source"], "local")
        self.assertEqual(json.loads(render.as_json(build(LAB)))["source"], "")
        self.assertNotIn("(local)", render.text(build(LAB), color=False))

    def test_cli_sets_the_source(self):
        _, out, _, _ = self.status("--json")
        self.assertEqual(json.loads(out)["source"], "local")
        _, out, _, _ = self.status("10.1.1.1", "-u", "admin", "--json")
        self.assertEqual(json.loads(out)["source"], "ssh")
        _, out, _, _ = self.status()
        self.assertIn(" (local) ", out.splitlines()[0])

    def test_local_output_follows_the_terminal_width(self):
        with mock.patch.object(render, "output_width", return_value=40):
            _, out, _, _ = self.status()
        self.assertIn("(local)", out)
        self.assertLessEqual(max(map(len, out.splitlines())), 40, out)

    def test_debug_message_local(self):
        raw = self.down.replace(f"{MARKER} end", f"{MARKER} debug\n{DiagnoseCliTests.STARTED}"
                                f"ikeoff vpnd: confirmed\noff vpnd: confirmed\n{MARKER} end")
        code, _, err, fetch = self.diagnose("Peer01", "--debug", "20", raw=raw)
        self.assertEqual(code, 1)
        self.assertTrue(fetch.call_args[0][0].local)
        self.assertEqual(fetch.call_args[0][1:3], ("Peer01", 20))
        self.assertIn("switching VPN debug on for 20 seconds on this gateway", err)
        self.assertNotIn(" at ", err)
        self.assertNotIn("warning", err)


if __name__ == "__main__":
    unittest.main()
