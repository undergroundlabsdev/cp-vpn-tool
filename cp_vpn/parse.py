# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Parsers for the raw text Check Point prints. Each one is tolerant: lines
it does not understand are skipped rather than raising."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

SELF_COMMUNITY = 0xFFFFFFFE  # vpn_routing marks the gateway's own domain this way


@dataclass
class Tunnel:
    peer_ip: str
    peer_name: str = ""
    methods: str = ""
    local_ts: list[str] = field(default_factory=list)
    remote_ts: list[str] = field(default_factory=list)
    out_spi: str = ""
    in_spi: str = ""
    transport: str = ""  # IPsec / NAT-T
    state: str = ""      # e.g. Connected
    created: datetime | None = None
    expires: datetime | None = None
    note: str = ""       # what is wrong with it, although it is listed as connected


@dataclass
class IkeSa:
    peer_ip: str
    peer_name: str
    version: str  # "IKEv1" / "IKEv2"
    cookies: str


@dataclass
class Route:
    first: str
    last: str
    gateway: str
    community_id: int


# ---------------------------------------------------------------- helpers

def hex_ip(h: str) -> str:
    return str(ipaddress.IPv4Address(int(h, 16)))


def range_to_cidrs(first: str, last: str) -> list[str]:
    a, b = ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
    return [str(n) for n in ipaddress.summarize_address_range(a, b)]


def parse_clock(text: str) -> tuple[datetime, timezone]:
    """`date '+%s %Y %z'` -> (gateway now in its own timezone, tz)."""
    epoch, _year, off = text.split()[:3]
    sign = -1 if off.startswith("-") else 1
    tz = timezone(sign * timedelta(hours=int(off[1:3]), minutes=int(off[3:5])))
    return datetime.fromtimestamp(int(epoch), tz), tz


def _tlist_time(text: str, now: datetime) -> datetime | None:
    """tlist prints 'Nov  7 01:14:34' with no year; pick the year nearest now."""
    try:
        t = datetime.strptime(f"{now.year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    t = t.replace(tzinfo=now.tzinfo)
    if t - now > timedelta(days=183):
        t = t.replace(year=t.year - 1)
    elif now - t > timedelta(days=183):
        t = t.replace(year=t.year + 1)
    return t


# ---------------------------------------------------------------- parsers

_PEER_RE = re.compile(r"Peer:\s*(\S+)(?:\s+-\s+(.*))?")
# tlist labels the traffic selectors "Local TS:" / "Remote TS:" on R82 and
# later, "My TS:" / "Peer TS:" on R81.20.
LOCAL_TS = ("Local TS:", "My TS:")
REMOTE_TS = ("Remote TS:", "Peer TS:")


def parse_tlist(text: str, now: datetime) -> list[Tunnel]:
    """Parse `vpn tu tlist`: boxed blocks, three columns per row."""
    tunnels: list[Tunnel] = []
    cur: Tunnel | None = None
    last_ts: list[str] | None = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("+-"):
            if cur:
                tunnels.append(cur)
            cur, last_ts = None, None
            continue
        if not s.startswith("|"):
            continue
        cols = [c.strip() for c in s.strip("|").split("|")]
        c1 = cols[0] if cols else ""
        c2 = cols[1] if len(cols) > 1 else ""

        m = _PEER_RE.match(c1)
        if m:
            cur = Tunnel(peer_ip=m.group(1), peer_name=(m.group(2) or "").strip())
            continue
        if cur is None:
            continue
        if c1.startswith("Methods:"):
            cur.methods = c1.split(":", 1)[1].strip()
        elif c1.startswith(LOCAL_TS):
            last_ts = cur.local_ts
            last_ts.extend(c1.split(":", 1)[1].split())
        elif c1.startswith(REMOTE_TS):
            last_ts = cur.remote_ts
            last_ts.extend(c1.split(":", 1)[1].split())
        elif c1.startswith("Tunnel created:"):
            cur.created = _tlist_time(c1.split(":", 1)[1], now)
            cur.transport = c2
            last_ts = None
        elif c1.startswith("Tunnel expiration:"):
            cur.expires = _tlist_time(c1.split(":", 1)[1], now)
            cur.state = c2
            last_ts = None
        elif c1.startswith("MSPI:"):
            last_ts = None
            m2 = re.search(r"Out SPI:\s*([0-9a-fA-F.]+)", c2)
            m3 = re.search(r"In SPI:\s*([0-9a-fA-F.]+)", c2)
            cur.out_spi = m2.group(1) if m2 else ""
            cur.in_spi = m3.group(1) if m3 else ""
        elif last_ts is not None and c1 and ":" not in c1:
            last_ts.extend(c1.split())  # extra traffic selectors on a continuation row
    if cur:
        tunnels.append(cur)
    return tunnels


_IKE_PEER_RE = re.compile(r"^\s*Peer\s+(\S+)\s*,\s*(.*?)\s+SAs:\s*$")
# R81.20 prints a bare "IKE SA" for IKEv1 (and "IKEv2 SA" for IKEv2); R82 and
# later print "IKEv1 SA".
_IKE_SA_RE = re.compile(r"^\s*(IKE(?:v[12])?)\s+SA\s+<([^>]*)>")


def parse_ike(text: str) -> list[IkeSa]:
    sas: list[IkeSa] = []
    ip = name = None
    for line in text.splitlines():
        m = _IKE_PEER_RE.match(line)
        if m:
            ip, name = m.group(1), m.group(2)
            continue
        m = _IKE_SA_RE.match(line)
        if m and ip:
            version = "IKEv1" if m.group(1) == "IKE" else m.group(1)
            sas.append(IkeSa(ip, name or "", version, m.group(2)))
    return sas


# cpstat labels that are only a group name: "IPsec NIC: Current SA's : 0".
# The label then runs to the second colon, so each line keeps its own key.
_CPSTAT_GROUPS = ("IPsec NIC",)


def parse_cpstat(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            k = " ".join(k.split())
            if k in _CPSTAT_GROUPS and ":" in v:
                sub, v = v.split(":", 1)
                k = f"{k}: {' '.join(sub.split())}"
            if k:
                out[k] = v.strip()
    return out


_ROUTE_RE = re.compile(
    r"<([0-9a-f]{8}),\s*([0-9a-f]{8});\s*([0-9a-f]{8}),\s*[0-9a-f]+,\s*[0-9a-f]+,\s*([0-9a-f]{8}),"
)


def parse_routing(text: str) -> list[Route]:
    """`fw tab -t vpn_routing -u`: <first, last; gateway, ?, ?, community, ...>"""
    routes = []
    for m in _ROUTE_RE.finditer(text):
        routes.append(Route(hex_ip(m.group(1)), hex_ip(m.group(2)),
                            hex_ip(m.group(3)), int(m.group(4), 16)))
    return routes


_INBOUND_SPI_RE = re.compile(r"^<([0-9a-f]{8});\s*[0-9a-f]+,\s*[0-9a-f]+,\s*[0-9a-f]{8},\s*([0-9a-f]{8});", re.M)


def parse_inbound_spi(text: str) -> list[tuple[str, str]]:
    """`fw tab -t inbound_SPI -u`: <spi; ?, ?, local address, peer address; ttl>
    -> [(spi, peer address)]"""
    return [(m.group(1), hex_ip(m.group(2))) for m in _INBOUND_SPI_RE.finditer(text)]


def missing_inbound(t: Tunnel, before: str | None, after: str | None, count: str) -> str:
    """A note, if a connected tunnel has no inbound SA in the kernel table, read before
    and after the tunnel list. "" also if that cannot be told: R81.20 and R82.20 do not
    show the inbound SPI, a table that is not understood proves nothing, and an empty one
    only if cpstat counts no inbound SAs either."""
    shown = t.in_spi.rstrip(".").lower()
    if t.state.lower() != "connected" or not shown:
        return ""
    known = []
    for table in (before, after):
        if table is None:
            return ""
        found = parse_inbound_spi(table)
        if "cpvpn: timed out" in table or len(found) != len(re.findall(r"^<", table, re.M)):
            return ""
        known.append([spi for spi, _ in found])
    if not all(known) and count != "0" or any(spi.startswith(shown) for spis in known for spi in spis):
        return ""
    return ("no inbound SA: the gateway lists this tunnel as connected, but cannot decrypt anything from the "
            "peer. It is probably left over from a reset, and goes when the tunnel is negotiated again"
            + (f" or expires at {t.expires:%H:%M:%S}" if t.expires else ""))


def complete_spi(cut: str, peer_ip: str, inbound: list[tuple[str, str]]) -> str:
    """The whole inbound SPI for one that tlist cut to fit ("68ae.."), if
    exactly one SPI from that peer starts that way; else as it was."""
    if not cut.endswith(".."):
        return cut
    found = {spi for spi, ip in inbound if ip == peer_ip and spi.startswith(cut[:-2].lower())}
    return found.pop() if len(found) == 1 else cut


def parse_gateways(text: str) -> dict[str, str]:
    """Map address -> object name, from the "gateways" section: one
    "address name" line per gateway or cluster object of the installed policy."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            ip = str(ipaddress.ip_address(parts[0]))
        except ValueError:
            continue
        out.setdefault(ip, parts[1])
    return out


def parse_communities(text: str) -> dict[int, str]:
    """Map community id -> name from local.intranet_community / star_community."""
    out: dict[int, str] = {}
    name = None
    for line in text.splitlines():
        m = re.match(r"^\t: \((.+?)\s*$", line)
        if m:
            name = m.group(1)
            continue
        m = re.match(r"^\t:id \((\d+)\)", line)
        if m and name:
            out[int(m.group(1))] = name
    return out
