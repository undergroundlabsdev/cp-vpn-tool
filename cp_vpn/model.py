# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Combine the parsed sections into one status snapshot per peer."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime

from . import parse
from .collect import split_sections
from .pairs import SubnetPairs, subnet_pairs

UP, PARTIAL, IKE_ONLY, DOWN = "UP", "PARTIAL", "IKE-ONLY", "DOWN"
UNKNOWN = "UNKNOWN"  # only of a diagnosis: the tunnel list did not come


@dataclass
class Peer:
    ip: str
    name: str = ""
    status: str = DOWN
    communities: list[str] = field(default_factory=list)
    remote_domain: list[str] = field(default_factory=list)
    ike_sas: list[parse.IkeSa] = field(default_factory=list)
    tunnels: list[parse.Tunnel] = field(default_factory=list)
    configured: bool = True  # False = seen in live SAs but not in vpn_routing
    subnet_pairs: SubnetPairs | None = None  # None: cannot be told


@dataclass
class Snapshot:
    gateway: str
    version: str
    now: datetime
    local_domain: list[str]
    peers: list[Peer]
    counters: dict[str, str]
    source: str = ""  # "local" (run on the gateway) or "ssh"; "" when read from a file
    address: str = ""  # the gateway's main address in the policy
    hidden: int = 0    # peers left out by select()

    def to_dict(self) -> dict:
        def conv(o):
            if isinstance(o, datetime):
                return o.isoformat()
            if isinstance(o, dict):
                return {k: conv(v) for k, v in o.items()}
            if isinstance(o, list):
                return [conv(v) for v in o]
            return o
        return conv(asdict(self))

    @property
    def all_up(self) -> bool:
        return all(p.status == UP for p in self.peers if p.configured)


def _status(p: Peer) -> str:
    if p.tunnels:
        connected = [t for t in p.tunnels if t.state.lower() == "connected"]
        return UP if len(connected) == len(p.tunnels) else PARTIAL
    if p.ike_sas:
        return IKE_ONLY
    return DOWN


def build(raw: str) -> Snapshot:
    sec = split_sections(raw)
    now, _tz = parse.parse_clock(sec.get("clock", "0 1970 +0000"))
    # R82.20 lists an empty entry for a while after a failed attempt.
    tunnels = [t for t in parse.parse_tlist(sec.get("tlist", ""), now) if t.created or t.state.lower() == "connected"]
    inbound = parse.parse_inbound_spi(sec.get("inbound_spi", ""))
    counters = parse.parse_cpstat(sec.get("cpstat", ""))
    for t in tunnels:
        t.note = parse.missing_inbound(t, sec.get("inbound_spi_before"), sec.get("inbound_spi"),
                                       counters.get("IPsec current Inbound SAs", ""))
        t.in_spi = parse.complete_spi(t.in_spi, t.peer_ip, inbound)
    ike = parse.parse_ike(sec.get("ike", ""))
    routes = parse.parse_routing(sec.get("routing", ""))
    names = parse.parse_communities(sec.get("communities", ""))

    peers: dict[str, Peer] = {}
    address = ""
    local_domain: list[str] = []

    def peer(ip: str) -> Peer:
        return peers.setdefault(ip, Peer(ip=ip))

    for r in routes:
        cidrs = parse.range_to_cidrs(r.first, r.last)
        if r.community_id == parse.SELF_COMMUNITY:
            address = r.gateway
            local_domain += [c for c in cidrs if c not in local_domain]
            continue
        p = peer(r.gateway)
        cname = names.get(r.community_id, f"community #{r.community_id}")
        if cname not in p.communities:
            p.communities.append(cname)
        # The peer's own address shows up as a /32 "domain"; it is not useful.
        p.remote_domain += [c for c in cidrs
                            if c != f"{r.gateway}/32" and c not in p.remote_domain]

    for sa in ike:
        p = peers.get(sa.peer_ip) or peers.setdefault(sa.peer_ip, Peer(ip=sa.peer_ip, configured=False))
        p.ike_sas.append(sa)
        p.name = p.name or sa.peer_name
    for t in tunnels:
        p = peers.get(t.peer_ip) or peers.setdefault(t.peer_ip, Peer(ip=t.peer_ip, configured=False))
        p.tunnels.append(t)
        p.name = p.name or t.peer_name

    # Only SAs carry a peer's name in tlist and `vpn tu list ike`, so a peer
    # without any is named from the policy's gateway objects.
    objects = parse.parse_gateways(sec.get("gateways", ""))
    for p in peers.values():
        p.name = p.name or objects.get(p.ip, "")
        p.status = _status(p)
        p.subnet_pairs = subnet_pairs(local_domain, p.remote_domain, p.tunnels, address, p.ip)

    order = {DOWN: 0, PARTIAL: 1, IKE_ONLY: 2, UP: 3}
    plist = sorted(peers.values(), key=lambda p: (order[p.status], p.name or "~", p.ip))
    version = sec.get("version", "").strip().replace("Check Point Gaia ", "")
    return Snapshot(
        gateway=sec.get("hostname", "").strip(),
        version=version,
        now=now,
        local_domain=local_domain,
        peers=plist,
        counters=counters,
        address=address,
    )


def label(p: Peer) -> str:
    return f"{p.name} ({p.ip})" if p.name else p.ip


def is_named(want: str, ip: str, name: str) -> bool:
    """Whether a peer is the one the user means, by name or address."""
    return want == ip or bool(name) and want.lower() == name.lower()


def select(snap: Snapshot, only: list[str], ignore: list[str]) -> tuple[Snapshot, list[str]]:
    """The snapshot with just the peers wanted: those in `only`, if any are, without
    those in `ignore`. Also returns the names and addresses that fit no peer."""
    def among(wants: list[str], p: Peer) -> bool:
        return any(is_named(w, p.ip, p.name) for w in wants)

    unknown = [w for w in only + ignore if not any(is_named(w, p.ip, p.name) for p in snap.peers)]
    peers = [p for p in snap.peers if (not only or among(only, p)) and not among(ignore, p)]
    return replace(snap, peers=peers, hidden=len(snap.peers) - len(peers)), unknown


def missing_data(raw: str) -> str:
    """What a capture lacks to tell peers that are down from data that did not come."""
    sec = split_sections(raw)
    if not parse.parse_routing(sec.get("routing", "")):
        return "it returned no VPN policy (fw tab -t vpn_routing)"
    # The summary after the tunnels is worded differently on R82.20.
    tlist = sec.get("tlist", "")
    if "cpvpn: timed out" in tlist or not re.search(
            r"There are no tunnels|Site-to-Site tunnels are up|Number of Active Clients|\| Peer: ", tlist):
        return "it returned no complete tunnel list (vpn tu tlist)"
    return ""
