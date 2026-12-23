# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Which of a peer's configured subnet pairs have a tunnel.

A peer is UP as soon as its tunnels work, even if a second subnet pair never got
one. Configured pairs are every local subnet with every subnet of the peer. The
answer is None, not a guess, if the tunnels do not follow the configured subnets."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from . import parse

MAX_PAIRS = 1000  # with more, a list of what is missing helps nobody


@dataclass
class SubnetPairs:
    up: int
    total: int
    missing: list[list[str]] = field(default_factory=list)  # [local, remote]


def _span(text: str) -> tuple:
    """(version, first, last); ValueError if it is no address, subnet or range."""
    if "-" in text:
        a, b = (ipaddress.ip_address(x) for x in text.split("-"))
        if a.version != b.version or a > b:
            raise ValueError(text)
        return a.version, int(a), int(b)
    n = ipaddress.ip_network(text, strict=False)
    return n.version, int(n[0]), int(n[-1])


def _spans(texts: list[str]) -> list[tuple]:
    """The IPv4 ranges among them, as (first, last): the policy table has no IPv6."""
    joined = " ".join(texts).replace(" - ", "-").split()
    return [(a, b) for version, a, b in map(_span, joined) if version == 4]


def _covered(units: list[tuple], spans: list[tuple]) -> list[int] | None:
    """Numbers of the units inside one of the spans; None if a span cuts one."""
    out = []
    for i, (a, b) in enumerate(units):
        if any(x <= a and b <= y for x, y in spans):
            out.append(i)
        elif any(x <= b and a <= y for x, y in spans):
            return None
    return out


def subnet_pairs(local: list[str], remote: list[str], tunnels: list[parse.Tunnel],
                 own_ip: str, peer_ip: str) -> SubnetPairs | None:
    local = [c for c in local if c != f"{own_ip}/32"]
    remote = [c for c in remote if c != f"{peer_ip}/32"]
    if not local or not remote or len(local) * len(remote) > MAX_PAIRS:
        return None
    mine, theirs = _spans(local), _spans(remote)
    own, peer = ([(int(ipaddress.ip_address(ip)),) * 2] if ip else [] for ip in (own_ip, peer_ip))
    up = set()
    for t in tunnels:
        if t.state.lower() != "connected":
            continue
        try:
            a, b = _spans(t.local_ts), _spans(t.remote_ts)
        except ValueError:
            return None  # cut off, or in a form not known
        if not t.local_ts or not t.remote_ts:
            return None
        if not a or not b or a == own or b == peer:
            continue  # IPv6, or the gateways' own traffic
        i, j = _covered(mine, a), _covered(theirs, b)
        if not i or not j:
            return None  # narrower than the policy, or from somewhere else
        up.update((x, y) for x in i for y in j)
    missing = [[local[x], remote[y]] for x in range(len(local)) for y in range(len(remote))
               if (x, y) not in up]
    return SubnetPairs(len(up), len(local) * len(remote), missing)
