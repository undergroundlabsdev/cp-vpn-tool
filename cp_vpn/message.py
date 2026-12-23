# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""diagnose --message: a diagnosis as text to send to the administrator of the peer.

It is written from their side: "we" is the gateway that was asked, "you" is the
peer. Only what is in the evidence is stated; what is not known is said to be so."""

from __future__ import annotations

import re

from .diagnose import CHILD, Diagnosis
from .model import UNKNOWN, UP

_NOT_KNOWN = "not known to us: we saw no request from your gateway"
_TURNED = [("this gateway's", "our gateway's"), ("this gateway", "our gateway"),
           ("the peer's", "your gateway's"), ("the peer", "your gateway"),
           ("the other side", "your side")]


def _turn(text: str) -> str:
    """One of our own phrases, seen from the peer."""
    for a, b in _TURNED:
        text = re.sub(rf"\b{re.escape(a)}(?![\w])", b, text)
    return text


def _requests(d: Diagnosis) -> list[str]:
    """What we ask them to do."""
    f, key = d.facts, re.sub(r"[^a-z]", "", d.facts.notify.lower())
    if f.one_way:
        return ["Check whether encrypted packets (ESP, IP protocol 50, or UDP 4500) from our gateway arrive.",
                "Check that the hosts behind your gateway have a route back to our subnets."]
    if not f.failed:
        return ["Look in the IKE log of your gateway for attempts from or to our gateway, "
                "and send us what it says."]
    if f.versions:
        return [f"Set the IKE version to {f.versions[1]} for our gateway."]
    if key == "trafficselectorsunacceptable" and f.our_subnets:
        ours, yours = f.our_subnets
        if f.asked:  # one tunnel of maybe several
            return [f"Configure this pair of subnets for the tunnel, with the same masks: {yours} on your side "
                    f"(local), {ours} on our side (remote)."]
        return [f"Set your local subnets to {yours}, and your remote (our) subnets to {ours}."]
    if f.differs:
        return [f"Set the phase {f.phase} {name} to {ours}." for name, ours, _ in f.differs]
    if key == "authenticationfailed":
        if any("certificate" in c for c in d.candidates):
            out = ["Check the issuer, the expiry date and the ID of your certificate, "
                   "and that your gateway trusts our CA."]
            if not any("pre-shared" in c for c in d.candidates):
                return out
        else:
            out = []
        return ["Enter the shared secret again. Let us agree on it by phone, not by e-mail."] + out + [
            "Check which IKE ID your gateway expects from ours, and which one it sends."]
    if key in ("noproposalchosen", "invalidkeyexchangepayload"):
        phase = f.phase or (2 if d.stage == CHILD else 1)
        return [f"Send us your phase {phase} settings for this tunnel (encryption, integrity, "
                f"{'PFS' if phase == 2 else 'Diffie-Hellman'} group), so that we can compare them with ours."]
    if "does not answer" in d.cause or "UDP 4500" in d.cause:
        return ["Check that your gateway is up, and that it has a tunnel configured for the address of our gateway.",
                "Allow UDP 500 and 4500 between the gateways, both ways.",
                "Look in the IKE log of your gateway at the time above."]
    return ["Look in the IKE log of your gateway at the time above, and send us what it says."]


def remote_message(d: Diagnosis) -> str:
    """The message, or "" if there is nothing to tell: the tunnel is up."""
    f = d.facts
    if d.status == UP and not f.failed and not f.one_way:
        return ""
    ours = f"{f.gateway} ({f.address})" if f.gateway and f.address else f.gateway or f.address or "?"
    state = ("The VPN tunnel between our gateways is up, but there is a problem with it." if d.status == UP
             else "There may be a problem with the VPN tunnel between our gateways." if d.status == UNKNOWN
             else "The VPN tunnel between our gateways does not work.")
    problem = _turn(d.cause)
    if not f.failed and not f.one_way:
        problem = "not known" + (
            f"; our gateway logged at {f.unknown}" if f.unknown
            else f"; the last failure that our gateway recorded was at {f.earlier}" if f.earlier
            else "" if f.gaps else "; our gateway recorded no failed negotiation in the last hour")
    rows = [("Our gateway:", ours), ("Your gateway:", f.peer_ip),
            ("Time:", f"{f.time:%Y-%m-%d %H:%M:%S} ({f.time:%Z})"), ("Problem:", problem)]
    if f.notify and not f.versions:
        rows.append(("Error:", f'"{f.notify}", sent by {"your" if f.by_peer else "our"} gateway'))
    if f.versions:
        rows += [("We use:", f.versions[1]), ("You use:", f.versions[0])]
    if f.phase and (f.ours or f.theirs):
        rows += [("We offer:", f"{f.ours} (phase {f.phase})" if f.ours else "not recorded"),
                 ("You offer:", f"{f.theirs} (phase {f.phase})" if f.theirs else _NOT_KNOWN)]
    rows += [("Difference:", f"{name}: {a} on our side, {b} on yours") for name, a, b in f.differs]
    if f.our_subnets:
        rows.append(("We asked for:" if f.asked else "Our policy has:",
                     "{} on our side, {} on yours".format(*f.our_subnets)))
        rows.append(("You asked for:", "{} on our side, {} on yours".format(*f.their_subnets)
                     if f.their_subnets else _NOT_KNOWN))
    out = [f"Subject: VPN tunnel between {f.address or f.gateway or 'our gateway'} and {f.peer_ip}", "",
           state, ""]
    out += [f"  {label:<16}{value}" for label, value in rows]
    if d.candidates and not f.differs:
        out += ["", "Possible causes:"] + [f"  - {_turn(c)}" for c in d.candidates if "IKE debug" not in c]
    out += ["", "Please:"] + [f"  - {r}" for r in _requests(d)]
    if f.differs or f.versions or f.our_subnets and f.failed:
        out += ["", "If you want to keep your setting, tell us, and we change ours to match."]
    return "\n".join(out)
