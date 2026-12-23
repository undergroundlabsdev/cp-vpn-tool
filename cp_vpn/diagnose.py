# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Explain why a peer's tunnel is failing: the stage, the likely cause, the
evidence and the fix.

A failure counts until a later success replaces it: for the IKE SA as a whole,
and for each subnet pair separately. The newest failure left is explained.
Evidence that fits more than one cause is reported with every candidate rather
than a guess.

Exchanges come from the IKE trace and, as some daemons write no trace even when
told to (seen on R82.20), also from the daemon log. The names and wording the
rules look for were seen on R82.20 (tests/fixtures/diag), unless marked."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Tuple

from . import parse
from .collect import MTU_FULL, own_addresses, split_sections
from .model import UNKNOWN, UP, Peer, Snapshot, build, missing_data
from .trace import Exchange, Message, Node, Payload, parse_trace

INIT, AUTH, CHILD = "IKE_SA_INIT", "IKE_AUTH", "CHILD_SA"
REKEY, DPD = "IKE_SA rekey", "DPD (keepalive)"
NO_REPLY = "IKE (no reply from peer)"  # not known to which message
RECENT = timedelta(hours=1)  # older failures may have nothing to do with now
RESENDS = 3                  # a first send is normal; this many is no answer
# Seconds after the first send at which R82.20 sends an unanswered message. It
# gives the attempt up after 50, but goes on sending until it has sent 12 times.
SEND_TIMES = (0, 1, 3, 5, 7, 11, 17, 25, 36, 52, 75, 107)
GIVE_UP = timedelta(seconds=50)
SLACK = timedelta(seconds=5)
MAX_LISTED = 5               # further refused subnet pairs to list
ONE_WAY_BYTES = 250          # three pings; less without a reply may be chance


@dataclass
class Facts:
    """What the evidence is made of, for message.py. "ours" is this gateway's side."""
    gateway: str = ""
    address: str = ""   # this gateway's main address
    peer_ip: str = ""
    time: datetime | None = None  # of the failure, or of the capture; with its zone
    failed: bool = False          # a failed negotiation was found
    notify: str = ""    # the error's name, and whether the peer sent it
    by_peer: bool = False
    phase: int = 0
    ours: str = ""      # offers
    theirs: str = ""
    differs: list[tuple[str, str, str]] = field(default_factory=list)  # what, ours, theirs
    our_subnets: tuple[str, str] | None = None    # (behind us, behind the peer) as each side asked
    their_subnets: tuple[str, str] | None = None
    asked: bool = False  # our_subnets was asked for; else it is from the policy
    versions: list[str] = field(default_factory=list)  # the peer's, ours
    one_way: bool = False
    idle: bool = False  # not up, and nothing hints at a failure
    log: str = ""        # its own log: "read", "other" (has nothing about IKE), or "" (there is none)
    gaps: list[str] = field(default_factory=list)  # why the evidence may not be complete
    unknown: str = ""    # a failure that was logged in words not known here
    earlier: str = ""    # a failure that may have nothing to do with now


@dataclass
class Diagnosis:
    peer: str
    status: str
    stage: str = ""
    cause: str = ""
    evidence: list[str] = field(default_factory=list)
    fix: str = ""
    candidates: list[str] = field(default_factory=list)
    facts: Facts = field(default_factory=Facts, repr=False)


@dataclass
class _Rule:
    stage: str
    notify: str
    cause: str
    fix: str
    candidates: tuple[str, ...] = ()


# Notify names are compared with case, spaces and underscores removed. First
# match wins. {sender} is the side that sent the error, {other} the other one.
_RULES = [
    _Rule(INIT, "unsupportedikeversion", "IKE version mismatch",  # see _version_error()
          "use the same IKE version on both sides"),
    _Rule(INIT, "noproposalchosen", "IKE (phase 1) proposal rejected",
          "compare the IKE settings on both sides, and check that {sender} has a "
          "connection defined for the address of {other}",
          ("encryption, integrity or Diffie-Hellman group differs",
           "{sender} has no connection configured for {other}",
           "{sender} only allows the other IKE version")),
    _Rule(INIT, "invalidkeyexchangepayload", "IKE (phase 1) Diffie-Hellman group mismatch",
          "set the same phase 1 Diffie-Hellman group on both sides"),
    _Rule(INIT, "invalidmajorversion", "IKE version mismatch",  # name not seen yet
          "use the same IKE version (IKEv1 or IKEv2) on both sides"),
    _Rule(AUTH, "authenticationfailed", "authentication rejected",
          "re-enter the shared secret on both sides, then compare the IKE IDs",
          ("the pre-shared key differs",
           "the IKE ID sent is not the one the other side expects")),
    _Rule(REKEY, "noproposalchosen", "IKE (phase 1) proposal rejected when rekeying",  # not seen yet
          "use the same phase 1 encryption, integrity and Diffie-Hellman group on both sides"),
    _Rule(REKEY, "invalidkeyexchangepayload",  # not seen yet
          "IKE (phase 1) Diffie-Hellman group mismatch when rekeying",
          "set the same phase 1 Diffie-Hellman group on both sides"),
    _Rule(CHILD, "trafficselectorsunacceptable", "encryption domains (subnets) do not match",
          "make each side's local subnets equal the other side's remote subnets"),
    _Rule(CHILD, "invalidkeyexchangepayload", "PFS (phase 2) Diffie-Hellman group mismatch",
          "set the same PFS group on both sides"),
    _Rule(CHILD, "noproposalchosen", "IPsec (phase 2) proposal rejected",
          "use the same phase 2 encryption, integrity and PFS settings on both sides",
          ("ESP encryption or integrity differs",
           "PFS is on for one side only, or uses a different group")),
]
# Other notifies. They tell what a side supports and are no reason for a failure.
_INFORMATIONAL = {
    "natdetectionsourceip", "natdetectiondestinationip", "unknowntype", "redirectsupported",
    "intermediateexchangesupported", "childlessikev2supported", "initialcontact",
    "multipleauthenticationsrfc4739supported", "eaponlyauthentication", "quickcrashdetectiontoken",
    "messageidsyncrfc6311issupported", "esptfcflowconfidentialitypaddingnotsupported",
    "nonfirstfragmentsalso", "rekeysa", "additionalkeyexchange",
}
_WAIT = ("; wait about a minute before testing again, as the gateway does not retry "
         "sooner after a failure")
_REFUSED_IKE = next(r for r in _RULES if (r.stage, r.notify) == (INIT, "noproposalchosen"))
_CERT_CANDIDATES = [
    "the certificate is not signed by a CA the other side trusts",
    "the certificate has expired or been revoked",
    "the IKE ID does not match the certificate",
]


class Capture:
    """A capture, decoded once for any number of peers."""

    def __init__(self, raw: str):
        self.sec = split_sections(raw)
        self.snap = build(raw)
        self.log = self.sec.get("ikedlog", "")
        exchanges = [e for name in ("ikev2trace", "ikev1trace")
                     for e in parse_trace(self.sec.get(name, ""))]
        exchanges += _untraced(exchanges, _logged(self.log, self.snap.now))
        self.unknown: list[_Unknown] = []
        self.exchanges = exchanges + _unseen(exchanges, _reported(self.sec.get("fwlog", ""), self.unknown))
        self.missing = missing_data(raw).replace("it", "the gateway", 1)
        names = _logged_names(self.log)
        names.update((e.peer_ip, e.peer_name) for e in self.exchanges if e.peer_ip and e.peer_name)
        for p in self.snap.peers:  # the gateway does not name a peer that has no SAs; these may
            p.name = p.name or names.get(p.ip, "")

    def diagnose(self, peer: str, up: float | None = None) -> Diagnosis:
        """Diagnose one peer, given by name or IP. LookupError if it is unknown.
        up: when it was last seen up, by the gateway's clock; older failures did not end that."""
        p = _find_peer(self.snap, peer)
        d = _diagnose(self, p, datetime.fromtimestamp(up, self.snap.now.tzinfo).replace(tzinfo=None) if up else None)
        d.facts.gateway, d.facts.address = self.snap.gateway, self.snap.address
        d.facts.peer_ip = p.ip
        d.facts.time = (d.facts.time or self.snap.now).replace(tzinfo=self.snap.now.tzinfo)
        if "mtu" in self.sec:
            _packet_size(d, self.sec["mtu"], p)
        return d

    def not_up(self) -> list[Peer]:
        return [p for p in self.snap.peers if p.configured and p.status != UP]


def diagnose(raw: str, peer: str) -> Diagnosis:
    """Diagnose one peer, given by name or IP. LookupError if it is unknown."""
    return Capture(raw).diagnose(peer)


def _diagnose(c: Capture, p: Peer, up: datetime | None = None) -> Diagnosis:
    d = Diagnosis(peer=f"{p.name} ({p.ip})" if p.name else p.ip, status=p.status)
    d.facts.log, d.facts.gaps = _log_state(c.sec.get("fwlog", ""), p.ip)
    if c.missing:
        d.facts.gaps.insert(0, c.missing)
        d.status = p.status if p.status == UP else UNKNOWN
    gaps = [f"{gap}, so a failure in it would not be seen" if "log" in gap else gap for gap in d.facts.gaps]
    d = _find_cause(d, c, p, up)
    d.evidence += [f"{_cidrs(_tunnel_pair(t))}: {t.note}" for t in p.tunnels if t.note][:MAX_LISTED]
    d.evidence += gaps
    if d.facts.idle and "fwlog" in c.sec and not gaps:
        d.evidence += {"": ["this gateway has no log records of its own to check"],
                       "other": ["the gateway's own log has nothing about IKE; it may go to another server"]
                       }.get(d.facts.log, [])
    return d


def _find_cause(d: Diagnosis, c: Capture, p: Peer, up: datetime | None = None) -> Diagnosis:
    sec, snap, log, exchanges = c.sec, c.snap, c.log, c.exchanges
    now = snap.now.replace(tzinfo=None)

    seen = [e for e in exchanges if e.peer_ip == p.ip and e.time]
    # An exchange only gets into the trace when it ends, so one that is still
    # being resent may be known from the log alone.
    series = _sends(log, p.ip, snap.now)
    seen += [_unknown_request(s, seen) for s in series
             if s.unanswered(now) and not any(_sent_by(e, s) for e in seen)]
    seen.sort(key=_when)
    tries = [e for e in seen if _stage(e) not in ("", DPD)]
    live = [t for t in p.tunnels if t.state.lower() == "connected" and not t.note]
    failures = _open_failures(seen, live)
    unknown = [u for u in c.unknown if u.concerns(p.ip) and not any(
        _worked(e) and u.time and _when(e) > u.time for e in seen)
        and not any(u.time and _created(t) > u.time for t in live)]
    for u in unknown[-MAX_LISTED:]:
        d.evidence.append(f'the gateway logged at {u.text}')
        d.facts.unknown = u.text
    old = [f for f in failures if now - _when(f) > RECENT or up and _when(f) < up]
    failures = failures[len(old):]
    # A success that does not say for which subnets may have put this right, or not.
    vague = [f for f in failures if _failed_at(f) == CHILD and all(_pair(f)) and any(
        _worked(e) and _when(e) > _when(f) and not all(_pair(e, agreed=True)) for e in seen)]
    failures = [f for f in failures if f not in vague]
    settled = [f for f in failures if _settled(f, seen, live)]
    failures = [f for f in failures if f not in settled]
    newest = failures[-1] if failures else None
    if newest and p.status == UP and _failed_at(newest) == NO_REPLY and not any(
            s.ongoing(now) for s in series if _sent_by(newest, s)):
        newest = None  # with a tunnel up, this may have been a short outage
    refusal = newest and _refusal(newest)
    if refusal and refusal[0] is _REFUSED_IKE:
        # A refused proposal can have many reasons, a wrong version is one.
        newest = next((f for f in reversed(failures) if _versions(f)), newest)

    if newest:
        _explain(d, newest, tries, snap, p, series)
        if _failed_at(newest) == CHILD:
            also = [f"also failed, {_when(e):%H:%M:%S}: {_asked(e) or e.type}" for e in reversed(failures)
                    if e is not newest and _failed_at(e) == CHILD
                    and not (_asked(e) and _asked(e) in d.evidence)]
            d.evidence += also[:MAX_LISTED]
            if len(also) > MAX_LISTED:
                d.evidence.append(f"and {len(also) - MAX_LISTED} more")
        return _working_tunnels(d, live, newest)

    if old or vague:
        last_bad = max(old + vague, key=_when)
        cause = _explain(Diagnosis("", ""), last_bad, tries, snap, p, series).cause
        day = f"{_when(last_bad):%Y-%m-%d} " if _when(last_bad).date() != now.date() else ""
        d.facts.earlier = (f"{day}{_when(last_bad):%H:%M:%S}"
                           + (", before the tunnel was last seen up" if up and _when(last_bad) < up else "")
                           + f": {cause[len('unclear: '):] if cause.startswith('unclear: ') else cause}"
                           + ("; a later negotiation succeeded" if last_bad in vague else ""))
        d.evidence.append(f"last recorded failure is old: {_when(last_bad):%Y-%m-%d %H:%M:%S}, {cause}"
                          if last_bad in old else f"earlier, {d.facts.earlier}")
    if p.status == UP and p.tunnels and all(t.note for t in p.tunnels):
        d.cause = "the tunnel is listed as up, but it has no inbound SA, so nothing gets through from the peer"
        d.fix = ("send traffic through the tunnel from either side, so that it is negotiated again; "
                 "a reset does not remove what is left of it")
        return d
    if p.status == UP:
        d.evidence += [f"but earlier, {s.last:%H:%M:%S}: {s.text(now)}" for s in series[-1:]
                       if s.unanswered(now) and failures]
        _traffic(d, p, sec, snap)
        d.evidence += [f"earlier, {_when(f):%H:%M:%S}, {_asked(f)}: refused, and not asked for since"
                       for f in settled[-1:]]
        return d

    last = tries[-1] if tries else None
    d.cause = "unclear: no recent failed negotiation was recorded"
    if d.facts.unknown:
        d.cause = "unclear: the negotiation failed for a reason not recognised"
    elif d.facts.gaps:
        d.cause = f"unclear: {d.facts.gaps[0]}"
    d.facts.idle = True
    if series and series[-1].count >= RESENDS and not (last and _when(last) > series[-1].start + SLACK):
        s = series[-1]
        d.evidence.append(f"{s.text(now)}, then stopped, {s.last:%H:%M:%S}: a reply may have come")
        d.facts.idle = False
    if last and (not old or _when(last) > _when(old[-1])):
        done = "last negotiation succeeded"
        if _stage(last) == INIT:
            done = "IKE_SA_INIT was answered, but no outcome of IKE_AUTH was recorded"
            d.facts.idle = False
            d.facts.gaps.append(f"the outcome of the last attempt, at {_when(last):%H:%M:%S}, is not in its logs")
        d.evidence.append(f"{done}, {_when(last):%Y-%m-%d %H:%M:%S}")
    elif not d.evidence:
        d.evidence.append("the IKE trace for this peer has no negotiation" if seen
                          else "no IKE trace or logged negotiation for this peer")
    d.candidates = ["no traffic has needed the tunnel, so it was never brought up",
                    "IKE debug was off when the negotiation failed"]
    d.fix = ("run again with --debug 90 and send traffic to the peer all that time: after a "
             "failure the gateway does not try again for about a minute")
    return d


def in_short(d: Diagnosis) -> str:
    """What --why adds to an alert: one sentence, without the full stop."""
    if d.status == UP:
        return "The tunnel was up again when cp-vpn looked for the cause"
    if not d.facts.failed and d.facts.unknown:
        return f"The cause is not known; the gateway logged at {d.facts.unknown}"
    if not d.facts.failed and d.facts.gaps:
        return f"The cause is not known, as {d.facts.gaps[0]}"
    if not d.facts.failed and d.facts.earlier:
        return f"No recent failure was found; the last one was at {d.facts.earlier}"
    if d.facts.idle and d.facts.log == "read":
        return "No failure was found, so the tunnel is probably just idle"
    if d.facts.idle and d.facts.log == "other":
        return "No failure was found, but the gateway's own log has nothing about IKE"
    if d.facts.idle:
        return "No failure was found, but this gateway has no log records of its own to check"
    if not d.facts.failed:
        return "No clear cause was found; cp-vpn diagnose shows what was seen"
    if d.cause.startswith("unclear: "):
        cause = d.cause[len("unclear: "):]
        return cause[0].upper() + cause[1:]
    # "Group 19 here" says enough when the cause has named the setting.
    differs = ", ".join(f"{'' if what.lower() in d.cause.lower() else what + ' '}{ours} here, "
                        f"{theirs} on the peer" for what, ours, theirs in d.facts.differs)
    more = differs or d.facts.ours and f"offered here: {d.facts.ours}" or "; ".join(d.candidates[:2])
    return f"Likely cause: {d.cause}" + (f" ({more})" if more else "")


# ---------------------------------------------------------------- evidence

def _find_peer(snap: Snapshot, want: str) -> Peer:
    try:
        want = str(ipaddress.ip_address(want))
    except ValueError:
        pass
    found = [p for p in snap.peers if want == p.ip or want.lower() == p.name.lower()]
    if len(found) == 1:
        return found[0]
    known = ", ".join(f"{p.name} ({p.ip})" if p.name else p.ip for p in snap.peers)
    why = "matches more than one peer" if found else "is not a peer of this gateway"
    raise LookupError(f"{want!r} {why}; known peers: {known or 'none'}")


def _key(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _stage(e: Exchange) -> str:
    """Negotiation stage; "" for housekeeping; the type itself if not known."""
    t = e.type.lower()
    if "child" in t:
        # Rekeying the IKE SA itself carries no subnets (RFC 7296 1.3.2).
        asked = {p.type for m in e.messages if not m.response for p in m.payloads}
        return REKEY if "SecurityAssociation" in asked and "TSi" not in asked else CHILD
    if t == "follow up":  # extra key exchanges of a Create Child SA (RFC 9370)
        return CHILD
    if "auth" in t:
        return AUTH
    if t in ("initial", "intermediate"):
        return INIT
    if t == "dpd":
        return DPD
    if t == "informational":
        return AUTH if _late_auth_error(e) else ""
    return e.type


def _late_auth_error(e: Exchange) -> Message | None:
    """A bad IKE_AUTH reply is reported in a request of its own (RFC 7296 2.21.2)."""
    if e.type.lower() != "informational":
        return None
    return next((m for m in e.messages
                 if "authenticationfailed" in map(_key, _errors(m))), None)


def _when(e: Exchange) -> datetime:
    return max((m.time for m in e.messages if m.time), default=e.time)


def _from_peer(e: Exchange, m: Message) -> bool:
    return m.response == (e.direction.lower() == "outbound")


def _reply(e: Exchange) -> Message | None:
    """The answer that settled the exchange, if there was one."""
    reply = next((m for m in reversed(e.messages) if m.response), None)
    # These two only ask for another try (RFC 7296 1.2, 2.6). If a request
    # follows, that one was never answered.
    if (reply and not e.messages[-1].response
            and {"invalidkeyexchangepayload", "cookie"} & set(map(_key, _errors(reply)))):
        return None
    return reply


def _notifies(m: Message | None) -> list[str]:
    return [p.get("Type") for p in (m.payloads if m else [])
            if p.type.lower().startswith("notif") and p.get("Type")]


def _errors(m: Message | None) -> list[str]:
    return [n for n in _notifies(m) if _key(n) not in _INFORMATIONAL]


def _refusal(e: Exchange) -> tuple[_Rule, str] | None:
    """The rule for the error that ended this exchange, and the error's name."""
    stage = _stage(e)
    errors = _errors(_late_auth_error(e) or _reply(e))
    for r in _RULES:
        # IKE_AUTH also sets up the first tunnel, so tunnel errors appear there.
        # That tunnel has no key exchange of its own.
        if r.stage == stage or (stage == AUTH and r.stage == CHILD
                                and r.notify != "invalidkeyexchangepayload"):
            hit = next((n for n in errors if _key(n) == r.notify), None)
            if hit:
                return r, hit
    return None


def _unanswered(e: Exchange) -> bool:
    if e.direction.lower() != "outbound" or _reply(e):
        return False
    # The trace shows every message. The log only has the state it ended in.
    return not _from_log(e) or e.final_state == "waiting for arriving message"


def _failed_at(e: Exchange) -> str:
    """The stage that failed, or "" if the exchange did its job."""
    stage = _stage(e)
    unanswered = _unanswered(e)
    if stage == DPD:
        return DPD if unanswered else ""
    # The IKE SA can succeed while the tunnel inside the same exchange is
    # refused, so an error counts whatever the status says. The log even calls
    # that "semi success".
    refusal = _refusal(e)
    if refusal:
        return refusal[0].stage
    worked = "success" in e.final_status.lower() and "semi" not in e.final_status.lower()
    return stage if unanswered or not worked else ""


def _worked(e: Exchange) -> bool:
    """Whether the exchange set up a tunnel, or an IKE SA with its first tunnel."""
    return _stage(e) in (AUTH, CHILD) and not _failed_at(e)


def _open_failures(seen: list[Exchange], live: list[parse.Tunnel]) -> list[Exchange]:
    """Failures that nothing later has put right, oldest first."""
    heard = max((m.time for e in seen for m in e.messages if m.time and _from_peer(e, m)),
                default=datetime.min)
    failed: list[Exchange] = []
    for e in seen:
        at, stage = _failed_at(e), _stage(e)
        if not stage or stage == DPD and not at:
            continue
        if at == CHILD:  # only the newest failure of each subnet pair
            failed = [f for f in failed if _failed_at(f) != CHILD or not _same_pair(f, _pair(e))]
        if at != stage:  # also true if IKE_AUTH worked but its tunnel did not
            failed = [f for f in failed if not _replaces(e, f)]
        if at:
            failed.append(e)

    def over(f: Exchange) -> bool:
        if _failed_at(f) == DPD and heard > _when(f):
            return True  # any message shows that the peer is alive
        if _failed_at(f) == NO_REPLY and heard > f.time + GIVE_UP:
            return True  # and that whatever was not answered is in the past
        # The attempt that worked is not in the trace if debug was off by then.
        return any(_created(t) >= _when(f) and
                   (_failed_at(f) != CHILD or _same_pair(f, _tunnel_pair(t))) for t in live)

    return [f for f in failed if not over(f)]


def _replaces(ok: Exchange, bad: Exchange) -> bool:
    """Whether the success of `ok` makes the earlier failure `bad` history."""
    at, stage = _failed_at(bad), _stage(ok)
    if at == CHILD:
        return stage in (AUTH, CHILD) and not _failed_at(ok) and _same_pair(bad, _pair(ok, agreed=True))
    if at == REKEY:
        return stage in (AUTH, REKEY)
    # An answered IKE_SA_INIT says nothing about an IKE_AUTH that failed.
    return stage == at or at == NO_REPLY or stage in (AUTH, CHILD, REKEY)


def _settled(bad: Exchange, seen: list[Exchange], live: list[parse.Tunnel]) -> bool:
    """Whether a refused subnet pair was one half of a mismatch that is fixed.

    With different subnets on the two sides, each side refuses what the other
    asks for. Once the side that was wrong is corrected, nobody asks for its old
    pair again, so no success can replace that failure. The other side's pair
    tells: it was refused too, and has worked since."""
    def refused(e: Exchange) -> bool:
        refusal = _refusal(e)
        return bool(refusal and refusal[0].notify == "trafficselectorsunacceptable" and all(_pair(e)))

    if not refused(bad):
        return False
    for other in seen:
        if other.direction == bad.direction or not refused(other):
            continue
        since = max(_when(bad), _when(other))
        if any(_created(t) > since and _same_pair(other, _tunnel_pair(t)) for t in live) or any(
                _when(e) > since and _replaces(e, other) for e in seen):
            return True
    return False


Pair = Tuple[List[tuple], List[tuple]]  # local and remote (first, last) addresses


def _ranges(texts: list[str]) -> list[tuple]:
    out = []
    for text in texts:
        try:
            if "-" in text:  # "10.1.1.0 - 10.1.1.255"; a single address has no "-"
                first, last = (ipaddress.ip_address(a.strip()) for a in text.split("-"))
            else:
                net = ipaddress.ip_network(text.strip(), strict=False)
                first, last = net[0], net[-1]
        except ValueError:
            continue
        out.append((first, last))
    return out


def _pair(e: Exchange, agreed: bool = False) -> Pair:
    """Subnets asked for, or agreed on in the reply, seen from this gateway."""
    i, r = (_ranges(agreed and _ts(e, kind, reply=True) or _ts(e, kind))
            for kind in ("TSi", "TSr"))
    return (i, r) if e.direction.lower() == "outbound" else (r, i)


def _tunnel_pair(t: parse.Tunnel) -> Pair:
    return _ranges(t.local_ts), _ranges(t.remote_ts)


def _same_pair(bad: Exchange, ok: Pair) -> bool:
    """Overlap is enough: the two sides may ask for the same subnets with
    different masks, and a request can name the single hosts that caused it."""
    want = _pair(bad)
    if not all(want):
        return True  # subnets unknown: let the newest attempt decide
    return all(any(a[0].version == b[0].version and a[0] <= b[1] and b[0] <= a[1]
                   for a in mine for b in theirs)
               for mine, theirs in zip(want, ok))


def _created(t: parse.Tunnel) -> datetime:
    return t.created.replace(tzinfo=None) if t.created else datetime.min


def _cidrs(pair: Pair) -> str:
    """'10.1.1.0/24 <-> 10.2.1.0/24': this gateway's side first."""
    sides = []
    for ranges in pair:
        # A request also names the hosts that caused it; their subnet says more.
        wide = [a for a in dict.fromkeys(ranges)
                if not any(b != a and b[0].version == a[0].version and b[0] <= a[0] and a[1] <= b[1]
                           for b in ranges)]
        sides.append(", ".join(str(n) for a in wide for n in ipaddress.summarize_address_range(*a)))
    return " <-> ".join(sides)


def _sides(e: Exchange) -> tuple[str, str]:
    """The subnets asked for: behind this gateway, behind the peer."""
    here, there = _cidrs(_pair(e)).split(" <-> ")
    return here, there


def _asked(e: Exchange) -> str:
    if not all(_pair(e)):
        return ""
    who = "we" if e.direction.lower() == "outbound" else "the peer"
    return f"{who} asked for {_cidrs(_pair(e))}"


# ---------------------------------------------------------------- resends

@dataclass
class _Series:
    """One message and its resends."""
    start: datetime
    last: datetime
    count: int
    of: int
    proto: str  # "UDP" is port 500, "NAT-T" port 4500
    size: int

    def ongoing(self, now: datetime) -> bool:
        """Whether the next send was not due yet when this was collected."""
        if self.count >= self.of:
            return False
        gap = (SEND_TIMES[self.count] - SEND_TIMES[self.count - 1] if self.of == len(SEND_TIMES)
               else max(SEND_TIMES))
        return now - self.last <= timedelta(seconds=gap) + SLACK

    def unanswered(self, now: datetime) -> bool:
        """The log does not show replies. But without one, the gateway keeps
        sending until the attempts run out: stopping early means one came."""
        return self.count >= RESENDS and (self.count >= self.of or self.ongoing(now))

    def text(self, now: datetime) -> str:
        return (f"sent {self.count} of {self.of} times over {self.proto}"
                + (", no reply" if self.unanswered(now) else ""))


_XMIT_RE = re.compile(r"\[\s*(\d+) (\w{3})\s+(\d+:\d\d:\d\d)\].*Xmit: Sent (\d+) bytes using (\S+)"
                      r".* to (\S+) \((\d+)/(\d+)\)")


def _sends(log: str, ip: str, now: datetime) -> list[_Series]:
    """Every message sent to `ip`, by the time it was first sent."""
    sends = []
    for line in log.splitlines():
        m = _XMIT_RE.search(line)
        if not m or m.group(6) != ip:
            continue
        day, month, clock, size, proto, _ip, n, of = m.groups()
        t = parse._tlist_time(f"{month} {day} {clock}", now)
        if t and int(n):
            sends.append((t.replace(tzinfo=None), int(n), int(of), proto, int(size)))
    sends.sort(key=lambda s: s[0])  # the lines may come from several files

    out: list[_Series] = []
    current: dict[tuple, _Series] = {}
    for t, n, of, proto, size in sends:
        s = current.get((proto, size, of))
        if s and n > s.count:
            s.last, s.count = t, n
            continue
        # The first sends may be missing from the log: a resend that comes long
        # after the attempt was given up must not look like a new attempt.
        early = SEND_TIMES[n - 1] if of == len(SEND_TIMES) and n <= of else 0
        s = current[proto, size, of] = _Series(t - timedelta(seconds=early), t, n, of, proto, size)
        out.append(s)
    return sorted(out, key=lambda s: s.start)


def _sent_by(e: Exchange, s: _Series) -> bool:
    """Whether the series is the request of this exchange, unanswered."""
    return (e.direction.lower() == "outbound" and _reply(e) is None
            and any(m.time and abs(m.time - s.start) <= SLACK for m in e.messages))


def _unknown_request(s: _Series, seen: list[Exchange]) -> Exchange:
    after_init = any(_stage(e) == INIT and not _failed_at(e) and e.direction.lower() == "outbound"
                     and abs(_when(e) - s.start) <= SLACK for e in seen)
    return Exchange(direction="Outbound", type="Authentication" if after_init else NO_REPLY,
                    time=s.start, messages=[Message(time=s.start)], attrs={"source": "resend"})


# ---------------------------------------------------------------- daemon log

# "[iked1 147822 4064277824]@gw[20 Dec  6:04:20][ikev2] text": process, pid, thread
_LOG_RE = re.compile(r"\[(\w+ \d+ \d+)\]@[^\[]*\[\s*(\d+) (\w{3})\s+(\d+:\d\d:\d\d)\](?:\[\w+\])?\s*(.*)")
_NAME_RE = re.compile(r": received ipaddr (\S+)\s+as key, found fwobj: (\S+)")
_LOG_PEER_RE = re.compile(r"::getIKEPeerObj: entering: ipaddr (\S+)")
# 'Initial for initiator', 'Auth for responder', 'Create child SA (I)'
_DONE_RE = re.compile(r"::exchangeCompleted: Exchange '(.+?)(?: for (initiator|responder)| \((I|R)\))?' "
                      r"\(id: (\d+)\) (?:completed successfully|has failed\. status=(.+?), state=(.+))")
_VERSION_RE = re.compile(r"Received a packet of an unsupported ike version for peer (\S+) "
                         r"\(packet version: (\w+), configured version: (\w+)\)")
_NOTE_RE = re.compile(r"(Received|Sending) notification (?:from|to) peer: (.+?)\.*$")
# The daemon turns to other work: what was logged before is about something else.
_NEW_WORK = (">>> PROCESS INCOMING MESSAGE", "HandleIncomingUDPPacket: handled",
             "IKEv2_Sched_Activate: Activating exchange",
             "fwisakmpd_process_incoming_data: Received ")
# "EXCHANGE: 97982" when one is created or ends, "EXCHANGE: 'Auth for initiator'
# (97982)" while the daemon is working on it.
_EXCHANGE_RE = re.compile(r">>> EXCHANGE: (?:(\d+)|'.*' \((\d+)\))")
_PAUSE = timedelta(seconds=2)  # and so it is after a pause, if such a line is missing


@dataclass
class _Work:
    """What one thread logged while handling one thing."""
    time: datetime
    exchange: str = ""  # id, if it was logged
    received: list[str] = field(default_factory=list)  # notifies
    messages: list[list[str]] = field(default_factory=list)  # for the user's log
    peers: set[str] = field(default_factory=set)


def _logged_names(log: str) -> dict[str, str]:
    return dict(_NAME_RE.findall(log))


def _logged(log: str, now: datetime) -> list[Exchange]:
    """Exchanges whose outcome is in the daemon log, in the form the trace has.

    The line with the outcome does not say which peer it was. Before it, the
    daemon writes a message for the user's log and looks up the peer that the
    message is about. All three come from one thread, with nothing else in
    between; an outcome without them cannot be tied to a peer and is left out.
    """
    out: list[Exchange] = []
    threads: dict[str, _Work] = {}
    open_text: list[str] | None = None  # takes the unprefixed lines that follow
    for line in log.split("\n"):
        m = _LOG_RE.match(line)
        if not m:
            if open_text is not None:
                open_text.append(line.strip())
            continue
        open_text = None
        thread, day, month, clock, text = m.groups()
        t = parse._tlist_time(f"{month} {day} {clock}", now)
        if not t:
            continue
        t = t.replace(tzinfo=None)
        work = threads.get(thread)
        at = _EXCHANGE_RE.search(text)
        if (not work or t - work.time > _PAUSE or any(w in text for w in _NEW_WORK)
                or at and (at.group(1) or work.exchange not in ("", at.group(2)))):
            work = threads[thread] = _Work(t)
        work.time = t

        version = None if at else _VERSION_RE.search(text)
        peer = _LOG_PEER_RE.search(text) if work.messages else None
        done = _DONE_RE.search(text)
        if at:
            work.exchange = at.group(1) or at.group(2)
        elif version:
            out.append(_version_error(t, *version.groups()))
        elif "::processNotification: " in text:
            work.received.append(text.split("::processNotification: ", 1)[1].strip())
        elif "::setLog: Setting log message" in text:
            open_text = []
            work.messages.append(open_text)
        elif peer:
            work.peers.add(peer.group(1))
        elif done:
            if len(work.peers) == 1 and work.exchange in ("", done.group(4)):
                out.append(_logged_exchange(work, *done.groups()))
            del threads[thread]
    return out


def _logged_exchange(work: _Work, kind: str, role: str | None, letter: str | None, id_: str,
                     status: str | None, state: str | None) -> Exchange:
    lines = [x for text in work.messages for x in text if x]
    notes = {"Received": list(work.received), "Sending": []}
    for x in lines:
        m = _NOTE_RE.match(x)
        if m:
            notes[m.group(1)].append(m.group(2))
    received, sent = ([Payload("Payload", children=[Node("Type", n)], type="Notify")
                       for n in dict.fromkeys(notes[k])] for k in ("Received", "Sending"))
    ours = (role or letter) in ("initiator", "I")
    state = (state or "").strip()
    # A request that timed out was sent when the waiting began.
    t = work.time - GIVE_UP if (status or "").startswith("timeout") else work.time
    if ours:
        request, reply = _logged_request(lines), received
        replied = bool(reply) or state == "received message"
    else:
        request, reply, replied = received, sent, bool(sent)
    # "MyAuthMethod: Pre-shared secret.."
    request += [Payload("Payload", children=[Node("Method", x.split(": ", 1)[1])], type="Auth")
                for x in lines if x.startswith("MyAuthMethod: ")]
    messages = [Message(time=t, payloads=request)]
    if replied:
        messages.append(Message(response=True, time=t, payloads=reply))
    e = Exchange(peer_ip=next(iter(work.peers)), type=kind, time=t, messages=messages,
                 direction="Outbound" if ours else "Inbound", final_state=state,
                 final_status=status or "success (final)", attrs={"serial": id_, "source": "log"})
    props = [] if ours else _logged_proposal(lines)[1]
    if props:
        e.fields.append(Node("ours", children=props))  # as opposed to the peer's, in the request
    said = [x for x in lines if not x.startswith(("..", "My", "Received notification"))]
    if said:
        e.fields.append(Node("log", said[-1]))
    return e


def _version_error(t: datetime, peer: str, packet: str, configured: str) -> Exchange:
    """The gateway ignores such packets: there is no exchange, and no trace."""
    note = Payload("Payload", children=[Node("Type", "Unsupported IKE version")], type="Notify")
    return Exchange(peer_ip=peer, direction="Inbound", type="Initial", time=t,
                    messages=[Message(time=t), Message(response=True, time=t, payloads=[note])],
                    final_status="failure", attrs={"serial": "", "source": "log"},
                    fields=[Node("versions", f"{packet} {configured}".replace("ikev", "IKEv"))])


def _versions(e: Exchange) -> list[str]:
    """The packet's IKE version and the one configured, if they differ."""
    return next((n.text.split() for n in e.fields if n.name == "versions"), [])


def _logged_proposal(lines: list[str]) -> tuple[str, list[Node]]:
    """"My Proposal List" or "My Auth Exchange Proposal": phase, proposals."""
    tags = {"ENC": "encr", "INTEG": "integ", "KE": "Key-Exchange"}
    phase, props = "", []
    for line in lines:
        head = re.match(r"My .*Proposal.*: \(Phase (\d)\)", line)
        m = re.match(r"(\w+): (.+?)\.?$", line)
        if head:
            phase = head.group(1)
        elif phase and line == "Proposal Methods:":
            props.append(Node("prop"))
        elif props and m and m.group(1) in tags:
            props[-1].children.append(Node(tags[m.group(1)], m.group(2)))
    return phase, props


def _logged_request(lines: list[str]) -> list[Payload]:
    """What our request must have had, from the message about its refusal."""
    phase, props = _logged_proposal(lines)
    payloads = [Payload("Payload", children=props, type="SecurityAssociation")] if props else []
    # "MyTSi: <10.1.1.0 - 10.1.1.255> MyTSr:  <10.2.1.0 - 10.2.1.255>.."
    ts = next(filter(None, (re.match(r"MyTSi:((?: *<[^>]*>)*) *MyTSr:((?: *<[^>]*>)*)", x)
                            for x in lines)), None)
    if ts or phase == "2":  # requests for a tunnel name subnets, see _stage()
        for kind, text in zip(("TSi", "TSr"), ts.groups() if ts else ("", "")):
            payloads.append(Payload("Payload", type=kind, children=[
                Node("TrafficSelector", children=[Node("range", r)]) for r in re.findall(r"<([^>]*)>", text)]))
    return payloads


# "23Dec2026 6:23:16 reject src: 192.0.2.1; dst: 192.0.2.2; ...": see cpvpn_fwlog in collect.py
_REPORT_RE = re.compile(r"(\d+[A-Z][a-z]{2}\d{4}) (\d+:\d\d:\d\d)(?: ([a-z]+))? src: (\S+); dst: (\S+);(.*)")
# In a record without an action, or that is no reject: words of a failure.
_FAILURE_RE = re.compile(r"fail|error|reject|refus|invalid|expired|unacceptable|mismatch|no proposal|could not|timeout",
                         re.I)
_REPORT_KINDS = {"Initial": "Initial", "Auth": "Auth", "Child SA": "Create child SA", "Informational": "Informational"}


def report_lines(text: str) -> list[str]:
    """The text of a log record, line by line as the daemon log has it."""
    lines = [x.strip() for x in re.split(r"\(\+\)(?:\^I)?|\n| (?=MyTSi:|Peer TSi:|MyMethods |MyAuthMethod:)", text)]
    out = []
    for x in filter(None, lines):
        m = re.match(r"MyMethods Phase(\d): (.+)", x)  # R81.20: "AES-256 + HMAC-SHA2-256, .., Group 19 (..)"
        if m:
            parts = m.group(2).split(", ")
            out += [f"My Proposal List: (Phase {m.group(1)})", "Proposal Methods:"]
            out += [f"{tag}: {v}" for tag, v in zip(("ENC", "INTEG"), parts[0].split(" + "))]
            out += [f"KE: {v}" for v in parts[1:] if v.startswith("Group")][:1]
        else:
            out.append(x)
    return out


@dataclass
class _Unknown:
    """A record about a failure that no rule is for."""
    time: datetime | None
    ips: set[str]
    text: str  # when and what

    def concerns(self, ip: str) -> bool:
        return ip in self.ips


def _log_state(text: str, ip: str) -> tuple[str, list[str]]:
    """What there is of the gateway's own log (see Facts.log), and what is missing for this peer."""
    lines = text.split("\n")
    if lines[0] in ("timed out", "failed"):
        return "", ["the gateway's log could not be read" + (" in time" if lines[0] == "timed out" else "")]
    gaps = []
    if "switched" in lines:
        gaps.append("the gateway's log was switched to a new file, and the older one was not found")
    if f"dropped: {ip}" in lines or "dropped: ?" in lines:
        gaps.append("the gateway's log has more about this peer than cp-vpn reads")
    if not re.search(r"^records: [1-9]", text, re.M):
        return "", gaps
    return "read" if any("; scheme:: IKE" in x for x in lines) else "other", gaps


def _reported(text: str, unknown: list[_Unknown] | None = None) -> list[Exchange]:
    """Exchanges that the Check Point log tells of, in the form the trace has: success,
    no answer, and errors that a rule is for. Other failures are added to `unknown`."""
    out = []

    def other(t: datetime | None, ips: set[str], clock: str, action: str | None, rest: str) -> None:
        said = re.search(r"IKE:: (.*?)(?:; CookieI: .*)?$", rest) or re.search(r"(encryption fail\w*:: [^;]+)", rest)
        lines = report_lines(said.group(1)) if said else []
        words = lines[0].rstrip(". ") if lines else ""
        words = re.sub(r"^(Initial|Auth|Child SA|Informational) exchange: ", "", words)
        if unknown is not None and (action in ("reject", "drop") or _FAILURE_RE.search(words)):
            unknown.append(_Unknown(t, ips, f'{clock}: "{words[:120] or "a failure of an unknown kind"}"'))

    for line in text.split("\n"):
        m = _REPORT_RE.match(line)
        if not m:
            continue
        day, clock, action, src, dst, rest = m.groups()
        f = re.search(r"peer gateway: ([0-9.]+)", rest)
        ips = {f.group(1)} if f else {src, dst}
        try:
            t = datetime.strptime(f"{day} {clock}", "%d%b%Y %H:%M:%S")
        except ValueError:
            other(None, ips, clock, action, rest)
            continue
        done = re.search(r"IKE:: Quick Mode completion", rest)  # IKEv1
        if not f:
            other(t, ips, clock, action, rest)
            continue
        peer = f.group(1)
        v = re.search(r"encryption failure:: Ike version: (ikev[12]) not supported for peer", rest)
        if v:
            out.append(_version_error(t, peer, v.group(1), "ikev1" if v.group(1) == "ikev2" else "ikev2"))
            continue
        if done:
            out.append(_logged_exchange(_Work(t, peers={peer}), "Create child SA",
                                        "responder" if src == peer else "initiator", None, "", None, None))
            continue
        told = re.search(r"IKE:: (Initial|Auth|Child SA|Informational) exchange: (.*?)(?:; CookieI: (\w*).*)?$", rest)
        if not told:
            other(t, ips, clock, action, rest)
            continue
        kind, lines = _REPORT_KINDS[told.group(1)], report_lines(told.group(2))
        note = _NOTE_RE.match(lines[0]) if lines else None
        status, state = "failure", "received message"
        if note and _key(note.group(2)) in {r.notify for r in _RULES}:
            pass
        elif lines and "timeout reached" in lines[0]:
            status, state = "timeout", "waiting for arriving message"
            if kind == "Informational":  # a keepalive or a Delete: the peer is silent either way
                kind = "DPD"
        elif lines and re.search(r"completed successfully|Created a child SA", lines[0], re.I):
            status = ""
        elif lines and lines[0].startswith("IKE SA installed"):
            kind, status = "Initial", ""  # R81.20 says so before the peer has accepted the key
        else:
            other(t, ips, clock, action, rest)
            continue
        work = _Work(t, messages=[lines], peers={peer})
        out.append(_logged_exchange(work, kind, "responder" if src == peer else "initiator", None,
                                    told.group(3) or "", status or None, state))
    return out


def _unseen(known: list[Exchange], reported: list[Exchange]) -> list[Exchange]:
    """Reported exchanges that neither the trace nor the daemon log has."""
    def same(a: Exchange, b: Exchange) -> bool:
        return (a.peer_ip == b.peer_ip and a.direction.lower() == b.direction.lower() and _stage(a) == _stage(b)
                # A refused group is followed by another try in the same exchange.
                and (bool(_failed_at(a)) == bool(_failed_at(b))
                     or _stage(b) == INIT and "invalidkeyexchangepayload" in map(_key, _errors(_reply(b))))
                and bool(a.time) and abs(_when(a) - _when(b)) <= (GIVE_UP if _unanswered(b) else SLACK))
    return [r for r in reported if not any(same(k, r) for k in known)]


def _from_log(e: Exchange) -> bool:
    return e.attrs.get("source") == "log"


def _untraced(traced: list[Exchange], logged: list[Exchange]) -> list[Exchange]:
    """Logged exchanges that the trace does not have. The log's id is the serial
    in the trace, but each daemon counts for itself, so peer and time must fit."""
    out = []
    for e in logged:
        twin = next((t for t in traced if t.attrs.get("serial") == e.attrs["serial"] and t.time
                     and t.peer_ip == e.peer_ip and abs(_when(t) - _when(e)) <= RECENT), None)
        if twin:
            twin.fields += e.fields
        else:
            out.append(e)
    return out


# ---------------------------------------------------------------- traffic

_STAT_RE = re.compile(r"(In|Out) Stat:\s*([\d.]+)\s*([KMGTP]?)B\b")


def _counters(tlist: str, ip: str) -> dict[tuple[str, str], dict[str, tuple[float, float]]]:
    """Bytes in and out, each with the size of its last digit, per subnet pair.

    These are per tunnel, unlike the packet counters of cpstat. They go on
    counting when a tunnel is replaced by a new one."""
    out: dict = {}
    for box in re.split(r"(?m)^(?=\| Peer:)", tlist):
        if not re.match(rf"\| Peer:\s*{re.escape(ip)}\s", box):
            continue
        found = (re.search(rf"\| (?:{'|'.join(re.escape(label) for label in labels)})\s*(\S+)", box)
                 for labels in (parse.LOCAL_TS, parse.REMOTE_TS))
        pair = tuple(m.group(1) if m else "" for m in found)
        stats = {}
        for way, number, unit in _STAT_RE.findall(box):
            factor = 1024 ** " KMGTP".index(unit or " ")
            stats[way] = (float(number) * factor, 0.01 * factor if unit else 1.0)
        # A pair listed twice, as during a rekey, cannot be told apart.
        out[pair] = {} if pair in out else stats
    return out


def _size(n: float) -> str:
    return f"{n / 1024:.1f} KB" if n >= 1024 else f"{n:.0f} bytes"


def _traffic(d: Diagnosis, p: Peer, sec: dict[str, str], snap: Snapshot) -> Diagnosis:
    """The tunnel is up and nothing failed. See if packets get through."""
    d.cause = "no problem found: the tunnel is up"
    d.fix = ("if small pings work but large transfers hang, test the packet size: run this again "
             "with --mtu and the address of a host behind the peer")
    before, after = (_counters(sec.get(name, ""), p.ip) for name in ("tlist_before", "tlist"))
    rose = {}
    for pair in before.keys() & after.keys():
        old, new = before[pair], after[pair]
        if len(old) == len(new) == 2 and all(new[way][0] >= old[way][0] for way in new):
            rose[pair] = {way: (new[way][0] - old[way][0], max(new[way][1], old[way][1])) for way in new}
    if not rose:
        d.cause += ", but whether traffic passes was not measured"
        return d

    try:
        start, _tz = parse.parse_clock(sec.get("clock_before", ""))
        period = f"{(snap.now - start).total_seconds():.0f} s"
    except ValueError:
        period = "the time measured"
    for pair, r in sorted(rose.items()):
        (came, step), (went, _) = r["In"], r["Out"]
        where = f"{pair[0]} <-> {pair[1]}"
        # Counters in GB do not show a few packets, so "none" needs enough
        # traffic the other way to have made a difference.
        if not came and went >= max(5 * step, ONE_WAY_BYTES):
            d.cause = ("the tunnel is up, but traffic may not get through: "
                       "packets go out and none come back")
            d.facts.one_way = True
            d.evidence.append(f"{where}: {_size(went)} out, nothing in, within {period}")
            d.candidates = [
                "ESP (IP protocol 50, or UDP 4500 with NAT on the path) is blocked between the gateways",
                "the peer is gone, and this gateway has not noticed yet",
                "the hosts behind the peer have no route back, or their firewall drops the packets",
                "the other side simply has nothing to send"]
            d.fix = ("ping a host behind the peer that is known to answer and run this again; if still "
                     "nothing comes back, check on the peer whether the encrypted packets arrive")
        elif came or went:
            d.evidence.append(f"{where}: {_size(went)} out, {_size(came)} in, within {period}")
        else:
            d.evidence.append(f"{where}: no traffic within {period}")
    if not any(r[way][0] for r in rose.values() for way in r):
        d.cause += ", but no traffic was seen, so it is not known whether traffic passes"
    elif not d.candidates and all(not r["In"][0] and r["Out"][0] < ONE_WAY_BYTES for r in rose.values()):
        d.cause += ", but too little traffic was seen to know whether it passes"
    return d


def mtu_source(raw: str) -> str:
    """An address of the gateway inside its encryption domain, to ping from: from its
    main address a ping may take another tunnel, or none. "" if there is none."""
    snap = build(raw)
    nets = [ipaddress.ip_network(c) for c in snap.local_domain if c != f"{snap.address}/32"]
    return next((ip for ip in own_addresses(split_sections(raw).get("addresses", ""))
                 if ip != snap.address and any(ipaddress.ip_address(ip) in n for n in nets)), "")


def _packet_size(d: Diagnosis, section: str, p: Peer) -> None:
    """Add the result of collect.mtu_script."""
    host, source = (next(iter(re.findall(rf"(?m)^{k}: (\S+)$", section)), "") for k in ("host", "source"))
    sizes = {int(n): result for n, result in re.findall(r"(?m)^size (\d+): (.+)$", section)}
    good = max((n for n, r in sizes.items() if r == "ok"), default=0)
    bad = min((n for n, r in sizes.items() if r != "ok"), default=0)
    what = f"packet size to {host}"
    healthy = d.status == UP and d.cause.startswith("no problem found")
    if not good:
        error = re.search(r"(?m)^error: (.+)$", section)
        why = error.group(1) if error else "it does not answer small pings"
        d.evidence.append(f"{what}: cannot tell, as {why}")
        return
    if not bad:
        d.evidence.append(f"{what}: {MTU_FULL} bytes, the largest size tested, get through unfragmented")
        d.fix = "" if healthy else d.fix
    elif bad - good > 1:
        d.evidence.append(f"{what}: the limit is between {good} and {bad - 1} bytes; the test ran out of time")
    elif sizes[bad] == "too big":
        d.evidence.append(f"{what}: up to {good} bytes get through; larger packets are reported as too "
                          "big, so senders can adapt")
        d.fix = "" if healthy else d.fix
    else:
        d.evidence.append(f"{what}: up to {good} bytes get through; larger packets get no reply and no error")
        if healthy:
            d.cause = (f"the tunnel is up, but packets larger than {good} bytes are lost without an error, "
                       "so large transfers may hang")
            d.fix = (f"limit the TCP segment size (MSS) through this tunnel to {good - 40}, or let ICMP "
                     "\"fragmentation needed\" through on the path")
    if not any(ipaddress.ip_address(host) in ipaddress.ip_network(c) for c in p.remote_domain):
        d.evidence.append(f"{host} is not in the subnets of this peer, so the pings may not have used this tunnel")
    d.evidence.append(f"this tests pings from {source or 'this gateway'} to {host} and back only; other "
                      "hosts may use another path")


# ---------------------------------------------------------------- verdicts

def _no_answer(d: Diagnosis, e: Exchange, tries: list[Exchange], series: list[_Series],
               now: datetime) -> Diagnosis:
    stage, sends = _stage(e), [s for s in series if _sent_by(e, s)]
    # IKE_SA_INIT always goes to port 500. With NAT on the path, all else goes to 4500.
    nat_t = any(s.proto == "NAT-T" for s in sends)
    greeted = [t for t in tries if _stage(t) == INIT and not _failed_at(t)
               and abs(_when(t) - _when(e)) <= 2 * GIVE_UP]
    d.stage, d.cause = stage, "the peer does not answer"
    if nat_t and greeted:
        d.cause = "UDP 4500 is probably blocked: the peer answers on UDP 500, but not on UDP 4500 (NAT-T)"
        d.evidence.append(f"IKE_SA_INIT on UDP 500 was answered, {_when(greeted[0]):%H:%M:%S}")
    if e.attrs.get("source") != "resend":
        d.evidence.append(f"{e.type} request sent, no reply, {_when(e):%H:%M:%S}")
    d.evidence += [f"{s.text(now)}, {s.last:%H:%M:%S}" for s in sends if s.unanswered(now)]

    discards = "the peer silently discards the request"
    d.fix = "check that the peer is up and that UDP 500 and 4500 are allowed both ways"
    if stage in (CHILD, REKEY, DPD):
        # There was a working IKE SA, so the address was right.
        d.candidates = ["the peer went down or restarted after the IKE SA came up",
                        "UDP 500 or 4500 has been blocked between the gateways since then"]
        if stage != DPD:
            d.candidates.append(discards)
    elif stage == AUTH or nat_t:
        d.candidates = [discards]
        if not sends or any(s.size > 1200 for s in sends):
            d.candidates.insert(0, "large IKE packets are fragmented and dropped on the path")
        if not sends or nat_t:
            d.candidates.insert(0, "UDP 4500 is blocked between the gateways"
                                   + ("" if nat_t else " (used if there is NAT on the path)"))
        d.fix = "allow UDP 500 and 4500 both ways, then check the peer's IKE log"
        if nat_t and greeted:
            d.fix = "allow UDP 4500 both ways between the gateways, also on devices in between"
    else:
        d.candidates = ["the peer is down or its address is wrong",
                        "UDP 500 is blocked between the gateways",
                        "the peer ignores this gateway or IKE version"]
    d.fix += _WAIT
    return d


def _working_tunnels(d: Diagnosis, live: list[parse.Tunnel], e: Exchange) -> Diagnosis:
    """Say what still works, so that "UP" next to a failure makes sense."""
    if not live:
        return d
    same = [t for t in live if _failed_at(e) != CHILD or _same_pair(e, _tunnel_pair(t))]
    expires = [t.expires for t in same if t.expires]
    if same:
        d.evidence.append("a tunnel set up before this is still listed as up"
                          + (f", until {min(expires):%H:%M:%S}" if expires else ""))
    else:
        d.evidence.append("tunnels for other subnets with this peer are up")
    return d


def _ts(e: Exchange, kind: str, reply: bool = False) -> list[str]:
    """Address ranges in the request, or in the reply."""
    ranges = [ts.get("range") for m in e.messages if m.response == reply
              for p in m.payloads if p.type == kind for ts in p.find("TrafficSelector")]
    return [r for r in ranges if r]


def _phase(e: Exchange) -> int:
    return 1 if _stage(e) in (INIT, REKEY) else 2


def _proposals(e: Exchange, ours: bool) -> list[Node]:
    if ours == (e.direction.lower() == "outbound"):
        return [n for m in e.messages if not m.response for p in m.payloads
                if p.type == "SecurityAssociation" for n in p.find("prop")]
    return [n for own in e.fields if own.name == "ours" for n in own.children] if ours else []


def _both(e: Exchange, tries: list[Exchange], get) -> list:
    """get(exchange, ours) for this gateway and for the peer: from `e`, or else
    from the newest other attempt, as each side's requests show its settings."""
    around = [e] + [t for t in reversed(tries)
                    if t is not e and _phase(t) == _phase(e) and abs(_when(t) - _when(e)) <= RECENT]
    return [next(filter(None, (get(t, ours) for t in around)), None) for ours in (True, False)]


def _compare_proposals(d: Diagnosis, e: Exchange, tries: list[Exchange]) -> list[str]:
    """Add both sides' proposals to the evidence; return what cannot match."""
    sides = _both(e, tries, _proposals)
    d.facts.phase = _phase(e)
    for who, props in zip(("we", "the peer"), sides):
        offers = []
        for prop in props or ():
            # The PRF follows from the integrity method, unless there is none.
            parts = [prop.get("encr"), prop.get("integ") or prop.get("prf")]
            parts += [c.text.split(" (")[0] for c in prop.children if c.name.startswith("Key-Exchange")]
            offers.append(", ".join(x for x in parts if x))
        if any(offers):
            offer = "; or ".join(dict.fromkeys(offers))
            setattr(d.facts, "ours" if who == "we" else "theirs", offer)
            d.evidence.append(f"{who} offered {offer} (phase {_phase(e)})")
    differ = []
    for name, tag in (("encryption", "encr"), ("integrity", "integ"),
                      ("Diffie-Hellman group", "Key-Exchange")):
        mine, theirs = ({n.get(tag).split(" (")[0] for n in props or () if n.get(tag)} for props in sides)
        if mine and theirs and not mine & theirs:
            differ.append(name)
            here, there = (" or ".join(sorted(x)) for x in (mine, theirs))
            d.facts.differs.append((name, here, there))
            d.evidence.append(f"differs: {name} ({here} here, {there} on the peer)")
    return differ


def _compare_subnets(d: Diagnosis, e: Exchange, tries: list[Exchange], snap: Snapshot, p: Peer) -> None:
    mine, theirs = _both(e, tries, lambda t, ours: t if all(_pair(t)) and _stage(t) in (AUTH, CHILD)
                         and ours == (t.direction.lower() == "outbound") else None)
    if mine:
        d.facts.our_subnets, d.facts.asked = _sides(mine), True
        d.evidence.append(_asked(mine))
    elif snap.local_domain and p.remote_domain:
        d.facts.our_subnets = (", ".join(snap.local_domain), ", ".join(p.remote_domain))
        d.evidence.append(f"this gateway's policy has {', '.join(snap.local_domain)} <-> "
                          f"{', '.join(p.remote_domain)}")
    if theirs:
        d.facts.their_subnets = _sides(theirs)
        d.evidence.append(_asked(theirs))
    if mine and theirs:
        for where, a, b in zip(("this gateway", "the peer"), _sides(mine), _sides(theirs)):
            if a != b:
                d.evidence.append(f"differs: subnets behind {where} ({a} here, {b} on the peer)")


def _explain(d: Diagnosis, e: Exchange, tries: list[Exchange], snap: Snapshot, p: Peer,
             series: list[_Series]) -> Diagnosis:
    stage, outbound = _stage(e), e.direction.lower() == "outbound"
    settled = _late_auth_error(e) or _reply(e)
    at = f"{_when(e):%H:%M:%S}"
    d.facts.time, d.facts.failed = _when(e), True
    if settled is None and (_unanswered(e) or not _from_log(e)):
        if outbound:
            _no_answer(d, e, tries, series, snap.now.replace(tzinfo=None))
        else:
            d.stage, d.cause = stage, "unclear: this gateway did not answer the peer"
            d.evidence.append(f"{e.type} request from the peer, {e.final_status}, {at}")
            d.fix = "check the gateway's own log for this time"
        if stage == CHILD and _asked(e):
            d.evidence.append(_asked(e))
        return d

    by_peer = settled is None or _from_peer(e, settled)
    sender = "peer" if by_peer else "this gateway"
    sides = {"sender": "the peer", "other": "this gateway"}
    if not by_peer:
        sides = {"sender": "this gateway", "other": "the peer"}
    refusal = _refusal(e)
    if refusal:
        r, notify = refusal
        d.stage, d.cause, d.fix = r.stage, r.cause, r.fix.format(**sides)
        d.candidates = [c.format(**sides) for c in r.candidates]
        versions = d.facts.versions = _versions(e)
        d.facts.notify, d.facts.by_peer = notify, by_peer
        if versions:
            d.evidence.append(f"the peer sent {versions[0]}, but this gateway is configured "
                              f"for {versions[1]}, {at}")
        else:
            d.evidence.append(f'"{notify}" from {sender}, {at}')
        if r.notify == "authenticationfailed":
            _explain_authentication(d, e)
        elif r.notify == "trafficselectorsunacceptable":
            _compare_subnets(d, e, tries, snap, p)
        elif r.notify in ("noproposalchosen", "invalidkeyexchangepayload"):
            if r.stage == CHILD and _asked(e):
                d.evidence.append(_asked(e))
            _explain_proposal(d, e, r, _compare_proposals(d, e, tries))
        d.fix += _WAIT
        return d

    errors = _errors(settled or e.messages[-1])
    d.stage, d.cause = stage, "unclear: the negotiation failed for a reason not recognised"
    d.evidence.append(f"{e.type}: {e.final_status or 'no final status'}, {at}")
    d.evidence += [f'"{n}" from {sender}' for n in errors]
    d.evidence += [f'daemon log: "{n.text[:200]}"' for n in e.fields if n.name == "log"]
    d.fix = "save the capture with --save-raw and check the peer's IKE log"
    if outbound and settled and not errors:
        d.cause = "unclear: this gateway did not accept the peer's reply"
        d.fix = "check this gateway's own IKE log for this time"
    return d


def _explain_authentication(d: Diagnosis, e: Exchange) -> None:
    methods = [p.get("Method").lower() for x in e.messages for p in x.payloads if p.type == "Auth"]
    methods = [m for m in methods if m]
    if not methods:
        d.candidates += _CERT_CANDIDATES
        d.fix = "compare the shared secret or certificates, and the IKE IDs, on both sides"
    elif not all("shared" in m for m in methods):
        d.candidates = list(_CERT_CANDIDATES)
        d.fix = "check the certificate's issuer, expiry and ID on both sides"


def _explain_proposal(d: Diagnosis, e: Exchange, r: _Rule, differ: list[str]) -> None:
    if r.notify == "invalidkeyexchangepayload":
        if not differ:
            # Normally the sender's group is tried next (RFC 7296 1.2).
            d.evidence.append("no successful retry with another group was recorded")
    elif differ == ["Diffie-Hellman group"]:
        r = next(x for x in _RULES if x.stage == r.stage and x.notify == "invalidkeyexchangepayload")
        d.cause, d.fix, d.candidates = r.cause, r.fix, []
    elif r.stage == CHILD and _stage(e) == AUTH:
        # The first tunnel has no key exchange of its own, so PFS is not
        # compared until a later negotiation.
        d.cause = "IPsec (phase 2) encryption or integrity mismatch"
        d.candidates = []
        d.fix = ("use the same phase 2 encryption and integrity on both sides; compare "
                 "PFS too, as a difference there only shows at the first rekey")
    elif differ:
        d.candidates = []
        if r.stage == INIT:
            d.fix = "set the same IKE encryption, integrity and Diffie-Hellman group on both sides"
    elif r.stage == CHILD and any(_key(n) == "rekeysa" for m in e.messages for n in _notifies(m)):
        d.cause = "IPsec (phase 2) proposal rejected when rekeying"
        d.candidates = ["PFS is on for one side only, or uses a different group: the first "
                        "tunnel comes up without comparing it",
                        "phase 2 settings were changed after the tunnel came up"]
