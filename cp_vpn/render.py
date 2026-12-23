# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Text and JSON output for a Snapshot or a Diagnosis."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import textwrap
import unicodedata
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from .model import DOWN, IKE_ONLY, PARTIAL, UP, Snapshot, label

if TYPE_CHECKING:
    from .diagnose import Diagnosis

_COLORS = {UP: "32", PARTIAL: "33", IKE_ONLY: "33", DOWN: "31"}

# cpstat counters worth showing, in display order (label, cpstat key).
SUMMARY_COUNTERS = [
    ("IKE SAs", "IKE current SAs"),
    ("IPsec SAs in/out", ("IPsec current Inbound SAs", "IPsec current Outbound SAs")),
    ("VPN peers", "IPsec number of VPN-1 peers"),
    ("Remote-access peers", "IPsec number of VPN-1 RA peers"),
    ("Encrypted/decrypted pkts", ("Encrypted packets", "Decrypted packets")),
    ("Encryption errors", "Encryption errors"),
    ("Decryption errors", "Decryption errors"),
    ("IKE no response from peer", "IKE no response from peer (initiator errors)"),
    ("IKE failures", "IKE total failures (initiator + responder)"),
]

# Non-zero values here are flagged in the summary.
ERROR_KEYS = {"Encryption errors", "Decryption errors",
              "IKE no response from peer", "IKE failures"}


def _c(text: str, code: str, color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def _ago(delta: timedelta) -> str:
    s = int(abs(delta.total_seconds()))
    h, rem = divmod(s, 3600)
    m, _ = divmod(rem, 60)
    if h >= 24:
        return f"{h // 24}d{h % 24}h"
    return f"{h}h{m:02d}m" if h else f"{m}m"


_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _vis(s: str) -> int:
    """Width on screen: colour codes take no room."""
    return len(_ANSI_RE.sub("", s))


def output_width(stream=None) -> int | None:
    """Columns to fit the text to, or None for whole lines.

    A terminal: its width now (COLUMNS, if set, wins). A pipe or a file: whole
    lines, unless COLUMNS is set."""
    stream = sys.stdout if stream is None else stream
    try:
        tty = stream.isatty()
    except (AttributeError, ValueError):
        tty = False
    if tty:
        return shutil.get_terminal_size().columns
    cols = os.environ.get("COLUMNS", "")
    return int(cols) if cols.isascii() and cols.isdigit() and int(cols) > 0 else None


def _flow(lead: str, parts: list[str], sep: str, width: int | None, indent: int) -> list[str]:
    """lead + parts joined by sep, as lines of at most width columns.

    Lines break between parts; a part that is too long for a line breaks
    between words; a word (an address, an SPI) is never split. Continuation
    lines start with indent spaces. Nothing is dropped: a line that cannot be
    made to fit is left longer than width, for the terminal to wrap."""
    parts = [p for p in parts if p]
    if width is None:
        return [lead + sep.join(parts)]
    pad = " " * indent
    tail = sep.rstrip()  # ends a line that breaks between two parts
    lines: list[str] = []
    cur, empty = lead, True
    for i, part in enumerate(parts):
        # The tail must fit after the end of a part that has another after it.
        reserve = len(tail) if i + 1 < len(parts) else 0
        room = max(width - indent - reserve, 10)
        pieces = [part] if _vis(part) <= room else textwrap.wrap(
            part, room, break_on_hyphens=False, break_long_words=False) or [part]
        for k, piece in enumerate(pieces):
            end = reserve if k == len(pieces) - 1 else 0
            if empty:
                if lead.strip() and _vis(lead + piece) + end > width:
                    lines.append(lead)
                    cur = pad + piece
                else:
                    cur += piece
                empty = False
            elif k > 0:
                lines.append(cur)
                cur = pad + piece
            elif _vis(cur + sep + piece) + end > width:
                lines.append(cur + tail)
                cur = pad + piece
            else:
                cur += sep + piece
    lines.append(cur)
    return [line.rstrip() for line in lines]


# Table columns that wrap when the table is too wide: NAME and COMMUNITY first,
# then IKE. STATUS, PEER and the short columns never do.
_SHRINK = ("NAME", "COMMUNITY"), ("IKE",)


def _chunks(cell: str) -> list[str]:
    """Where a cell may wrap: after spaces and hyphens."""
    return re.findall(r"[^\s-]+-?|-", _ANSI_RE.sub("", cell)) or [""]


def _table(rows: list[list[str]], header: list[str], width: int | None) -> list[str] | None:
    """The rows under the header; None if they cannot be made to fit width."""
    cols = list(zip(header, *rows))
    widths = [max(map(_vis, c)) for c in cols]

    def total() -> int:
        return sum(widths) + 2 * (len(widths) - 1)

    if width is not None:
        for names in _SHRINK:
            group = [header.index(n) for n in names]
            # A column wraps no narrower than its header or its longest word (up to 10).
            floor = {i: max(len(header[i]), min(10, max(len(w) for c in cols[i] for w in _chunks(c))))
                     for i in group}
            while total() > width:
                i = max((i for i in group if widths[i] > floor[i]), key=lambda i: widths[i], default=None)
                if i is None:
                    break
                widths[i] -= 1
        if total() > width:
            return None

    def fmt(r: list[str]) -> list[str]:
        cells = [[c] if _vis(c) <= w else textwrap.wrap(_ANSI_RE.sub("", c), w) for c, w in zip(r, widths)]
        return ["  ".join(c + " " * (w - _vis(c)) for c, w in zip(line, widths)).rstrip()
                for line in zip(*(c + [""] * (max(map(len, cells)) - len(c)) for c in cells))]

    return fmt(header) + fmt(["-" * w for w in widths]) + [line for r in rows for line in fmt(r)]


def _peer_blocks(rows: list[list[str]], width: int | None) -> list[str]:
    """The table as one block per peer, for a terminal too narrow for columns."""
    out: list[str] = []
    sw = max(_vis(r[0]) for r in rows)
    for status, name, ip, community, ike, tunnels, expires in rows:
        out += _flow(status + " " * (sw - _vis(status) + 2), [name, ip], "  ", width, sw + 2)
        n = int(tunnels)
        out += _flow(" " * (sw + 2), [
            community if community.startswith("(") else f"community {community}",
            ike if ike != "-" else "no IKE SA",
            f"{n} tunnel{'' if n == 1 else 's'}",
            f"SA expires {expires}" if expires != "-" else "",
        ], ", ", width, sw + 2)
    return out


_HEADER = ["STATUS", "NAME", "PEER", "COMMUNITY", "IKE", "TUNNELS", "SA EXPIRES"]


def _rows(snap: Snapshot, color: bool) -> list[list[str]]:
    rows = []
    for p in snap.peers:
        exp = [t.expires for t in p.tunnels if t.expires]
        rows.append([
            _c(p.status, _COLORS[p.status], color),
            clean(p.name) or "-",
            clean(p.ip),
            clean(", ".join(p.communities)) or ("(not in policy)" if not p.configured else "-"),
            clean(", ".join(sorted({s.version for s in p.ike_sas}))) or "-",
            str(len(p.tunnels)),
            _ago(min(exp) - snap.now) if exp else "-",
        ])
    return rows


def text(snap: Snapshot, color: bool = True, detail: bool = True, width: int | None = None) -> str:
    """Status as text; width: the columns to fit it to, None for whole lines."""
    out: list[str] = []
    up = sum(1 for p in snap.peers if p.status == UP)
    head = f"Gateway {clean(snap.gateway) or '?'}"
    if snap.source == "local":
        head += " (local)"
    if snap.version:
        head += f" ({clean(snap.version)})"
    out += _flow("", [_c(head, "1", color), f"{snap.now:%Y-%m-%d %H:%M:%S %Z}"], "   ", width, 2)
    domain = f"Local encryption domain: {', '.join(snap.local_domain)}" if snap.local_domain else ""
    hidden = f" ({snap.hidden} not shown)" if snap.hidden else ""
    out += _flow("", [f"Peers up: {up}/{len(snap.peers)}{hidden}", domain], "   ", width, 2)
    out.append("")

    if not snap.peers and snap.hidden:
        out += _flow("", ["No peers left to show."], "", width, 0)
    elif not snap.peers:
        out += _flow("", ["No site-to-site VPN peers are configured or active."], "", width, 0)
    else:
        rows = _rows(snap, color)
        table = _table(rows, _HEADER, width)
        out += table if table is not None else _peer_blocks(rows, width)

        if detail:
            for p in snap.peers:
                out.append("")
                out += _flow("", [_c(clean(f"{p.name or p.ip} ({p.ip})"), "1", color), p.status], "  ", width, 2)
                out += peer_detail(snap, p, width)

    if detail:
        counters = _counters(snap, color, width)
        if counters:
            out += ["", _c("Counters (cpstat vpn)", "1", color)] + counters
    return "\n".join(out)


def all_text(found: list[tuple[str, str, Snapshot | None, str]], color: bool = True,
             width: int | None = None) -> str:
    """One table for several gateways, each (name, host, snapshot or None, error)."""
    found = [(clean(name), clean(host), s, error) for name, host, s, error in found]
    snaps = [(name, s) for name, _, s, _ in found if s]
    peers = [p for _, s in snaps for p in s.peers]
    hidden = sum(s.hidden for _, s in snaps)
    failed = len(found) - len(snaps)
    out = _flow("", [_c(f"Gateways: {len(found)}" + (f" ({failed} without data)" if failed else ""), "1", color),
                     f"Peers up: {sum(p.status == UP for p in peers)}/{len(peers)}"
                     + (f" ({hidden} not shown)" if hidden else ""),
                     f"{datetime.now():%Y-%m-%d %H:%M:%S}"], "   ", width, 2)
    rows = [[name] + r for name, s in snaps for r in _rows(s, color)]
    if rows:
        table = _table(rows, ["GATEWAY"] + _HEADER, width)
        if table is not None:
            out += [""] + table
        else:
            for name, s in snaps:
                if s.peers:
                    out += ["", _c(name, "1", color)] + _peer_blocks(_rows(s, color), width)
    notes = []
    for name, host, s, error in found:
        if s is None:
            notes += _flow(f"{name} ({host}): ", [_c("no data", "31", color) + f": {clean(error)}"], "", width, 2)
        elif not s.peers:
            notes += _flow(f"{name} ({host}): ", ["no peers left to show" if s.hidden else
                                                 "no site-to-site VPN peers are configured or active"], "", width, 2)
        for p, t in ((p, t) for p in (s.peers if s else []) for t in p.tunnels if t.note):
            notes += _flow(f"{name}: ", clean(f"{label(p)}, tunnel {tunnel_name(t)}: {t.note}").split(), " ", width, 2)
    return "\n".join(out + ([""] + notes if notes else []))


def all_json(found: list[tuple[str, str, Snapshot | None, str]]) -> str:
    return json.dumps({"gateways": [{"name": name, "host": host, "error": error,
                                     "status": s.to_dict() if s else None}
                                    for name, host, s, error in found]}, indent=2, default=str)


def tunnel_name(t) -> str:
    return f"{' '.join(t.local_ts) or '?'} <-> {' '.join(t.remote_ts) or '?'}"


MAX_MISSING = 5  # subnet pairs without a tunnel to list


def peer_detail(snap: Snapshot, p, width: int | None, arrow: str = "<->") -> list[str]:
    """The lines under a peer's heading in the detail: domain, SAs, tunnels."""
    out: list[str] = []
    if p.remote_domain:
        out += _flow("  remote domain: ", p.remote_domain, ", ", width, 17)
    pairs = p.subnet_pairs
    if pairs and 0 < pairs.up < pairs.total:
        listed = [f"{a} {arrow} {b}" for a, b in pairs.missing[:MAX_MISSING]]
        if len(pairs.missing) > MAX_MISSING:
            listed.append(f"and {len(pairs.missing) - MAX_MISSING} more")
        out += _flow(f"  {pairs.up} of {pairs.total} subnet pairs up, no tunnel for: ", listed, ", ", width, 4)
    for sa in p.ike_sas:
        out += _flow("  ", [f"{sa.version} SA", f"<{sa.cookies}>"], " ", width, 4)
    for t in p.tunnels:
        out += _flow("  tunnel ", (t.local_ts or ["?"]) + [arrow] + (t.remote_ts or ["?"]),
                     " ", width, 9)
        bits = [t.methods, t.transport, t.state]
        if t.created:
            bits.append(f"up {_ago(snap.now - t.created)}")
        # R81.20 and R82.20 show no inbound SPI; R82 cuts it to fit its table
        # ("e27e.."), and build() completes it from inbound_SPI where it can.
        spis = [f"{way} {spi}" for way, spi in (("out", t.out_spi), ("in", t.in_spi)) if spi]
        if spis:
            bits.append("SPI " + " ".join(spis))
        out += _flow("    ", bits, ", ", width, 6)
        if t.note:
            out += _flow("    note: ", t.note.split(), " ", width, 6)
    if p.status == DOWN:
        out += _flow("  ", ["no IKE or IPsec SAs (tunnel is negotiated on demand when traffic flows)"],
                     "", width, 2)
    return [clean_line(line) for line in out]


def _counters(snap: Snapshot, color: bool, width: int | None) -> list[str]:
    """The summary counters that cpstat reported, one line each."""
    out: list[str] = []
    for label, key in SUMMARY_COUNTERS:
        if isinstance(key, tuple):
            vals = [snap.counters.get(k) for k in key]
            if any(v is None for v in vals):
                continue
            val = " / ".join(vals)
        else:
            val = snap.counters.get(key)
            if val is None:
                continue
        val = clean(val)
        if label in ERROR_KEYS and val not in ("0", "-"):
            val = _c(val, "33", color)
        out += _flow(f"  {label + ':':<28}", [val], "", width, 4)
    return out


def as_json(snap: Snapshot) -> str:
    return json.dumps(snap.to_dict(), indent=2, default=str)


# ---------------------------------------------------------------- diagnosis

_ESCAPE_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"                     # CSI: colours, cursor
    r"|(?:\x1b[\]PX^_]|[\x90\x98\x9d-\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"  # OSC, DCS: titles
)


def clean(text: str) -> str:
    """One line of text from the gateway, safe to print on a terminal."""
    text = " ".join(_ESCAPE_RE.sub("", text).split())
    # Categories C*: control, format (including direction overrides), surrogates.
    return "".join(c for c in text if not unicodedata.category(c).startswith("C"))


def clean_line(line: str) -> str:
    """clean(), but keeping the spaces that line things up."""
    return re.sub(r"[^ ]+", lambda m: clean(m.group()), line)


def changes_json(host: str, gateway: str, changes: list[dict]) -> str:
    return json.dumps({"host": host, "gateway": gateway, "changes": changes}, indent=2)


def all_changes_json(found: list[tuple[str, str, str, list[dict]]]) -> str:
    return json.dumps({"gateways": [{"name": name, "host": host, "gateway": gateway, "changes": changes}
                                    for name, host, gateway, changes in found]}, indent=2)


def diagnosis(d: Diagnosis, width: int | None = None) -> str:
    """A diagnosis as text; width: the columns to fit it to, None for whole lines."""
    head = [f"{clean(d.peer)}  {clean(d.status)}", f"failed at: {clean(d.stage)}" if d.stage else ""]
    cause = d.cause or ("" if d.status == UP else "unclear")
    out = _flow("", head, "   ", width, 2)
    for label, values in (("Cause:", [cause]), ("Possible:", d.candidates),
                          ("Evidence:", d.evidence), ("Fix:", [d.fix])):
        for v in filter(None, map(clean, values)):
            out += _flow(f"{label:<10}", [v], "", width, 10)  # wraps under the label column
            label = ""
    return "\n".join(out)


def _diagnosis_dict(d: Diagnosis) -> dict:
    out = asdict(d)
    out.pop("facts", None)  # the evidence says the same
    return out


def diagnosis_json(d: Diagnosis) -> str:
    return json.dumps(_diagnosis_dict(d), indent=2)  # escapes control characters


def summary(found: list[Diagnosis], total: int, width: int | None = None) -> str:
    """The result of diagnose --all: what is wrong with each peer, and what to do."""
    if not found:
        return f"Peers up: {total}/{total}"
    out = [f"Peers up: {total - len(found)}/{total}"]
    for d in found:
        out += ["", diagnosis(replace(d, evidence=[], candidates=[]), width)]
    return "\n".join(out + [""] + _flow("", ["For the evidence and other possible causes:",
                                             "cp-vpn diagnose PEER"], " ", width, 2))


def summary_json(found: list[Diagnosis], gateway: str, total: int) -> str:
    return json.dumps({"gateway": gateway, "peers": total,
                       "not_up": [_diagnosis_dict(d) for d in found]}, indent=2)
