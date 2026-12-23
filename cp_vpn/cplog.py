# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""--cplog: put the changes that --state finds into Check Point's own logs.

The gateway's `send_cplog` command writes them, so they show up in SmartLog. The
logs wait in the state file until the gateway has taken them. One run at a time
sends, outside the lock of that file: see claim() and settle()."""

from __future__ import annotations

import ipaddress
import re
import secrets
import shlex
from collections import Counter
from dataclasses import dataclass, field

from .collect import _SETUP, CollectError, Target, checked_ipv4, fetch_raw, split_sections
from .model import DOWN, IKE_ONLY, PARTIAL, UP, Snapshot
from .render import clean

CHANNEL = "cp-vpn"      # send_cplog cuts this at 31 bytes
MAX_BYTES = 1000        # of the message and the action; send_cplog takes 1023
NAME_BYTES = 100        # of each name from the gateway
COMMUNITY_BYTES = 200   # of all communities of a peer together
WHY_BYTES = 200         # of what --why found
MAX_LOGS = 20           # for the changes of one run; more are put into one log
MAX_WAITING = 100       # logs kept for later when they cannot be sent
CALL_SECONDS = 10       # one send_cplog, which was measured to take one second
SEND_SECONDS = 60       # all of them in one run
CLAIM_SECONDS = 150     # a run that has not finished sending by then has died

_MEANS = {PARTIAL: " (some of its tunnels are not connected)",
          IKE_ONLY: " (phase 1 is up, but there is no IPsec tunnel)"}
_SEVERITY = {DOWN: "high", PARTIAL: "medium", IKE_ONLY: "medium", UP: "low"}
_ORDER = {"high": 0, "medium": 1, "low": 2}


def cut(text: str, size: int) -> str:
    """The text on one line, in at most `size` bytes of UTF-8."""
    text = clean(text)
    if len(text.encode()) <= size:
        return text
    return text.encode()[:size - 3].decode(errors="ignore") + "..."


def _who(ip: str, name: str) -> str:
    ip, name = cut(ip, NAME_BYTES), cut(name, NAME_BYTES)
    return f"{ip} ({name})" if name and name != ip else ip


def _gateway(snap: Snapshot, host: str) -> str:
    """This gateway by name and address. A host name given is not passed off as one."""
    address = snap.address
    if not address:
        try:
            address = str(ipaddress.ip_address(host))
        except ValueError:
            address = ""
    name = cut(snap.gateway, NAME_BYTES)
    return f"{name} ({address})" if name and address else name or address or cut(host, NAME_BYTES)


def _log(change: dict, end: str) -> dict:
    kind = change["type"]
    if kind == "reachable":
        since = change["since"][:19].replace("T", " ")
        return {"severity": "medium", "action": "Check the connection between cp-vpn and this gateway",
                "message": f"cp-vpn can read the VPN status again, after no data since {since}.{end}"}
    who, to = _who(change["ip"], change["name"]), change.get("to", "")
    if kind == "status":
        what = f"VPN tunnel to {who} is {to}{_MEANS.get(to, '')}, was {change['from']}."
    elif kind == "reminder":
        what = (f"VPN tunnel to {who} is still {to}{_MEANS.get(to, '')}, "
                f"since {change['since'][:19].replace('T', ' ')} or earlier.")
    elif kind == "added":
        what = f"VPN peer {who} is new in the policy. Its tunnel is {to}{_MEANS.get(to, '')}."
    else:
        what = f"VPN peer {who} is no longer in the policy. Its tunnel was {change['from']}."
    community = cut(", ".join(change.get("communities") or []), COMMUNITY_BYTES)
    if community:
        what += f" Community: {community}."
    if change.get("why"):
        what += f" {cut(change['why'], WHY_BYTES)}."
    if kind == "removed":
        severity, action = "medium", "Check that this policy change was intended"
    elif to == UP:
        severity, action = "low", "None: the tunnel is up"
    else:
        severity = _SEVERITY.get(to, "medium")
        action = f"Unless the tunnel is just idle, run: cp-vpn diagnose {cut(change['ip'], NAME_BYTES)}"
    return {"severity": severity, "action": action, "message": what + end}


def _summary(changes: list[dict], end: str) -> dict:
    """One log for the changes that get none of their own."""
    def count(some: list[dict], word: str) -> str:
        kinds = Counter(c.get("to") or c["type"] for c in some)
        return ", ".join(f"{n} {word + ' ' if k in _SEVERITY else ''}{k}" for k, n in kinds.items())

    reminders = [c for c in changes if c["type"] == "reminder"]
    new = [c for c in changes if c["type"] != "reminder"]
    what = [f"{len(new)} more VPN changes at the same time: {count(new, 'now')}."] if new else []
    if reminders:
        what.append(f"Reminders{'' if new else ' at the same time'}: {count(reminders, 'still')}.")
    start = " ".join(what + ["Peers: "])
    ips = [cut(c["ip"], NAME_BYTES) for c in changes if c.get("ip")]
    shown = len(ips)
    while True:
        rest = f" and {len(ips) - shown} more" if shown < len(ips) else ""
        message = start + ", ".join(ips[:shown]) + rest + "." + end
        if len(message.encode()) <= MAX_BYTES or not shown:
            break
        shown -= 1
    return {"severity": "high" if any(c.get("to") == DOWN for c in changes) else "medium",
            "action": "For all peers that are not up, run: cp-vpn diagnose --all", "message": message}


def logs(changes: list[dict], snap: Snapshot, host: str) -> list[dict]:
    """The logs for these changes, the worst first, then the reminders. The first run changes nothing."""
    end = f" Gateway: {_gateway(snap, host)}. Seen at {snap.now:%Y-%m-%d %H:%M:%S %z}."
    changes = [c for c in changes if c["type"] not in ("first_run", "unreachable")]
    changes.sort(key=lambda c: (c["type"] == "reminder", _ORDER[_log(c, "")["severity"]]))
    rest = []
    if len(changes) > MAX_LOGS:
        changes, rest = changes[:MAX_LOGS - 1], changes[MAX_LOGS - 1:]
    return [_log(c, end) for c in changes] + ([_summary(rest, end)] if rest else [])


# ---------------------------------------------------------------- waiting logs
#
# entry["cplog"] in the state file:
#   waiting  the logs not taken yet, oldest first
#   error    why the last attempt failed, "" if it did not; told when it appears
#   ready    whether send_cplog has been seen to be there
#   dropped  logs lost because too many were waiting
#   claim    the run that is sending now: {"id", "until"}, or {}

def valid(d) -> bool:
    def texts(x, *keys) -> bool:
        return isinstance(x, dict) and all(isinstance(x.get(k), str) for k in keys)

    return (isinstance(d, dict) and isinstance(d.get("waiting"), list)
            and all(texts(x, "id", "severity", "action", "message") and x["severity"] in _ORDER
                    for x in d["waiting"])
            and isinstance(d.get("error"), str) and isinstance(d.get("ready"), bool)
            and type(d.get("dropped")) is int and isinstance(d.get("claim"), dict)
            and (not d["claim"] or texts(d["claim"], "id")
                 and isinstance(d["claim"].get("until"), (int, float))))


def _own(entry: dict) -> dict:
    return entry.setdefault("cplog", {"waiting": [], "error": "", "ready": False, "dropped": 0, "claim": {}})


def queue(entry: dict, new: list[dict]) -> None:
    d = _own(entry)
    d["waiting"] += [{"id": secrets.token_hex(8), **x} for x in new]
    extra = len(d["waiting"]) - MAX_WAITING
    if extra > 0:
        del d["waiting"][:extra]
        d["dropped"] += extra


def claim(entry: dict, now: float) -> tuple[str, list[dict]] | None:
    """(claim id, logs to send) if this run is the one to send, else None.

    No logs to send, but a claim: find out whether logs could be sent at all, so
    that the first run tells, and not the first tunnel that fails."""
    d = _own(entry)
    held = d["claim"]
    if held and now < held["until"] <= now + CLAIM_SECONDS:
        return None
    if not d["waiting"] and d["ready"] and not d["error"]:
        return None
    d["claim"] = {"id": secrets.token_hex(8), "until": now + CLAIM_SECONDS}
    return d["claim"]["id"], [dict(x) for x in d["waiting"]]


NO_TOOL = "this gateway has no send_cplog command, so nothing can be logged"


@dataclass
class Result:
    sent: list[str] = field(default_factory=list)  # ids
    error: str = ""


def settle(entry: dict, claimed: str, result: Result | None) -> list[str]:
    """Take the sent logs off the list; returns what the user must be told."""
    d = _own(entry)
    if result is None:
        if d["claim"].get("id") == claimed:
            d["claim"] = {}
        return []
    d["waiting"] = [x for x in d["waiting"] if x["id"] not in result.sent]
    if d["claim"].get("id") == claimed:
        d["claim"] = {}
    before, d["error"] = d["error"], result.error
    told = []
    if result.error:
        d["ready"] = False
        if not before:
            waiting = f" Logs that wait to be sent: {len(d['waiting'])}." if d["waiting"] else ""
            told.append(f"--cplog: {result.error}.{waiting} This is reported once.")
        elif result.error != before:
            told.append(f"--cplog: {result.error}. This is reported once.")
        return told
    d["ready"] = True
    if before:
        told.append(f"--cplog works again; logs sent: {len(result.sent)}")
    if d["dropped"]:
        told.append(f"--cplog: {d['dropped']} older logs were dropped, because more than {MAX_WAITING} were waiting")
        d["dropped"] = 0
    return told


# ---------------------------------------------------------------- sending

def script(items: list[dict], management: str, address: str) -> str:
    """Send the logs with send_cplog, and print one line for each.

    send_cplog requires the address of the management server. If none is given, the
    installed policy tells it, or this gateway is the management server itself.
    Each value is quoted. No message starts with "--", which send_cplog would take
    for an option: they all start with our own words."""
    management = checked_ipv4(management) if management else ""
    try:
        address = checked_ipv4(address)
    except ValueError:
        address = ""
    lines = [_SETUP, f"sec cplog\nmanagement={management} address={address}", r"""
objects="$FWDIR"/database/netobj_objects.C
object() {  # the addresses of the objects that have attribute $1 set, or are named $2
  awk -v attribute="$1" -v name="$2" '
    /^\t: \(/ { n = substr($0, 5); sub(/[ \t]+$/, "", n); ip = ""; hit = (name != "" && n == name) }
    attribute != "" && index($0, "\t\t:" attribute " (true)") == 1 { hit = 1 }
    /^\t\t:ipaddr \(/ { ip = $2; gsub(/[()]/, "", ip) }
    /^\t\)/ { if (hit && ip != "") print ip; hit = 0 }' "$objects" 2>/dev/null | sort -u
}
one() { case $1 in ""|*[!0-9.]*) ;; *) management=$1 ;; esac; }  # one address, not two or none
[ -n "$management" ] || one "$(object primary_management "")"
if [ -z "$management" ] && [ "$(cpprod_util FwIsFirewallMgmt 2>/dev/null </dev/null)" = 1 ]; then
  one "$address"
fi
if [ -z "$management" ]; then
  log_server=$(awk '/^\[/ { s = $1; next } s == "[Log]" && NF { print $1; exit }' "$FWDIR"/conf/masters 2>/dev/null)
  [ -z "$log_server" ] || one "$(object "" "$log_server")"
fi""", f"""
end=$((SECONDS + {SEND_SECONDS - CALL_SECONDS:d}))
send() {{  # number, severity, action, message
  local out rc
  [ "$SECONDS" -lt "$end" ] || {{ echo "log $1: late"; return; }}
  out=$(timeout -k 2 {CALL_SECONDS:d} send_cplog --ip "$management" --severity "$2" --channel {CHANNEL} \\
        --action "$3" "$4" 2>&1 </dev/null)
  rc=$?
  echo "log $1: $rc $(printf %s "$out" | LC_ALL=C tr -cd '\\40-\\176' | cut -c1-200)"
}}
if ! command -v send_cplog >/dev/null 2>&1; then
  echo "tool: missing"
elif [ -z "$management" ]; then
  echo "management: unknown"
else
  echo "management: $management\""""]
    for i, x in enumerate(items):
        lines.append("  send " + " ".join([str(i), x["severity"], shlex.quote(cut(x["action"], MAX_BYTES)),
                                           shlex.quote(cut(x["message"], MAX_BYTES))]))
    return "\n".join(lines + ["fi", "sec end"]) + "\n"


def send(t: Target, items: list[dict], management: str, address: str) -> Result:
    """Never raises for what goes wrong on the way: that is the result's error."""
    try:
        raw = fetch_raw(t, script(items, management, address), SEND_SECONDS + 15)
    except CollectError as e:
        # Logs that did go out before the connection broke are not sent again.
        raw, error = e.output, str(e)
    except OSError as e:
        raw, error = "", str(e)
    else:
        error = ""
    out = split_sections(raw).get("cplog", "") if raw else ""
    if re.search(r"^tool: missing$", out, re.M):
        return Result(error=NO_TOOL)
    if re.search(r"^management: unknown$", out, re.M):
        return Result(error="cannot tell the address of the management server; give it with --cplog=ADDRESS")
    done = {int(n): (rc, text.strip()) for n, rc, text in re.findall(r"^log (\d+): (\w+) ?(.*)$", out, re.M)}
    sent = [x["id"] for i, x in enumerate(items) if done.get(i, ("",))[0] == "0"]
    for rc, text in done.values():
        if rc in ("124", "137"):
            error = error or "send_cplog did not finish in time"
        elif rc == "late":
            error = error or "there was no time to send all logs"
        elif rc != "0":
            error = error or f"send_cplog failed (exit status {rc})" + (f": {clean(text)}" if text else "")
    if len(sent) < len(items) and not error:
        error = "the gateway did not say whether it took all logs"
    return Result(sent, error)
