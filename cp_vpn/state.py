# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""--state: remember the last status of each peer, and tell what has changed.

One JSON file can hold several gateways. A file that is not a state file, or was
written by a newer version, is an error and is never overwritten.

Beside what 1.2.0 wrote, a record can have:
  pending  {"kind", "count", "since"}: a change that --confirm holds back
  remind   {"since", "last"}: for --remind, a peer reported as not up
  up       when the peer was last seen up, by the gateway's clock; 1.2.0 ignores it
A file with one of these says format 2, which 1.2.0 refuses. Others stay format 1,
so that going back to 1.2.0 works."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
import time
from collections.abc import Callable, Iterator
from datetime import datetime

from . import cplog
from .model import UP, Peer, Snapshot, is_named

FORMAT = 2
LOCK_SECONDS = 60  # how long to wait for another run to finish with the file
EARLY_SECONDS = 30  # a reminder may be this much early: cron does not start to the second


class StateError(RuntimeError):
    pass


class StateFile:
    def __init__(self, path: str):
        self.path = os.path.realpath(path)  # a symbolic link stays one

    def load(self) -> dict:
        """{gateway key: entry}; {} if there is no file yet."""
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            if not os.path.isdir(os.path.dirname(self.path)):
                raise StateError(f"no directory {os.path.dirname(self.path)} for the state file") from None
            return {}
        except OSError as e:
            raise StateError(f"cannot read the state file: {e}") from e
        except ValueError:  # not JSON, or not UTF-8
            data = None
        version = data.get("format") if isinstance(data, dict) else None
        if type(version) is int and version > FORMAT:
            raise StateError(f"{self.path} was written by a newer version of cp-vpn")
        if version not in (1, FORMAT) or not _valid(data.get("gateways")):
            raise StateError(f"{self.path} is damaged or is not a cp-vpn state file; "
                             "delete it to start again")
        return data["gateways"]

    def _save(self, gateways: dict) -> None:
        fd, tmp = tempfile.mkstemp(prefix=".cp-vpn-", dir=os.path.dirname(self.path))  # mode 0600
        try:
            with open(fd, "w", encoding="utf-8") as f:
                json.dump({"format": _format(gateways), "gateways": gateways}, f, indent=1, sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            os.unlink(tmp)
            raise

    @contextlib.contextmanager
    def locked(self) -> Iterator[dict]:
        """The gateways, to change in place; saved at the end if nothing failed."""
        try:
            # Not the file itself: that is replaced each time.
            fd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as e:
            raise StateError(f"cannot write next to the state file: {e}") from e
        try:
            deadline = time.monotonic() + LOCK_SECONDS
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > deadline:
                        raise StateError(f"{self.path} is in use by another run") from None
                    time.sleep(0.1)
            gateways = self.load()
            yield gateways
            try:
                self._save(gateways)
            except OSError as e:
                raise StateError(f"cannot write the state file: {e}") from e
        finally:
            os.close(fd)


def _names(x) -> bool:
    return isinstance(x, list) and all(isinstance(n, str) for n in x)


def _records(gateways: dict) -> Iterator[dict]:
    for e in gateways.values():
        yield e
        yield from (e["peers"] or {}).values()


def _format(gateways: dict) -> int:
    return FORMAT if any("pending" in r or "remind" in r for r in _records(gateways)) else 1


def _valid(gateways) -> bool:
    def texts(d, *keys) -> bool:
        return isinstance(d, dict) and all(isinstance(d.get(k), str) for k in keys)

    def extras(r) -> bool:
        return (isinstance(r.get("up", 0), (int, float))
                and ("pending" not in r
                     or texts(r["pending"], "kind", "since") and type(r["pending"].get("count")) is int)
                and ("remind" not in r or texts(r["remind"], "since")
                     and isinstance(r["remind"].get("last"), (int, float))))

    return isinstance(gateways, dict) and all(
        texts(e, "name", "error", "since") and isinstance(e.get("checked"), (int, float)) and extras(e)
        and (e.get("peers") is None or isinstance(e["peers"], dict)
             and all(texts(p, "name", "status") and _names(p.get("communities", [])) and extras(p)
                     for p in e["peers"].values()))
        and ("cplog" not in e or cplog.valid(e["cplog"]))
        for e in gateways.values())


def key(host: str, port: int) -> str:
    """What a gateway is filed under. Not its own name: that is not known while
    it does not answer."""
    host = host.lower() or "local"
    if port == 22 or host == "local":
        return host
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _entry(gateways: dict, k: str) -> dict:
    return gateways.setdefault(k, {"name": "", "error": "", "since": "", "checked": 0, "peers": None})


def outdated(gateways: dict, k: str, started: float) -> bool:
    """Whether another run looked at this gateway after this one did."""
    return k in gateways and started < gateways[k]["checked"] <= time.time()


def _confirmed(r: dict, kind: str, confirm: int) -> str:
    """Count one more check that saw a change of this kind. When it was seen first, if
    that was `confirm` checks in a row; else "", and the change waits."""
    p = r.pop("pending", None)
    if not p or p["kind"] != kind:
        p = {"kind": kind, "count": 0, "since": _now()}
    p["count"] += 1
    if p["count"] >= confirm:
        return p["since"]
    r["pending"] = p
    return ""


def failure(gateways: dict, k: str, started: float, error: str, confirm: int = 1) -> list[dict]:
    """Record that no data came. What is known about the peers stays."""
    new = k not in gateways
    e = _entry(gateways, k)
    e["checked"] = started
    if e["error"]:
        e.pop("pending", None)  # it had begun to answer
        return []
    since = _confirmed(e, "unreachable", 1 if new else confirm)
    if not since:
        return []
    e["error"], e["since"] = error or "unknown error", since
    return [{"type": "unreachable", "error": e["error"]}]


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def known(gateways: dict, k: str, want: str) -> bool:
    """Whether a name or address is that of a peer on file."""
    return any(is_named(want, ip, r["name"])
               for ip, r in ((gateways.get(k) or {}).get("peers") or {}).items())


def _who(ip: str, r: dict) -> dict:
    who = {"ip": ip, "name": r["name"]}
    if r.get("communities"):
        who["communities"] = r["communities"]
    return who


def compare(gateways: dict, k: str, started: float, snap: Snapshot,
            wanted: Callable[[str, str], bool], named: Callable[[Peer], bool],
            confirm: int = 1, remind: float = 0) -> list[dict]:
    """The changes since the last run, for the peers that are `wanted`.

    snap has all peers. One that is not wanted keeps what is on file, so that its
    change is told by the first run that does want it. Peers outside the policy
    come and go, and count only if `named`. A change is told when `confirm` checks
    in a row saw it, and a peer that stays not up again every `remind` seconds."""
    e = _entry(gateways, k)
    changes: list[dict] = []
    first = e["peers"] is None
    if not e["error"]:
        e.pop("pending", None)  # one check without data was not enough
    elif _confirmed(e, "reachable", 1 if first else confirm):
        changes.append({"type": "reachable", "since": e["since"]})
        e.update(error="", since="")
    peers = e["peers"] = e["peers"] or {}
    e.update(name=snap.gateway, checked=started)

    now = {p.ip: p for p in snap.peers if p.configured or named(p)}
    for ip, p in now.items():
        r = peers.get(ip)
        if r is None:
            r = peers[ip] = {"name": p.name, "status": p.status}
            if not first:
                r["new"] = True  # until told
        r["name"] = p.name or r["name"]
        # Kept for the day the peer is removed. "community #5" is not a name.
        r["communities"] = [c for c in p.communities if not c.startswith("community #")]
        if p.status == UP:
            r["up"] = int(snap.now.timestamp())
        same = r["status"] == p.status and not r.get("new")
        if same:
            r.pop("pending", None)
        if not wanted(ip, r["name"]):
            continue
        who, since = _who(ip, r), ""
        if r.get("new"):
            since = _confirmed(r, "new", confirm)
            if since:
                del r["new"]
                changes.append({"type": "added", **who, "to": p.status})
        elif not same:
            # DOWN, IKE-ONLY and PARTIAL count together: a tunnel that keeps failing
            # goes from one to the other, and would never be told.
            since = _confirmed(r, "up" if p.status == UP else "not up", confirm)
            if since:
                changes.append({"type": "status", **who, "from": r["status"], "to": p.status})
        if not same and not since:
            continue
        r["status"] = p.status
        # Not in a message that does not say yet that the gateway answers again.
        changes += _reminder(r, who, started, since, remind, quiet=bool(e["error"]))
    for ip in [ip for ip in peers if ip not in now]:
        r = peers[ip]
        if not wanted(ip, r["name"]):
            continue
        if r.get("new"):
            del peers[ip]
        elif _confirmed(r, "removed", confirm):
            del peers[ip]
            changes.append({"type": "removed", **_who(ip, r), "from": r["status"]})
    if first:
        changes.append({"type": "first_run", "peers": [
            {"ip": ip, "name": r["name"], "status": r["status"]}
            for ip, r in peers.items() if wanted(ip, r["name"])]})
    return changes


def _reminder(r: dict, who: dict, started: float, told: str, remind: float, quiet: bool) -> list[dict]:
    """[the reminder] if one is due. told: since when, if the status is told by this run."""
    if not remind or r["status"] == UP:
        r.pop("remind", None)
        return []
    m = r.setdefault("remind", {"since": told or _now(), "last": started})
    if told:
        m["since"] = told
    if told or m["last"] > started:  # or the clock was set back
        m["last"] = started
    if quiet or started - m["last"] < remind - min(EARLY_SECONDS, remind / 10):
        return []
    m["last"] = started
    return [{"type": "reminder", **who, "to": r["status"], "since": m["since"]}]


def text(host: str, name: str, changes: list[dict]) -> str:
    """The changes, one a line, under a line that says which gateway and when."""
    who = f"{name} ({host})" if name and host != name else host
    out = [f"{who}, {datetime.now():%Y-%m-%d %H:%M:%S}"]
    for c in changes:
        kind = c["type"]
        peer = f"{c['name']} ({c['ip']})" if c.get("name") else c.get("ip", "")
        if kind == "unreachable":
            out.append(f"  no data: {c['error']}")
            out.append("  This is reported once. The next message comes when it answers again.")
        elif kind == "reachable":
            out.append(f"  answers again (no data since {c['since'][:19].replace('T', ' ')})")
        elif kind == "added":
            out.append(f"  {peer}: new peer, {c['to']}")
        elif kind == "removed":
            out.append(f"  {peer}: removed from the gateway, was {c['from']}")
        elif kind == "status":
            out.append(f"  {peer}: {c['from']} -> {c['to']}")
        elif kind == "reminder":
            out.append(f"  {peer}: still {c['to']}, since {c['since'][:19].replace('T', ' ')} or earlier")
        else:
            up = sum(p["status"] == UP for p in c["peers"])
            out.append(f"  first run: status saved, peers up: {up}/{len(c['peers'])}. "
                       "Later runs print only changes.")
            out += [f"  {p['name']} ({p['ip']}): {p['status']}" if p["name"] else f"  {p['ip']}: {p['status']}"
                    for p in c["peers"] if p["status"] != UP]
        if c.get("why"):
            out.append(f"    {c['why']}")
    return "\n".join(out)
