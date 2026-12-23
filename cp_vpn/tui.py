# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""The live view (`cp-vpn tui`): its state, events and screen layout.

Nothing here draws or reads keys; tui_curses.py does that. The App is driven
from one thread (the UI thread) by key actions and by tick(); work that waits
on a gateway runs through ``spawn`` and posts its result back through a
queue, which tick() drains. Tests drive it with a fake transport, a fake clock
and a spawn that runs at once.
"""

from __future__ import annotations

import math
import queue
import textwrap
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, List, Tuple

from . import __version__, render
from .collect import (MAX_SESSION_SECONDS, STOP_COMMANDS, TUI_SCRIPT, CollectError, DebugSession,
                      Target, capture_problems, checked_ipv4, fetch_diag,
                      fetch_raw, own_addresses, reset_peer, split_sections)
from .model import DOWN, IKE_ONLY, PARTIAL, UP, Peer, Snapshot, build

DEBUG_STEP = 15                 # seconds each press of d adds
DEBUG_MAX = MAX_SESSION_SECONDS  # debug on for at most this long in all
MIN_REFRESH, MAX_REFRESH, REFRESH_STEP = 10, 300, 5
MAX_EVENTS = 200
QUIT_WAIT = 40                  # seconds to wait for debug to be confirmed off when quitting
FLASH_SECONDS = 4
MIN_WIDTH, MIN_HEIGHT = 80, 20

# ---------------------------------------------------------------- transport


class Transport:
    """The gateway work the App asks for; tests replace it."""

    def fetch(self, t: Target) -> str:
        return fetch_raw(t, TUI_SCRIPT)

    def reset(self, t: Target, ip: str, ipsec_only: bool) -> str:
        return reset_peer(t, ip, ipsec_only)

    def diagnose(self, t: Target, ip: str) -> str:
        return fetch_diag(t, ip)

    def debug(self, t: Target, seconds: int, on_started, on_finished) -> DebugSession:
        return DebugSession(t, seconds, on_started=on_started, on_finished=on_finished)


def spawn_thread(fn: Callable[[], None]) -> None:
    threading.Thread(target=fn, daemon=True).start()


# ---------------------------------------------------------------- debug countdown


class DebugTimer:
    """d pressed n times: debug on for 15*n seconds from when it went on,
    however the presses are spread, and DEBUG_MAX at most in all."""

    def __init__(self) -> None:
        self.requested = DEBUG_STEP
        self.on_at: float | None = None

    def press(self) -> bool:
        """One more press; False if it is at the limit already."""
        if self.requested >= DEBUG_MAX:
            return False
        self.requested = min(self.requested + DEBUG_STEP, DEBUG_MAX)
        return True

    def start(self, now: float) -> None:
        self.on_at = now

    def left(self, now: float) -> float:
        if self.on_at is None:
            return float(self.requested)
        return max(0.0, self.on_at + self.requested - now)

    @property
    def at_max(self) -> bool:
        return self.requested >= DEBUG_MAX


def clock_text(seconds: float) -> str:
    s = int(math.ceil(seconds))
    return f"{s // 60}:{s % 60:02d}"


STARTING, ON, STOPPING = "starting", "on", "stopping"


@dataclass
class Debug:
    timer: DebugTimer = field(default_factory=DebugTimer)
    phase: str = STARTING
    session: object = None
    stop_wanted: bool = False
    quitting: bool = False  # ended by quitting: no diagnosis wanted


# ---------------------------------------------------------------- tabs


@dataclass
class Tab:
    label: str
    target: Target
    host: str = ""              # as given; "" for this gateway
    snap: Snapshot | None = None
    addresses: List[str] = field(default_factory=list)
    last_ok: datetime | None = None
    error: str = ""
    refreshing: bool = False
    refresh_again: bool = False
    fetches: int = 0            # refreshes started
    selected_ip: str | None = None
    selected_index: int = 0
    peer_top: int = 0
    busy: str = ""              # "resetting", "diagnosing"
    debug: Debug | None = None
    reset_check: tuple | None = None  # (fetch number, ipsec_only, ip, name, before)
    hostname: str = ""

    @property
    def local(self) -> bool:
        return self.target.local

    def peers(self) -> List[Peer]:
        return self.snap.peers if self.snap else []

    def selected(self) -> Peer | None:
        peers = self.peers()
        if not peers:
            return None
        for i, p in enumerate(peers):
            if p.ip == self.selected_ip:
                self.selected_index = i
                return p
        self.selected_index = min(max(self.selected_index, 0), len(peers) - 1)
        p = peers[self.selected_index]
        self.selected_ip = p.ip
        return p

    def select(self, index: int) -> None:
        peers = self.peers()
        if peers:
            self.selected_index = min(max(index, 0), len(peers) - 1)
            self.selected_ip = peers[self.selected_index].ip

    def counts(self) -> Tuple[int, int]:
        peers = self.peers()
        return sum(1 for p in peers if p.status == UP), len(peers)

    def own(self) -> set:
        """The addresses this gateway is known by."""
        return {a for a in [self.host] + self.addresses if a}


def safe_text(text: str) -> str:
    """Text from a gateway, safe to show: like render.clean, but spaces stay."""
    text = render._ESCAPE_RE.sub("", text.replace("\t", "    "))
    return "".join(c for c in text if c == " " or not unicodedata.category(c).startswith("C")).rstrip()


def peer_label(p: Peer) -> str:
    return render.clean(p.name) if p.name else p.ip


# ---------------------------------------------------------------- events


@dataclass
class Event:
    when: datetime
    label: str
    text: str
    level: str = "info"         # info, good, warn, bad
    more: List[str] = field(default_factory=list)  # further lines (a diagnosis)
    key: str = ""               # an event with the same key replaces the newest one


class EventLog:
    def __init__(self, limit: int = MAX_EVENTS) -> None:
        self.items: List[Event] = []  # newest first
        self.limit = limit
        self.scroll = 0  # rendered lines scrolled away from the top

    def add(self, e: Event) -> None:
        if e.key and self.items and self.items[0].key == e.key:
            self.items[0] = e
        else:
            self.items.insert(0, e)
            del self.items[self.limit:]


def _cookies(p: Peer | None) -> set:
    return {sa.cookies for sa in p.ike_sas} if p else set()


def _spis(p: Peer | None) -> set:
    return {t.out_spi for t in p.tunnels if t.out_spi} if p else set()


def diff_events(old: Snapshot | None, new: Snapshot) -> List[Tuple[str, str]]:
    """(level, text) for what changed between two refreshes of one gateway."""
    if old is None:
        return []
    out = []
    before = {p.ip: p for p in old.peers}
    for p in new.peers:
        name = peer_label(p)
        o = before.pop(p.ip, None)
        if o is None:
            if p.status != DOWN:
                out.append(("good" if p.status == UP else "warn", f"{name} is {p.status}"))
            continue
        if p.status != o.status:
            if p.status == UP:
                out.append(("good", f"{name} is UP"))
            elif p.status == DOWN:
                out.append(("bad", f"{name} went DOWN"))
            else:
                out.append(("warn", f"{name} is {p.status} (was {o.status})"))
        elif _cookies(p) and _cookies(o) and not (_cookies(p) & _cookies(o)):
            out.append(("info", f"{name}: new IKE SA (renegotiated)"))
        elif _cookies(p) - _cookies(o) and _cookies(o):
            out.append(("info", f"{name}: new IKE SA (rekeyed)"))
        if p.status == o.status and len(p.tunnels) != len(o.tunnels):
            out.append(("info", f"{name}: tunnels {len(o.tunnels)} -> {len(p.tunnels)}"))
    for o in before.values():
        if o.status != DOWN:
            out.append(("bad", f"{peer_label(o)} is no longer listed"))
    return out


def reset_effect(ipsec_only: bool, before: Peer | None, after: Peer | None) -> Tuple[str, str]:
    """(level, text): what a reset changed, from the refresh after it."""
    parts = []
    changed = False
    if not ipsec_only and _cookies(before):
        if not _cookies(after):
            parts.append("IKE SA gone")
            changed = True
        elif _cookies(after) & _cookies(before):
            parts.append("IKE SA unchanged")
        else:
            parts.append("new IKE SA")
            changed = True
    if _spis(before):
        if not _spis(after):
            parts.append("IPsec SAs gone")
            changed = True
        elif _spis(after) == _spis(before):
            parts.append("IPsec SAs unchanged")
        elif _spis(after) & _spis(before):
            parts.append("some IPsec SAs replaced")
            changed = True
        else:
            parts.append("new IPsec SAs")
            changed = True
    dead = [t for t in after.tunnels if t.note] if after else []
    if dead:
        return "warn", ", ".join(parts + [f"a dead tunnel is left: {dead[0].note}"])
    if not parts:
        return "info", "there were no SAs to delete"
    if not changed:
        return "warn", "reset had no visible effect (" + ", ".join(parts) + ")"
    return "good", ", ".join(parts)


# ---------------------------------------------------------------- other end


def other_end(tabs: List[Tab], tab: Tab, peer: Peer) -> Tuple[str, str] | None:
    """(level, text) about the selected peer as seen from its own tab, if it has one."""
    for other in tabs:
        if other is tab or peer.ip not in other.own():
            continue
        label = other.label
        if other.error or other.snap is None:
            return "bad", f"other end ({label}): x unreachable"
        mine = tab.own()
        theirs = next((p for p in other.snap.peers if p.ip in mine), None)
        a, b = _cookies(peer), _cookies(theirs)
        if not b:
            return "bad" if a else "warn", f"other end ({label}): o no SA"
        if a & b:
            return "good", f"other end ({label}): * same SA"
        return "warn", f"other end ({label}): ~ different SA"
    return None


# ---------------------------------------------------------------- the app


@dataclass
class Confirm:
    prompt: str
    action: Callable[[], None]


class App:
    def __init__(self, tabs: List[Tab], transport: Transport | None = None,
                 interval: int = MIN_REFRESH, spawn=spawn_thread,
                 clock=time.monotonic, wall=datetime.now, names=None) -> None:
        if not tabs:
            raise ValueError("no gateways")
        self.tabs = tabs
        self.current = 0
        self.transport = transport or Transport()
        self.interval = max(MIN_REFRESH, min(MAX_REFRESH, int(interval)))
        self.spawn = spawn
        self.clock = clock
        self.wall = wall
        self.names = names  # a NameCache, or None
        self.events = EventLog()
        self.inbox: "queue.Queue" = queue.Queue()
        self.next_round = 0.0
        self.confirm: Confirm | None = None
        self.help = False
        self.flash = ""
        self.flash_until = 0.0
        self.quitting = False
        self.quit_deadline = 0.0
        self.done = False
        self.exit_messages: List[str] = []
        self.closed = False
        self.detail_width = 76  # set by layout, for wrapping

    # ------------------------------------------------ plumbing

    @property
    def tab(self) -> Tab:
        return self.tabs[self.current]

    def post(self, fn: Callable[[], None]) -> None:
        """From any thread: run fn on the UI thread at the next tick."""
        self.inbox.put(fn)

    def event(self, label: str, text: str, level: str = "info", more=None, key: str = "") -> None:
        self.events.add(Event(self.wall(), label, render.clean(text), level,
                              [safe_text(x) for x in (more or [])], key))

    def say(self, text: str) -> None:
        self.flash = text
        self.flash_until = self.clock() + FLASH_SECONDS

    def start(self) -> None:
        """First round: the gateways that have no data yet."""
        for tab in self.tabs:
            if tab.snap is None and not tab.error:
                self.refresh_tab(tab)
        self.next_round = self.clock() + self.interval

    def drain(self) -> None:
        while True:
            try:
                fn = self.inbox.get_nowait()
            except queue.Empty:
                break
            fn()

    def tick(self) -> None:
        self.drain()
        now = self.clock()
        if self.flash and now >= self.flash_until:
            self.flash = ""
        for tab in self.tabs:
            d = tab.debug
            if d and d.phase == ON and d.timer.left(now) <= 0:
                self._stop_debug(tab)  # the gateway ends it too; this is belt and braces
        if self.quitting:
            if not any(t.debug for t in self.tabs) or now >= self.quit_deadline:
                self._finish_quit()
            return
        if now >= self.next_round:
            self.refresh_round()
        self.drain()

    @property
    def refreshing(self) -> bool:
        return any(t.refreshing for t in self.tabs)

    # ------------------------------------------------ refresh

    def refresh_round(self) -> None:
        for tab in self.tabs:
            if not tab.refreshing:  # still busy with the last round: skipped
                self.refresh_tab(tab)
        self.next_round = self.clock() + self.interval

    def refresh_tab(self, tab: Tab) -> None:
        if tab.refreshing:
            tab.refresh_again = True
            return
        tab.refreshing = True
        tab.fetches += 1
        number = tab.fetches

        def work() -> None:
            try:
                raw = self.transport.fetch(tab.target)
            except (CollectError, OSError, ValueError) as e:
                result = (None, None, str(e))
            else:
                try:
                    snap = build(raw)
                    addresses = own_addresses(split_sections(raw).get("addresses", ""))
                    result = (snap, addresses, None)
                except Exception as e:  # a parsing bug must not stop the screen
                    result = (None, None, f"internal error: {type(e).__name__}: {e}")
            self.post(lambda: self._refreshed(tab, number, *result))

        self.spawn(work)

    def _refreshed(self, tab: Tab, number: int, snap, addresses, error) -> None:
        tab.refreshing = False
        if error is None:
            snap.source = "local" if tab.local else "ssh"
            if self.names is not None:
                try:
                    self.names.apply(snap)
                except Exception:
                    pass  # the name cache is a convenience only
            self.apply(tab, snap, addresses)
        else:
            if not tab.error and tab.snap is not None:
                self.event(tab.label, f"unreachable: {error}", "bad")
            elif not tab.error:
                self.event(tab.label, f"cannot collect: {error}", "bad")
            tab.error = error
        if tab.reset_check and number >= tab.reset_check[0]:
            self._report_reset(tab)
        if tab.refresh_again:
            tab.refresh_again = False
            self.refresh_tab(tab)

    def apply(self, tab: Tab, snap: Snapshot, addresses=None) -> None:
        """A good refresh: events for what changed, then show it."""
        if tab.error and tab.snap is not None:
            self.event(tab.label, "reachable again", "good")
        tab.error = ""
        for level, text in diff_events(tab.snap, snap):
            self.event(tab.label, text, level)
        tab.snap = snap
        tab.hostname = snap.gateway
        if addresses:
            tab.addresses = list(addresses)
        tab.last_ok = self.wall()
        tab.selected()

    # ------------------------------------------------ keys

    def key(self, action: str) -> None:
        if self.quitting:
            if action in ("q", "ctrl-c"):
                self._finish_quit()  # asked twice: go now; the gateways switch debug off on their own
            return
        if self.confirm:
            c, self.confirm = self.confirm, None
            if action in ("y", "Y"):
                c.action()
            else:
                self.say("cancelled")
            return
        if self.help:
            self.help = False
            if action not in ("q", "ctrl-c"):
                return
        handler = {
            "left": lambda: self._move_tab(-1), "right": lambda: self._move_tab(1),
            "up": lambda: self._move_peer(-1), "down": lambda: self._move_peer(1),
            "home": lambda: self.tab.select(0), "end": lambda: self.tab.select(len(self.tab.peers()) - 1),
            "f5": self._refresh_now, " ": self._refresh_now,
            "+": lambda: self._interval(REFRESH_STEP), "-": lambda: self._interval(-REFRESH_STEP),
            "r": lambda: self._ask_reset(False), "R": lambda: self._ask_reset(True),
            "d": self._debug_press, "D": lambda: self._debug_off_key(),
            "enter": self._diagnose,
            "pgup": lambda: self._scroll(-1), "pgdn": lambda: self._scroll(1),
            "?": self._help, "q": self.quit, "ctrl-c": self.quit,
        }.get(action)
        if handler:
            handler()

    def _move_tab(self, step: int) -> None:
        self.current = (self.current + step) % len(self.tabs)

    def _move_peer(self, step: int) -> None:
        tab = self.tab
        if tab.selected() is not None:
            tab.select(tab.selected_index + step)

    def _refresh_now(self) -> None:
        if self.refreshing:
            self.say("a refresh is running")
            return
        self.refresh_round()

    def _interval(self, step: int) -> None:
        self.interval = max(MIN_REFRESH, min(MAX_REFRESH, self.interval + step))
        self.next_round = min(self.next_round, self.clock() + self.interval)
        self.say(f"refresh every {self.interval}s")

    def _scroll(self, pages: int) -> None:
        self.events.scroll = max(0, self.events.scroll + pages * self.events_page)

    events_page = 5  # set by layout

    def _help(self) -> None:
        self.help = True

    # ------------------------------------------------ reset

    def _ask_reset(self, ipsec_only: bool) -> None:
        tab = self.tab
        p = tab.selected()
        if p is None:
            self.say("no peer selected")
            return
        if tab.busy:
            self.say(f"{tab.label} is busy ({tab.busy})")
            return
        try:
            ip = checked_ipv4(p.ip)
        except ValueError:
            self.say(f"cannot reset {p.ip}: not an IPv4 address")
            return
        name = peer_label(p)
        if ipsec_only:
            prompt = f"Reset IPsec SAs of {name} ({ip}) on {tab.label}? The IKE SA stays. y/n"
        else:
            prompt = f"Reset {name} ({ip}) on {tab.label}? IKE and IPsec SAs. y/n"
        self.confirm = Confirm(prompt, lambda: self._reset(tab, ip, name, ipsec_only))

    def _reset(self, tab: Tab, ip: str, name: str, ipsec_only: bool) -> None:
        before = next((p for p in tab.peers() if p.ip == ip), None)
        command = f"vpn tu del {'ipsec ' if ipsec_only else ''}{ip}"
        tab.busy = "resetting"
        self.event(tab.label, f"{name}: {command}")

        def work() -> None:
            try:
                out, error = self.transport.reset(tab.target, ip, ipsec_only), None
            except (CollectError, OSError, ValueError) as e:
                out, error = "", str(e)
            self.post(lambda: self._reset_done(tab, ip, name, ipsec_only, before, out, error))

        self.spawn(work)

    def _reset_done(self, tab, ip, name, ipsec_only, before, out, error) -> None:
        tab.busy = ""
        if error:
            self.event(tab.label, f"{name}: reset failed: {error}", "bad")
            return
        if out:
            self.event(tab.label, f"{name}: vpn tu said: {out.splitlines()[0]}",
                       more=out.splitlines()[1:])
        # The refresh after this one shows what the reset did.
        tab.reset_check = (tab.fetches + 1, ipsec_only, ip, name, before)
        self.refresh_tab(tab)

    def _report_reset(self, tab: Tab) -> None:
        _, ipsec_only, ip, name, before = tab.reset_check
        tab.reset_check = None
        if tab.error:
            self.event(tab.label, f"{name}: cannot tell what the reset did: {tab.error}", "warn")
            return
        after = next((p for p in tab.peers() if p.ip == ip), None)
        level, text = reset_effect(ipsec_only, before, after)
        self.event(tab.label, f"{name}: {'IPsec ' if ipsec_only else ''}reset: {text}", level)

    # ------------------------------------------------ diagnose

    def _diagnose(self) -> None:
        tab = self.tab
        p = tab.selected()
        if p is None:
            self.say("no peer selected")
            return
        if tab.busy:
            self.say(f"{tab.label} is busy ({tab.busy})")
            return
        tab.busy = "diagnosing"
        name = peer_label(p)
        self.event(tab.label, f"diagnosing {name}...")

        def work() -> None:
            try:
                raw = self.transport.diagnose(tab.target, p.ip)
                lines, error = self._decode(raw, p), None
            except (CollectError, OSError, ValueError) as e:
                lines, error = [], str(e)
            except Exception as e:
                lines, error = [], f"internal error: {type(e).__name__}: {e}"
            self.post(lambda: self._diagnosed(tab, name, lines, error, "diagnosis"))

        self.spawn(work)

    @staticmethod
    def _decode(raw: str, p: Peer) -> List[str]:
        from .diagnose import diagnose
        try:
            d = diagnose(raw, p.ip)
        except LookupError as e:
            if isinstance(e, (KeyError, IndexError)):
                raise
            return [str(e)]
        return render.diagnosis(d, width=None).splitlines()

    def _diagnosed(self, tab: Tab, name: str, lines, error, what: str) -> None:
        if what == "diagnosis":
            tab.busy = ""
        if error:
            self.event(tab.label, f"{name}: {what} failed: {error}", "bad")
            return
        level = "good" if lines and lines[0].rstrip().endswith(f"  {UP}") else "warn"
        self.event(tab.label, f"{what} of {name}:", level, more=lines)

    # ------------------------------------------------ debug

    def _debug_press(self) -> None:
        tab = self.tab
        d = tab.debug
        now = self.clock()
        if d is None:
            d = tab.debug = Debug()
            self.event(tab.label, "switching debug on (IKE trace and VPN daemon, all peers)", "warn")
            self._start_debug(tab, d)
            return
        if d.phase == STOPPING or d.stop_wanted:
            self.say("debug is being switched off")
            return
        if not d.timer.press():
            self.say(f"debug is at its limit ({clock_text(DEBUG_MAX)} in all)")
            return
        if d.phase == ON:
            d.session.extend(int(math.ceil(d.timer.left(now))))
        self.event(tab.label, f"debug extended: {clock_text(d.timer.left(now))} left"
                   + (" (max)" if d.timer.at_max else ""), "warn", key=f"extend:{tab.label}")

    def _start_debug(self, tab: Tab, d: Debug) -> None:
        seconds = d.timer.requested

        def started(session) -> None:
            self.post(lambda: self._debug_started(tab, d, session))

        def finished(session) -> None:
            self.post(lambda: self._debug_finished(tab, d, session))

        def work() -> None:
            try:
                session = self.transport.debug(tab.target, seconds, started, finished)
            except (CollectError, OSError, ValueError) as e:
                msg = str(e)
                self.post(lambda: self._debug_failed(tab, d, msg))
                return
            if self.closed:  # the screen is gone already
                session.close()
            self.post(lambda: self._debug_session(tab, d, session))

        self.spawn(work)

    def _debug_session(self, tab: Tab, d: Debug, session) -> None:
        if d.session is None:
            d.session = session
        if d.stop_wanted:
            session.stop()

    def _debug_failed(self, tab: Tab, d: Debug, msg: str) -> None:
        if tab.debug is d:
            tab.debug = None
        self.event(tab.label, f"debug not started: {msg}", "bad")

    def _debug_started(self, tab: Tab, d: Debug, session) -> None:
        if d.session is None:
            d.session = session
        if d.phase != STARTING:
            return
        now = self.clock()
        d.timer.start(now)
        d.phase = ON
        if d.stop_wanted:
            self._stop_debug(tab)
            return
        if d.timer.requested != DEBUG_STEP:  # pressed again while it was starting
            session.extend(int(math.ceil(d.timer.left(now))))
        problems = [p for p in capture_problems(session.raw) if "was on" in p]
        self.event(tab.label, f"debug is ON for {clock_text(d.timer.left(now))}: send traffic now",
                   "warn", more=problems)

    def _debug_off_key(self) -> None:
        tab = self.tab
        if tab.debug is None:
            self.say("debug is not on here")
            return
        self._stop_debug(tab)

    def _stop_debug(self, tab: Tab) -> None:
        d = tab.debug
        if d is None or d.phase == STOPPING:
            return
        d.phase = STOPPING
        d.stop_wanted = True
        if d.session is not None:
            d.session.stop()

    def _debug_finished(self, tab: Tab, d: Debug, session) -> None:
        if d.session is None:
            d.session = session
        if tab.debug is d:
            tab.debug = None
        raw = session.raw
        if session.confirmed_off:
            self.event(tab.label, "debug off (confirmed)", "good")
        elif "debug" not in split_sections(raw) and not session.started:
            self.event(tab.label, f"debug did not start: {session.error() or 'no answer'}", "bad")
            return
        else:
            why = session.error()
            self.event(tab.label, "could not confirm that debug is off" + (f" ({why})" if why else "")
                       + f"; on the gateway run: {STOP_COMMANDS}", "bad",
                       more=capture_problems(raw))
            self.exit_messages.append(
                f"warning: could not confirm that VPN debug is off on {tab.label}. The gateway is set "
                f"to switch it off by itself; to be sure, run there: {STOP_COMMANDS}")
        if d.quitting or session.error():
            return
        p = tab.selected()
        if p is None:
            return
        name = peer_label(p)

        def work() -> None:
            try:
                lines, error = self._decode(raw, p), None
            except Exception as e:
                lines, error = [], f"{type(e).__name__}: {e}"
            self.post(lambda: self._diagnosed(tab, name, lines, error, "debug diagnosis"))

        self.spawn(work)

    # ------------------------------------------------ quit

    def quit(self) -> None:
        active = [t for t in self.tabs if t.debug]
        if not active:
            self.done = True
            return
        self.quitting = True
        self.quit_deadline = self.clock() + QUIT_WAIT
        for tab in active:
            tab.debug.quitting = True
            self._stop_debug(tab)

    def _finish_quit(self) -> None:
        for tab in self.tabs:
            d = tab.debug
            if d is None:
                continue
            if d.session is not None:
                d.session.close()  # the gateway takes this as the client gone: debug off
            self.exit_messages.append(
                f"warning: VPN debug on {tab.label} was not confirmed off before quitting. The "
                f"gateway is set to switch it off by itself; to be sure, run there: {STOP_COMMANDS}")
        self.done = True

    def close(self) -> None:
        """Whatever happens: no debug session may stay open."""
        self.closed = True
        try:
            self.drain()
        except Exception:
            pass
        for tab in self.tabs:
            if tab.debug and tab.debug.session is not None:
                tab.debug.session.close()


# ---------------------------------------------------------------- layout

Span = Tuple[str, str]  # (text, style)
Row = List[Span]

UNICODE = {
    "tl": "┌", "tr": "┐", "bl": "└", "br": "┘", "h": "─", "v": "│", "lt": "├", "rt": "┤",
    "up": "●", "part": "◐", "down": "○", "fail": "✕", "wait": "…", "sel": "▶",
    "arrow": "↔", "lr": "←→", "ud": "↑↓", "more_l": "‹", "more_r": "›", "ell": "…",
}
ASCII = {
    "tl": "+", "tr": "+", "bl": "+", "br": "+", "h": "-", "v": "|", "lt": "+", "rt": "+",
    "up": "*", "part": "~", "down": "o", "fail": "x", "wait": ".", "sel": ">",
    "arrow": "<->", "lr": "<- ->", "ud": "^v", "more_l": "<", "more_r": ">", "ell": "~",
}
# Marks inside texts built before the style is known (other_end).
_TEXT_MARKS = {" * ": "up", " ~ ": "part", " o ": "down", " x ": "fail"}

STATUS_MARK = {UP: ("up", "good"), PARTIAL: ("part", "warn"), IKE_ONLY: ("part", "warn"),
               DOWN: ("down", "bad")}


def _fit(text: str, width: int, g: dict) -> str:
    """text cut to width (with a mark where it was cut), or padded to it."""
    if width <= 0:
        return ""
    if len(text) > width:
        return text[:max(0, width - len(g["ell"]))] + g["ell"][:width]
    return text + " " * (width - len(text))


class Screen:
    """Rows of exactly ``width`` characters, built left to right."""

    def __init__(self, width: int, g: dict) -> None:
        self.width = width
        self.g = g
        self.rows: List[Row] = []

    def line(self, spans: Row, fill: str = "normal") -> None:
        out: Row = []
        used = 0
        for text, style in spans:
            room = self.width - used
            if room <= 0:
                break
            if len(text) > room:
                text = _fit(text, room, self.g)
            out.append((text, style))
            used += len(text)
        if used < self.width:
            out.append((" " * (self.width - used), fill))
        self.rows.append(out)

    def boxed(self, spans: Row, fill: str = "normal") -> None:
        """A row inside the frame: │ spans │."""
        inner = self.width - 2
        fitted: Row = []
        used = 0
        for text, style in spans:
            room = inner - used
            if room <= 0:
                break
            if len(text) > room:
                text = _fit(text, room, self.g)
            fitted.append((text, style))
            used += len(text)
        if used < inner:
            fitted.append((" " * (inner - used), fill))
        self.rows.append([(self.g["v"], "border")] + fitted + [(self.g["v"], "border")])

    def rule(self, left: str, title: str = "", right_text: str = "", right: str = "rt",
             title_style: str = "title") -> None:
        g = self.g
        head = f"{g[left]} {title} " if title else g[left]
        tail = f" {right_text} {g[right]}" if right_text else g[right]
        fill = self.width - len(head) - len(tail)
        if fill < 1:
            head = _fit(head, max(1, self.width - len(tail) - 1), g)
            fill = self.width - len(head) - len(tail)
        spans: Row = [(g[left], "border")]
        if title:
            spans += [(head[1:], title_style)]
        spans += [(g["h"] * max(fill, 0), "border")]
        if right_text:
            spans += [(tail[:-1], "title"), (g[right], "border")]
        else:
            spans += [(g[right], "border")]
        self.rows.append(spans)


def _tab_spans(app: App, tab: Tab, now: float, g: dict) -> Row:
    if tab.error:
        mark, style = g["fail"], "bad"
    elif tab.snap is None:
        mark, style = g["wait"], "dim"
    elif tab.snap.all_up:
        mark, style = g["up"], "good"
    else:
        mark, style = g["part"], "warn"
    up, total = tab.counts()
    spans: Row = [(f"{tab.label} ", "tab"), (mark, style)]
    if tab.snap is not None:
        spans.append((f" {up}/{total}", "tab"))
    d = tab.debug
    if d:
        if d.phase == ON:
            text = f" debug {g['up']} {clock_text(d.timer.left(now))}" + (" max" if d.timer.at_max else "")
        else:
            text = f" debug {g['wait']}"
        spans.append((text, "debug"))
    return spans


def _tab_bar(app: App, width: int, now: float, g: dict) -> Row:
    items = []
    for i, tab in enumerate(app.tabs):
        spans = _tab_spans(app, tab, now, g)
        if i == app.current:
            spans = [("[", "tab_current")] + [(t, "tab_current" if s == "tab" else s) for t, s in spans] \
                + [("]", "tab_current")]
        else:
            spans = [(" ", "tab")] + spans + [(" ", "tab")]
        items.append(spans)
    sizes = [sum(len(t) for t, _ in it) for it in items]
    gap = 2
    # Show a run of tabs that includes the current one; scroll as little as possible.
    first = 0
    while True:
        used, last = 1, first
        while last < len(items) and used + sizes[last] + (gap if last > first else 0) <= width - 2:
            used += sizes[last] + (gap if last > first else 0)
            last += 1
        if last == first:  # one tab wider than the bar: show it cut
            last = first + 1
        if app.current < last or first >= app.current:
            break
        first += 1
    row: Row = [(g["more_l"] if first > 0 else " ", "dim")]
    for i in range(first, last):
        if i > first:
            row.append((" " * gap, "normal"))
        row += items[i]
    if last < len(items):
        row.append((" " + g["more_r"], "dim"))
    return row


def _gateway_header(app: App, tab: Tab, g: dict) -> Row:
    snap = tab.snap
    left = f"{tab.label} ({'local' if tab.local else 'ssh'})"
    if snap and snap.version:
        left += f" {render.clean(snap.version)}"
    if tab.host and tab.host != tab.label:
        left += f" {tab.host}"
    spans: Row = [(" " + left, "header")]
    if tab.busy:
        spans.append((f"  {tab.busy}{g['ell']}", "warn"))
    if tab.error:
        last = f"last ok {tab.last_ok:%H:%M:%S}" if tab.last_ok else "no data yet"
        spans.append((f"  {'stale' if snap else 'unreachable'} ({last}): {render.clean(tab.error)}", "bad"))
        return spans
    if snap is None:
        spans.append(("  waiting for the first refresh" + g["ell"], "dim"))
        return spans
    up, total = tab.counts()
    spans.append((f"  Peers {up}/{total}", "good" if snap.all_up else "warn"))
    if snap.local_domain:
        domain = [c for c in snap.local_domain if not c.endswith("/32")] or snap.local_domain
        spans.append((f"  Domain {', '.join(domain)}", "normal"))
    if tab.last_ok:
        spans.append((f"  at {tab.last_ok:%H:%M:%S}", "dim"))
    return spans


def _peer_columns(inner: int) -> Tuple[int, int]:
    """Widths of the name and community columns."""
    fixed = 2 + 9 + 1 + 16 + 1 + 6 + 4 + 7  # mark, status, ip, ike, tunnels, expiry; spaces
    flex = max(inner - fixed, 10)
    name = max(8, min(28, flex * 55 // 100))
    return name, max(flex - name, 0)


def _peer_row(tab: Tab, p: Peer, selected: bool, inner: int, g: dict) -> Row:
    mark, style = STATUS_MARK.get(p.status, ("down", "bad"))
    nw, cw = _peer_columns(inner)
    exp = [t.expires for t in p.tunnels if t.expires]
    expires = render._ago(min(exp) - tab.snap.now) if exp else "-"
    community = ", ".join(render.clean(c) for c in p.communities) or (
        "(not in policy)" if not p.configured else "-")
    ike = ",".join(sorted({s.version for s in p.ike_sas})) or "-"
    sel = g["sel"] if selected else " "
    rest = (f" {_fit(peer_label(p), nw, g)} {p.ip:<15} {_fit(community, cw, g)}"
            f" {_fit(ike, 5, g)} {len(p.tunnels):>3} {expires:>6}")
    row_style = "selected" if selected else "normal"
    return [(sel, "selected" if selected else "normal"), (g[mark], style),
            (f" {_fit(p.status, 8, g)}", style if not selected else "selected_" + style),
            (rest, row_style)]


def _wrap(text: str, width: int, indent: int) -> List[str]:
    if width <= indent + 4:
        return [text[:width]]
    return textwrap.wrap(text, width, subsequent_indent=" " * indent, break_long_words=True,
                         break_on_hyphens=False) or [""]


def _event_lines(app: App, width: int) -> List[Tuple[str, str]]:
    out = []
    lw = max([len(t.label) for t in app.tabs] + [4])
    lw = min(lw, 14)
    for e in app.events.items:
        head = f"{e.when:%H:%M:%S} {_fit(e.label, lw, ASCII).rstrip():<{lw}} "
        first = _wrap(head + e.text, width, len(head))
        out += [(line, e.level) for line in first]
        for more in e.more:
            out += [(line, e.level if e.level == "bad" else "normal")
                    for line in _wrap(" " * len(head) + more, width, len(head) + 10)]
    return out


def _keep_indent(line: str) -> str:
    """render.clean, which also folds spaces, but keeping the indent."""
    text = render.clean(line)
    return " " * (len(line) - len(line.lstrip(" "))) + text if text else ""


def _detail_lines(app: App, tab: Tab, inner: int, g: dict) -> List[Tuple[str, str]]:
    p = tab.selected()
    if tab.snap is None:
        return []
    if p is None:
        return [("  No site-to-site VPN peers are configured or active.", "dim")]
    out: List[Tuple[str, str]] = []
    mark, style = STATUS_MARK.get(p.status, ("down", "bad"))
    head = f"  {g[mark]} {p.status}  {p.ip}"
    other = other_end(app.tabs, tab, p)
    if other:
        level, text = other
        for k, v in _TEXT_MARKS.items():
            text = text.replace(k, f" {g[v]} ")
        out.append((head + "   " + text, level if level != "info" else style))
    else:
        out.append((head, style))
    for line in render.peer_detail(tab.snap, p, inner - 1, arrow=g["arrow"]):
        out.append((_keep_indent(line), "normal"))
    return out


KEYS_HELP = [
    ("lr", "previous / next gateway"),
    ("ud", "select a peer (Home, End: first, last)"),
    ("F5, Space", "refresh all gateways now"),
    ("+ / -", "refresh interval up / down (10 s at least)"),
    ("r", "reset its IKE and IPsec SAs: vpn tu del IP (asks first)"),
    ("R", "reset its IPsec SAs only: vpn tu del ipsec IP (asks first)"),
    ("d", "VPN debug on this gateway for 15 s; each press adds 15 s"),
    ("D", "switch debug off now"),
    ("Enter", "diagnose the selected peer (read-only)"),
    ("PgUp/PgDn", "scroll the events"),
    ("?", "this help"),
    ("q, Ctrl-C", "quit (debug is switched off first)"),
]


def layout(app: App, width: int, height: int, ascii: bool = False) -> List[Row]:
    """The whole screen as rows of (text, style) spans, each row exactly width wide."""
    g = ASCII if ascii else UNICODE
    if width < MIN_WIDTH or height < MIN_HEIGHT:
        msg = f"terminal too small (need {MIN_WIDTH}x{MIN_HEIGHT})"
        rows = [[(" " * width, "normal")] for _ in range(height)]
        if height > 0 and width > 0:
            text = msg[:width]
            pad = max(0, (width - len(text)) // 2)
            rows[height // 2] = [(" " * pad + text + " " * (width - pad - len(text)), "bad")]
        return rows

    now = app.clock()
    s = Screen(width, g)
    inner = width - 2
    tab = app.tab
    app.detail_width = inner

    if app.quitting:
        right = "switching debug off" + g["ell"]
    elif app.refreshing:
        right = f"refresh {app.interval}s  refreshing{g['ell']}"
    else:
        right = f"refresh {app.interval}s  {app.wall():%H:%M:%S}"
    s.rule("tl", f"cp-vpn {__version__}", right, right="tr")
    s.boxed(_tab_bar(app, inner, now, g))
    s.rule("lt")
    s.boxed(_gateway_header(app, tab, g))

    peers = tab.peers()
    detail = _detail_lines(app, tab, inner, g)
    avail = height - 7
    show_head = height >= 28 and peers
    if show_head:
        avail -= 1
    peers_h = min(max(len(peers), 1), max(3, avail // 3))
    detail_h = max(2, min(len(detail), avail - peers_h - 3))
    events_h = avail - peers_h - detail_h

    if show_head:
        nw, cw = _peer_columns(inner)
        s.boxed([(f"   {'STATUS':<8} {'NAME':<{nw}} {'PEER':<15} {'COMMUNITY':<{cw}} {'IKE':<5}"
                  f" {'TUN':>3} {'SA EXP':>6}", "dim")])
    sel = tab.selected_index if peers else 0
    if sel < tab.peer_top:
        tab.peer_top = sel
    elif sel >= tab.peer_top + peers_h:
        tab.peer_top = sel - peers_h + 1
    tab.peer_top = max(0, min(tab.peer_top, max(0, len(peers) - peers_h)))
    for i in range(tab.peer_top, tab.peer_top + peers_h):
        if i < len(peers):
            s.boxed(_peer_row(tab, peers[i], i == sel and tab.selected() is not None, inner, g))
        elif i == 0 and tab.snap is not None and not peers:
            s.boxed([(" No site-to-site VPN peers are configured or active.", "dim")])
        else:
            s.boxed([])

    p = tab.selected()
    s.rule("lt", f"{peer_label(p)} ({p.ip})" if p else "peer")
    for i in range(detail_h):
        if i < len(detail):
            text, style = detail[i]
            if i == detail_h - 1 and len(detail) > detail_h:
                text = text[:max(0, inner - 4)] + " " + g["ell"]
            s.boxed([(text, style)])
        else:
            s.boxed([])

    app.events_page = max(1, events_h - 1)
    lines = _event_lines(app, inner - 1)
    app.events.scroll = max(0, min(app.events.scroll, max(0, len(lines) - events_h)))
    title = "Events / diagnosis"
    if app.events.scroll:
        title += f" (scrolled {app.events.scroll}, PgUp for newer)"
    s.rule("lt", title)
    for i in range(events_h):
        k = app.events.scroll + i
        if k < len(lines):
            text, style = lines[k]
            s.boxed([(" " + text, style)])
        else:
            s.boxed([])

    if app.confirm:
        s.rule("bl", app.confirm.prompt, right="br", title_style="prompt")
    elif app.quitting:
        names = ", ".join(t.label for t in app.tabs if t.debug)
        s.rule("bl", f"switching debug off on {names}{g['ell']}  (q again: quit now)",
               right="br", title_style="prompt")
    elif app.flash:
        s.rule("bl", app.flash, right="br", title_style="prompt")
    else:
        keys = (f"{g['lr']} tab {g['ud']} peer F5 refresh r reset IKE+IPsec R IPsec d debug D off "
                "Enter diagnose ? help q quit")
        if len(keys) > width - 5:
            keys = (f"{g['lr']} tab {g['ud']} peer F5 refresh r/R reset d/D debug "
                    "Enter diag ? help q quit")
        s.rule("bl", keys, right="br", title_style="key")

    rows = s.rows
    if app.help:
        rows = _help_box(rows, width, height, g)
    if ascii:
        rows = [[(t.encode("ascii", "replace").decode("ascii"), st) for t, st in r] for r in rows]
    return rows


def _help_box(rows: List[Row], width: int, height: int, g: dict) -> List[Row]:
    keys = [(g[k] if k in g else k, text) for k, text in KEYS_HELP]
    kw = max(len(k) for k, _ in keys)
    body = [f" {k:<{kw}}  {text} " for k, text in keys] + ["", " Any key closes this help. "]
    bw = min(width - 4, max(len(b) for b in body) + 2)
    top = max(1, (height - len(body) - 2) // 2)
    left = max(0, (width - bw) // 2)
    box = [g["tl"] + " Keys " + g["h"] * (bw - 8) + g["tr"]]
    box += [g["v"] + _fit(b, bw - 2, g) + g["v"] for b in body]
    box.append(g["bl"] + g["h"] * (bw - 2) + g["br"])
    out = list(rows)
    for i, text in enumerate(box):
        y = top + i
        if y >= height:
            break
        out[y] = [(" " * left, "normal"), (text, "help"), (" " * (width - left - len(text)), "normal")]
    return out


def screen_text(rows: List[Row]) -> str:
    """The screen as plain text, for tests and CP_VPN_TUI_DUMP."""
    return "\n".join("".join(t for t, _ in r) for r in rows)
