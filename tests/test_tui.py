# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""The tui's logic and layout, with a fake transport, clock and threads."""
from __future__ import annotations

import copy
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from cp_vpn import tui
from cp_vpn.collect import MARKER, STOP_COMMANDS, CollectError, Target, _confirmed_off, split_sections
from cp_vpn.model import DOWN, build
from cp_vpn.tui import (App, DebugTimer, Tab, diff_events, layout, other_end, reset_effect,
                        screen_text)

FIX = Path(__file__).resolve().parent / "fixtures"
GW01, GW03, R8220 = "10.50.103.103", "10.50.103.131", "10.50.104.144"
RAW = {GW01: (FIX / "r82_mesh.txt").read_text(), GW03: (FIX / "r8120_mesh.txt").read_text(),
       R8220: (FIX / "r8220_mesh.txt").read_text()}
LABELS = {GW01: "gw-01", GW03: "gw-03", R8220: "gwr8220"}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def wall(self):
        return datetime(2026, 12, 20, 22, 41, 7) + timedelta(seconds=self.t - 1000)


DEBUG_ON = f"{MARKER} debug\non vpnd: confirmed\nikeon vpnd: confirmed\nwaiting: 15\n"
DEBUG_OFF = "ended: time\nikeoff vpnd: confirmed\noff vpnd: confirmed\n"
DEBUG_NOT_OFF = "ended: time\nikeoff vpnd: not confirmed\noff vpnd: not confirmed\n"


class FakeSession:
    def __init__(self, target, seconds, on_started, on_finished):
        self.target, self.seconds = target, seconds
        self.on_started, self.on_finished = on_started, on_finished
        self.sent, self.closed, self.started, self.raw = [], False, False, ""

    def extend(self, left):
        self.sent.append(f"left {left}")

    def stop(self):
        self.sent.append("off")

    def close(self):
        self.closed = True

    @property
    def confirmed_off(self):
        debug = split_sections(self.raw).get("debug")
        return debug is not None and _confirmed_off(debug)

    def error(self):
        return "" if f"{MARKER} end" in self.raw else "connection closed"

    def go_on(self):
        self.started = True
        self.raw = DEBUG_ON
        self.on_started(self)

    def finish(self, off=DEBUG_OFF, complete=True):
        self.raw += off
        if complete:
            self.raw += RAW[self.target.host] + f"{MARKER} end\n"
        self.on_finished(self)


class FakeTransport(tui.Transport):
    def __init__(self):
        self.raws = dict(RAW)
        self.fetches, self.resets, self.diagnosed, self.sessions = [], [], [], []

    def fetch(self, t):
        self.fetches.append(t.host)
        r = self.raws[t.host]
        if isinstance(r, Exception):
            raise r
        return r

    def reset(self, t, ip, ipsec_only):
        self.resets.append((t.host, ip, ipsec_only))
        return ""

    def diagnose(self, t, ip):
        self.diagnosed.append((t.host, ip))
        return self.raws[t.host]

    def debug(self, t, seconds, on_started, on_finished):
        s = FakeSession(t, seconds, on_started, on_finished)
        self.sessions.append(s)
        return s


class Deferred:
    """A spawn that runs the work only when told to."""

    def __init__(self):
        self.jobs = []

    def __call__(self, fn):
        self.jobs.append(fn)

    def run(self):
        jobs, self.jobs = self.jobs, []
        for fn in jobs:
            fn()

    def run_last(self):
        self.jobs.pop()()


def make_app(hosts=(GW01, GW03, R8220), spawn=None, transport=None, start=True):
    clock = Clock()
    tabs = [Tab(LABELS.get(h, h), Target(h, "admin", batch=True), host=h) for h in hosts]
    app = App(tabs, transport or FakeTransport(), spawn=spawn or (lambda fn: fn()),
              clock=clock, wall=clock.wall)
    app.clock_obj = clock
    if start:
        app.start()
        app.tick()
    return app


def changed(host, edit):
    snap = build(RAW[host])
    edit(snap)
    return snap


def text(app, w=100, h=35, ascii=False):
    return screen_text(layout(app, w, h, ascii))


class DebugTimerTests(unittest.TestCase):
    def test_four_quick_presses_are_a_minute(self):
        t = DebugTimer()
        for _ in range(3):
            t.press()
        t.start(100)
        self.assertEqual(t.left(100), 60)
        self.assertEqual(t.left(130), 30)

    def test_presses_while_on_add_15(self):
        t = DebugTimer()
        t.start(100)
        self.assertEqual(t.left(110), 5)
        t.press()
        self.assertEqual(t.left(110), 20)

    def test_never_below_zero(self):
        t = DebugTimer()
        t.start(0)
        self.assertEqual(t.left(1000), 0)

    def test_limit(self):
        t = DebugTimer()
        presses = [t.press() for _ in range(50)]
        self.assertEqual(t.requested, tui.DEBUG_MAX)
        self.assertEqual(tui.DEBUG_MAX, 600)
        self.assertTrue(t.at_max)
        self.assertFalse(presses[-1])
        self.assertEqual(presses.count(True), 39)

    def test_clock_text(self):
        self.assertEqual(tui.clock_text(47), "0:47")
        self.assertEqual(tui.clock_text(46.2), "0:47")
        self.assertEqual(tui.clock_text(600), "10:00")


class RefreshTests(unittest.TestCase):
    def test_start_refreshes_every_gateway_once(self):
        app = make_app()
        self.assertEqual(sorted(app.transport.fetches), sorted([GW01, GW03, R8220]))
        self.assertEqual([t.snap.gateway for t in app.tabs], ["gw-01", "gw-03", "gwr8220"])

    def test_every_interval(self):
        app = make_app()
        app.clock_obj.t += 9
        app.tick()
        self.assertEqual(len(app.transport.fetches), 3)
        app.clock_obj.t += 1
        app.tick()
        self.assertEqual(len(app.transport.fetches), 6)

    def test_interval_bounds(self):
        app = make_app()
        self.assertEqual(app.interval, 10)
        app.key("-")
        self.assertEqual(app.interval, 10)
        app.key("+")
        self.assertEqual(app.interval, 15)
        for _ in range(100):
            app.key("+")
        self.assertEqual(app.interval, tui.MAX_REFRESH)
        self.assertEqual(App(app.tabs, interval=3).interval, 10)

    def test_no_overlap(self):
        spawn = Deferred()
        app = make_app(spawn=spawn)
        self.assertEqual(len(spawn.jobs), 3)
        self.assertTrue(app.refreshing)
        app.key("f5")
        self.assertEqual(len(spawn.jobs), 3)
        self.assertIn("refresh is running", app.flash)
        app.clock_obj.t += 10
        app.tick()  # the round comes, but every gateway is still busy
        self.assertEqual(len(spawn.jobs), 3)
        self.assertIn("refreshing", text(app).splitlines()[0])
        spawn.run()
        app.tick()
        self.assertFalse(app.refreshing)
        app.key(" ")
        self.assertEqual(len(spawn.jobs), 3)

    def test_f5_restarts_the_timer(self):
        app = make_app()
        app.clock_obj.t += 7
        app.key("f5")
        app.tick()
        self.assertEqual(len(app.transport.fetches), 6)
        app.clock_obj.t += 9
        app.tick()
        self.assertEqual(len(app.transport.fetches), 6)
        app.clock_obj.t += 1
        app.tick()
        self.assertEqual(len(app.transport.fetches), 9)

    def test_unreachable_and_back(self):
        app = make_app()
        app.transport.raws[GW03] = CollectError("could not collect from admin@10.50.103.131: timeout")
        app.key("f5")
        app.tick()
        tab = app.tabs[1]
        self.assertIn("timeout", tab.error)
        self.assertIsNotNone(tab.snap)  # the last good data stays, marked stale
        self.assertEqual(app.events.items[0].text,
                         "unreachable: could not collect from admin@10.50.103.131: timeout")
        app.current = 1
        self.assertIn("stale (last ok 22:41:07)", text(app))
        app.transport.raws[GW03] = RAW[GW03]
        app.clock_obj.t += 10
        app.tick()
        app.tick()
        self.assertEqual(tab.error, "")
        self.assertEqual(app.events.items[0].text, "reachable again")

    def test_never_reached(self):
        transport = FakeTransport()
        transport.raws[GW03] = CollectError("Permission denied")
        app = make_app(transport=transport)
        self.assertIsNone(app.tabs[1].snap)
        self.assertIn("cannot collect: Permission denied", [e.text for e in app.events.items])
        app.current = 1
        self.assertIn("unreachable (no data yet): Permission denied", text(app))

    def test_parse_bug_does_not_stop_the_screen(self):
        transport = FakeTransport()
        transport.raws[GW03] = f"{MARKER} clock\nnot a clock\n{MARKER} end\n"
        app = make_app(transport=transport)
        self.assertIn("internal error", app.tabs[1].error)

    def test_names_are_applied_on_the_ui_thread(self):
        seen = []

        class Names:
            def apply(self, snap):
                seen.append(snap.gateway)

        app = make_app(start=False)
        app.names = Names()
        app.start()
        app.tick()
        self.assertEqual(sorted(seen), ["gw-01", "gw-03", "gwr8220"])

    def test_addresses_are_learned(self):
        transport = FakeTransport()
        transport.raws[GW03] = RAW[GW03].replace(
            f"{MARKER} end", f"{MARKER} addresses\n2: eth1    inet 10.50.193.1/24 scope global eth1\n"
                             f"{MARKER} end")
        app = make_app(transport=transport)
        self.assertEqual(app.tabs[1].addresses, ["10.50.193.1"])
        self.assertEqual(app.tabs[1].own(), {GW03, "10.50.193.1"})


class EventTests(unittest.TestCase):
    def setUp(self):
        self.old = build(RAW[GW03])

    def test_first_refresh_says_nothing(self):
        self.assertEqual(diff_events(None, self.old), [])

    def test_down_and_up(self):
        new = copy.deepcopy(self.old)
        p = new.peers[0]
        p.status, p.ike_sas, p.tunnels = DOWN, [], []
        self.assertEqual(diff_events(self.old, new), [("bad", "peer-gw-01 went DOWN")])
        self.assertEqual(diff_events(new, self.old), [("good", "peer-gw-01 is UP")])

    def test_new_ike_sa(self):
        new = copy.deepcopy(self.old)
        new.peers[0].ike_sas[0].cookies = "1111,2222"
        self.assertEqual(diff_events(self.old, new),
                         [("info", "peer-gw-01: new IKE SA (renegotiated)")])

    def test_tunnel_count(self):
        new = copy.deepcopy(self.old)
        del new.peers[0].tunnels[1]
        self.assertEqual(diff_events(self.old, new), [("info", "peer-gw-01: tunnels 2 -> 1")])

    def test_nothing_changed(self):
        self.assertEqual(diff_events(self.old, build(RAW[GW03])), [])

    def test_log_keeps_200(self):
        app = make_app()
        for i in range(250):
            app.event("gw-01", f"e{i}")
        self.assertEqual(len(app.events.items), 200)
        self.assertEqual(app.events.items[0].text, "e249")

    def test_events_from_all_gateways_newest_first(self):
        app = make_app()
        app.event("gw-01", "first")
        app.clock_obj.t += 1
        app.event("gwr8220", "second")
        lines = [line for line in text(app).splitlines() if "first" in line or "second" in line]
        self.assertIn("22:41:08 gwr8220", lines[0])
        self.assertIn("22:41:07 gw-01", lines[1])

    def test_control_characters_are_cleaned(self):
        app = make_app()
        app.event("gw-01", "evil\x1b]0;title\x07 name")
        self.assertEqual(app.events.items[0].text, "evil name")

    def test_scroll(self):
        app = make_app()
        for i in range(40):
            app.event("gw-01", f"event number {i}")
        top = text(app)
        app.key("pgdn")
        self.assertNotEqual(text(app), top)
        self.assertIn("scrolled", text(app))
        for _ in range(20):
            app.key("pgup")
        self.assertEqual(text(app), top)


class NavigationTests(unittest.TestCase):
    def test_tabs_wrap(self):
        app = make_app()
        app.key("left")
        self.assertEqual(app.tab.label, "gwr8220")
        app.key("right")
        self.assertEqual(app.tab.label, "gw-01")

    def test_peer_selection_is_per_tab_and_by_address(self):
        app = make_app()
        app.current = 2
        app.key("down")
        app.key("down")
        self.assertEqual(app.tab.selected().ip, GW01)
        app.key("right")
        app.key("left")
        self.assertEqual(app.tab.selected().ip, GW01)
        app.key("end")
        self.assertEqual(app.tab.selected().ip, GW03)
        app.key("down")
        self.assertEqual(app.tab.selected().ip, GW03)
        app.key("home")
        self.assertEqual(app.tab.selected().name, "cpvpn-diag-peer01")
        app.key("up")
        self.assertEqual(app.tab.selected_index, 0)

    def test_selection_follows_the_peer_when_the_order_changes(self):
        app = make_app()
        app.current = 2
        app.key("end")  # peer-gw-03, last
        snap = build(RAW[R8220])
        snap.peers.reverse()
        app.apply(app.tab, snap)
        self.assertEqual(app.tab.selected().ip, GW03)
        self.assertEqual(app.tab.selected_index, 0)

    def test_selected_peer_gone(self):
        app = make_app()
        app.current = 2
        app.key("end")
        snap = build(RAW[R8220])
        del snap.peers[-1]
        app.apply(app.tab, snap)
        self.assertEqual(app.tab.selected().ip, GW01)

    def test_help(self):
        app = make_app()
        app.key("?")
        screen = text(app)
        self.assertIn("Keys", screen)
        self.assertIn("each press adds 15 s", screen)
        app.key("x")
        self.assertFalse(app.help)
        self.assertFalse(app.done)

    def test_quit_without_debug(self):
        app = make_app()
        app.key("q")
        self.assertTrue(app.done)
        app = make_app()
        app.key("ctrl-c")
        self.assertTrue(app.done)


class ResetTests(unittest.TestCase):
    def setUp(self):
        self.app = make_app()
        self.app.current = 1  # gw-03; peer-gw-01 selected

    def test_asks_first(self):
        self.app.key("r")
        self.assertEqual(self.app.confirm.prompt,
                         "Reset peer-gw-01 (10.50.103.103) on gw-03? IKE and IPsec SAs. y/n")
        self.assertIn("Reset peer-gw-01 (10.50.103.103) on gw-03?", text(self.app).splitlines()[-1])
        self.app.key("n")
        self.assertEqual(self.app.transport.resets, [])
        self.assertEqual(self.app.flash, "cancelled")

    def test_any_other_key_cancels(self):
        for key in ("r", "q", "enter", "left", "ctrl-c"):
            with self.subTest(key):
                self.app.key("r")
                self.app.key(key)
                self.assertEqual(self.app.transport.resets, [])
                self.assertFalse(self.app.done)

    def test_reset_and_its_effect(self):
        self.app.transport.raws[GW03] = RAW[GW03]
        gone = changed(GW03, lambda s: setattr(s.peers[0], "ike_sas", []) or setattr(s.peers[0], "tunnels", []))
        self.app.key("r")
        fetches = len(self.app.transport.fetches)

        def fetch_after(t):
            self.app.transport.fetches.append(t.host)
            return RAW[t.host]
        self.app.transport.fetch = fetch_after
        # The refresh after the reset sees the SAs gone.
        orig_build = tui.build
        tui.build = lambda raw: gone if raw == RAW[GW03] else orig_build(raw)
        self.addCleanup(setattr, tui, "build", orig_build)
        self.app.key("y")
        self.app.tick()
        self.assertEqual(self.app.transport.resets, [(GW03, GW01, False)])
        self.assertEqual(len(self.app.transport.fetches), fetches + 1)
        texts = [e.text for e in self.app.events.items]
        self.assertIn("peer-gw-01: vpn tu del 10.50.103.103", texts)
        self.assertIn("peer-gw-01: reset: IKE SA gone, IPsec SAs gone", texts)

    def test_ipsec_only(self):
        self.app.key("R")
        self.assertIn("IKE SA stays", self.app.confirm.prompt)
        self.app.key("y")
        self.app.tick()
        self.assertEqual(self.app.transport.resets, [(GW03, GW01, True)])
        self.assertIn("peer-gw-01: IPsec reset: reset had no visible effect (IPsec SAs unchanged)",
                      [e.text for e in self.app.events.items])

    def test_waits_for_a_running_refresh(self):
        spawn = Deferred()
        app = make_app(spawn=spawn)
        spawn.run()
        app.tick()
        app.current = 1
        app.key("f5")  # a refresh is running...
        app.key("r")
        app.key("y")
        spawn.run_last()  # ...and the reset finishes first
        app.tick()
        self.assertEqual(len(spawn.jobs), 3)
        spawn.run()
        app.tick()  # the running refresh started before the reset: not used
        self.assertNotIn("reset:", " ".join(e.text for e in app.events.items))
        spawn.run()
        app.tick()
        self.assertIn("peer-gw-01: reset: reset had no visible effect (IKE SA unchanged, IPsec SAs unchanged)",
                      [e.text for e in app.events.items])

    def test_failure(self):
        def fail(t, ip, ipsec_only):
            raise CollectError("vpn tu del failed on 10.50.103.131 (exit status 1): oops")
        self.app.transport.reset = fail
        self.app.key("r")
        self.app.key("y")
        self.app.tick()
        self.assertEqual(self.app.events.items[0].level, "bad")
        self.assertIn("reset failed", self.app.events.items[0].text)

    def test_only_ipv4_addresses(self):
        self.app.tab.snap.peers[0].ip = "10.50.103.103; vpn tu del all"
        self.app.tab.selected_ip = self.app.tab.snap.peers[0].ip
        self.app.key("r")
        self.assertIsNone(self.app.confirm)
        self.assertIn("not an IPv4 address", self.app.flash)

    def test_no_peer(self):
        app = make_app()
        app.tab.snap.peers = []
        app.key("r")
        self.assertIsNone(app.confirm)
        self.assertEqual(app.flash, "no peer selected")

    def test_effects(self):
        before = build(RAW[GW03]).peers[0]
        none = copy.deepcopy(before)
        none.ike_sas, none.tunnels = [], []
        rekeyed = copy.deepcopy(before)
        rekeyed.ike_sas[0].cookies = "x,y"
        for t in rekeyed.tunnels:
            t.out_spi = "0" + t.out_spi[1:]
        self.assertEqual(reset_effect(False, before, none), ("good", "IKE SA gone, IPsec SAs gone"))
        self.assertEqual(reset_effect(False, before, None), ("good", "IKE SA gone, IPsec SAs gone"))
        self.assertEqual(reset_effect(False, before, rekeyed), ("good", "new IKE SA, new IPsec SAs"))
        self.assertEqual(reset_effect(True, before, rekeyed), ("good", "new IPsec SAs"))
        self.assertEqual(reset_effect(True, before, before)[0], "warn")
        self.assertEqual(reset_effect(False, none, none), ("info", "there were no SAs to delete"))


class DiagnoseTests(unittest.TestCase):
    def test_enter(self):
        app = make_app()
        app.current = 1
        app.key("enter")
        app.tick()
        self.assertEqual(app.transport.diagnosed, [(GW03, GW01)])
        e = app.events.items[0]
        self.assertEqual(e.text, "diagnosis of peer-gw-01:")
        self.assertTrue(e.more[0].startswith("peer-gw-01 (10.50.103.103)"), e.more)
        self.assertIn("diagnosis of peer-gw-01:", text(app))

    def test_one_at_a_time(self):
        spawn = Deferred()
        app = make_app(spawn=spawn)
        spawn.run()
        app.tick()
        app.key("enter")
        app.key("enter")
        self.assertEqual(len(spawn.jobs), 1)
        self.assertIn("busy", app.flash)


class OtherEndTests(unittest.TestCase):
    def setUp(self):
        self.app = make_app()
        self.gw03 = self.app.tabs[1]
        self.peer = self.gw03.snap.peers[0]  # peer-gw-01

    def test_same_sa(self):
        self.assertEqual(other_end(self.app.tabs, self.gw03, self.peer), ("good", "other end (gw-01): * same SA"))
        self.app.current = 1
        self.assertIn("other end (gw-01): ● same SA", text(self.app))
        self.assertIn("other end (gw-01): * same SA", text(self.app, ascii=True))

    def test_different_sa(self):
        self.app.tabs[0].snap.peers[0].ike_sas[0].cookies = "x,y"
        self.assertEqual(other_end(self.app.tabs, self.gw03, self.peer)[1], "other end (gw-01): ~ different SA")

    def test_no_sa(self):
        self.app.tabs[0].snap.peers[0].ike_sas = []
        self.assertEqual(other_end(self.app.tabs, self.gw03, self.peer), ("bad", "other end (gw-01): o no SA"))

    def test_unreachable(self):
        self.app.tabs[0].error = "timeout"
        self.assertEqual(other_end(self.app.tabs, self.gw03, self.peer)[1], "other end (gw-01): x unreachable")

    def test_not_on_screen(self):
        deb = build(RAW[R8220]).peers[0]
        self.assertIsNone(other_end(self.app.tabs, self.app.tabs[2], deb))


class DebugTests(unittest.TestCase):
    def setUp(self):
        self.app = make_app()
        self.app.current = 1
        self.clock = self.app.clock_obj

    def session(self):
        return self.app.transport.sessions[-1]

    def test_countdown_from_15_and_more_with_each_press(self):
        self.app.key("d")
        s = self.session()
        self.assertEqual(s.seconds, 15)
        self.assertIn("debug …", text(self.app))
        s.go_on()
        self.app.tick()
        self.assertIn("debug ● 0:15", text(self.app))
        for _ in range(3):
            self.app.key("d")
        self.assertEqual(s.sent, ["left 30", "left 45", "left 60"])
        self.assertIn("debug ● 1:00", text(self.app))
        extend = [e for e in self.app.events.items if e.key]
        self.assertEqual(len(extend), 1)  # one event, updated
        self.clock.t += 20
        self.app.tick()
        self.assertIn("debug ● 0:40", text(self.app))
        self.app.key("d")
        self.assertEqual(s.sent[-1], "left 55")

    def test_presses_while_starting(self):
        self.app.key("d")
        self.app.key("d")
        self.app.key("d")
        s = self.session()
        self.assertEqual(len(self.app.transport.sessions), 1)
        s.go_on()
        self.app.tick()
        self.assertEqual(s.sent, ["left 45"])
        self.assertIn("debug is ON for 0:45", [e.text for e in self.app.events.items][0])

    def test_max(self):
        self.app.key("d")
        self.session().go_on()
        self.app.tick()
        for _ in range(60):
            self.app.key("d")
        self.assertEqual(self.session().sent[-1], "left 600")
        self.assertIn("debug ● 10:00 max", text(self.app))
        self.assertIn("limit", self.app.flash)

    def test_countdown_end(self):
        self.app.key("d")
        s = self.session()
        s.go_on()
        self.app.tick()
        self.clock.t += 15
        self.app.tick()
        self.assertEqual(s.sent, ["off"])
        self.assertIn("debug …", text(self.app))
        self.app.key("d")  # too late to extend
        self.assertEqual(s.sent, ["off"])
        s.finish()
        self.app.tick()
        self.assertIsNone(self.app.tab.debug)
        texts = [e.text for e in self.app.events.items]
        self.assertIn("debug off (confirmed)", texts)
        self.assertEqual(texts[0], "debug diagnosis of peer-gw-01:")
        self.assertNotIn("debug", self.app.tab.label + screen_text(layout(self.app, 100, 35)).splitlines()[1])

    def test_D(self):
        self.app.key("d")
        s = self.session()
        s.go_on()
        self.app.tick()
        self.app.key("D")
        self.assertEqual(s.sent, ["off"])
        self.app.key("D")
        self.assertEqual(s.sent, ["off"])

    def test_D_before_the_session_exists(self):
        spawn = Deferred()
        app = make_app(spawn=spawn)
        spawn.run()
        app.tick()
        app.key("d")
        app.key("D")
        spawn.run()
        app.tick()
        s = app.transport.sessions[-1]
        self.assertEqual(s.sent, ["off"])
        s.go_on()
        app.tick()
        self.assertEqual(s.sent, ["off"])

    def test_D_without_debug(self):
        self.app.key("D")
        self.assertEqual(self.app.flash, "debug is not on here")

    def test_unconfirmed_off(self):
        self.app.key("d")
        s = self.session()
        s.go_on()
        self.app.tick()
        s.finish(off=DEBUG_NOT_OFF)
        self.app.tick()
        bad = [e for e in self.app.events.items if e.level == "bad"]
        self.assertTrue(any(STOP_COMMANDS in e.text for e in bad))
        self.assertTrue(any(STOP_COMMANDS in m for m in self.app.exit_messages))

    def test_connection_lost(self):
        self.app.key("d")
        s = self.session()
        s.go_on()
        self.app.tick()
        s.finish(off="", complete=False)
        self.app.tick()
        self.assertIsNone(self.app.tab.debug)
        e = [e for e in self.app.events.items if e.level == "bad"][0]
        self.assertIn("could not confirm that debug is off (connection closed)", e.text)
        self.assertNotIn("debug diagnosis", " ".join(x.text for x in self.app.events.items))

    def test_did_not_start(self):
        self.app.key("d")
        self.session().finish(off="", complete=False)
        self.app.tick()
        self.assertIsNone(self.app.tab.debug)
        self.assertIn("debug did not start", self.app.events.items[0].text)

    def test_quit_switches_debug_off_first(self):
        self.app.key("d")
        s1 = self.session()
        s1.go_on()
        self.app.current = 2
        self.app.key("d")
        s2 = self.session()
        s2.go_on()
        self.app.tick()
        self.app.key("q")
        self.assertFalse(self.app.done)
        self.assertEqual((s1.sent, s2.sent), (["off"], ["off"]))
        self.assertIn("switching debug off on gw-03, gwr8220", text(self.app).splitlines()[-1])
        self.app.key("d")
        self.assertEqual(s1.sent, ["off"])
        s1.finish()
        self.app.tick()
        self.assertFalse(self.app.done)
        s2.finish()
        self.app.tick()
        self.assertTrue(self.app.done)
        self.assertEqual(self.app.exit_messages, [])
        self.assertNotIn("debug diagnosis", " ".join(e.text for e in self.app.events.items))

    def test_quit_gives_up_after_a_while(self):
        self.app.key("d")
        s = self.session()
        s.go_on()
        self.app.tick()
        self.app.key("q")
        self.clock.t += tui.QUIT_WAIT
        self.app.tick()
        self.assertTrue(self.app.done)
        self.assertTrue(s.closed)
        self.assertIn(STOP_COMMANDS, self.app.exit_messages[0])

    def test_q_twice_quits_now(self):
        self.app.key("d")
        s = self.session()
        s.go_on()
        self.app.tick()
        self.app.key("q")
        self.app.key("q")
        self.assertTrue(self.app.done)
        self.assertTrue(s.closed)

    def test_close_closes_every_session(self):
        self.app.key("d")
        s = self.session()
        self.app.close()
        self.assertTrue(s.closed)

    def test_debug_start_fails(self):
        def fail(*a):
            raise CollectError("ssh client not found in PATH")
        self.app.transport.debug = fail
        self.app.key("d")
        self.app.tick()
        self.assertIsNone(self.app.tab.debug)
        self.assertIn("debug not started: ssh client not found", self.app.events.items[0].text)


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.app = make_app()

    def check_size(self, w, h, ascii=False):
        rows = layout(self.app, w, h, ascii)
        self.assertEqual(len(rows), h)
        for r in rows:
            self.assertEqual(sum(len(t) for t, _ in r), w, r)
        return screen_text(rows)

    def test_sizes(self):
        for w, h in ((80, 20), (100, 35), (132, 50), (80, 24)):
            for current in range(3):
                with self.subTest(size=(w, h), tab=current):
                    self.app.current = current
                    screen = self.check_size(w, h)
                    self.assertIn("cp-vpn", screen.splitlines()[0])
                    self.assertIn("refresh 10s", screen.splitlines()[0])
                    for label in ("gw-01", "gw-03", "gwr8220"):
                        self.assertIn(label, screen.splitlines()[1])
                    self.assertIn("Events / diagnosis", screen)
                    self.assertIn("q quit", screen.splitlines()[-1] if w >= 100 else screen)

    def test_80x20_shows_every_part(self):
        self.app.current = 2
        lines = self.check_size(80, 20).splitlines()
        self.assertIn("[gwr8220 ◐ 3/4]", lines[1])
        self.assertIn("gwr8220 (ssh) R82.20", lines[3])
        self.assertIn("Peers 3/4", lines[3])
        self.assertTrue(any("DOWN" in line and "cpvpn-diag-peer01" in line for line in lines))
        self.assertTrue(any(line.startswith("├ cpvpn-diag-peer01 (10.50.101.101)") for line in lines))

    def test_100x35(self):
        self.app.current = 1
        screen = self.check_size(100, 35)
        self.assertIn("[gw-03 ● 2/2]", screen)
        self.assertIn("STATUS", screen)
        self.assertIn("▶● UP", screen)
        self.assertIn("other end (gw-01): ● same SA", screen)
        self.assertIn("tunnel 10.50.193.0/24 ↔ 10.50.183.0/24", screen)

    def test_ascii(self):
        self.app.key("d")
        self.app.current = 1
        for w, h in ((80, 20), (100, 35)):
            screen = self.check_size(w, h, ascii=True)
            self.assertTrue(screen.isascii())
            self.assertIn("+ cp-vpn", screen)
            self.assertIn("[gw-03 * 2/2]", screen)
            self.assertIn("debug .", screen)
        self.app.key("?")
        self.assertTrue(self.check_size(80, 20, ascii=True).isascii())

    def test_too_small(self):
        for w, h in ((79, 20), (80, 19), (20, 5)):
            with self.subTest((w, h)):
                screen = self.check_size(w, h)
                self.assertIn("terminal too small (need 80x20)"[:w], screen)
        self.assertEqual(layout(self.app, 0, 0), [])

    def test_many_tabs_scroll_to_the_current_one(self):
        hosts = [f"10.0.0.{i}" for i in range(1, 15)]
        t = FakeTransport()
        for h in hosts:
            t.raws[h] = RAW[GW03]
        app = make_app(hosts=hosts, transport=t)
        for _ in range(13):
            app.key("right")
        bar = screen_text(layout(app, 80, 20)).splitlines()[1]
        self.assertIn("[10.0.0.14", bar)
        self.assertIn("‹", bar)
        app.key("right")
        bar = screen_text(layout(app, 80, 20)).splitlines()[1]
        self.assertIn("[10.0.0.1 ", bar)
        self.assertIn("›", bar)

    def test_waiting_for_first_refresh(self):
        app = make_app(spawn=Deferred())
        screen = screen_text(layout(app, 80, 20))
        self.assertIn("[gw-01 …]", screen)
        self.assertIn("waiting for the first refresh", screen)

    def test_long_peer_list_scrolls_to_the_selection(self):
        snap = build(RAW[R8220])
        for i in range(30):
            p = copy.deepcopy(snap.peers[1])
            p.ip, p.name = f"192.0.2.{100 + i}", f"extra-{i:02d}"
            snap.peers.append(p)
        self.app.current = 2
        self.app.apply(self.app.tab, snap)
        self.app.key("end")
        screen = self.check_size(80, 20)
        self.assertRegex(screen, "▶● UP +extra-29")

    def test_diagnosis_lines_are_wrapped(self):
        self.app.event("gw-03", "diagnosis of x:", more=["word " * 60])
        screen = self.check_size(80, 20)
        self.assertIn("diagnosis of x:", screen)


if __name__ == "__main__":
    unittest.main()
