# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""The live view's terminal side: draws tui.layout() with curses and reads keys.

Kept thin on purpose; the logic is in tui.py. Uses nothing newer than Python
3.7's curses, and works with ncurses 5 (Gaia R81.20, R82) and 6 (R82.20).
"""

from __future__ import annotations

import curses
import locale
import os
import signal
from pathlib import Path

from .tui import App, layout, screen_text

TICK_MS = 250  # how often the screen is redrawn and the timers looked at


def ascii_wanted(env=None) -> bool:
    """Whether the terminal may not show UTF-8: then box drawing and marks are ASCII.

    Python 3.7+ turns a C locale into C.UTF-8 (PEP 538), which says nothing
    about the terminal, so that case counts as C."""
    env = os.environ if env is None else env
    forced = env.get("CP_VPN_ASCII")
    if forced is not None:
        return forced not in ("", "0")

    def utf8(value: str) -> bool:
        return value.replace("-", "").lower().split("@")[0].endswith((".utf8",)) or \
            value.lower() in ("utf8", "utf-8")

    lc_all, lc_ctype, lang = env.get("LC_ALL", ""), env.get("LC_CTYPE", ""), env.get("LANG", "")
    if lc_all:
        return not utf8(lc_all)
    if lc_ctype and not (lc_ctype == "C.UTF-8" and lang in ("", "C", "POSIX")):
        return not utf8(lc_ctype)
    return not utf8(lang)


def key_names() -> dict:
    """curses key codes -> App actions."""
    names = {
        curses.KEY_LEFT: "left", curses.KEY_RIGHT: "right", curses.KEY_UP: "up",
        curses.KEY_DOWN: "down", curses.KEY_HOME: "home", curses.KEY_END: "end",
        curses.KEY_PPAGE: "pgup", curses.KEY_NPAGE: "pgdn", curses.KEY_F5: "f5",
        curses.KEY_ENTER: "enter", 10: "enter", 13: "enter", 3: "ctrl-c",
        curses.KEY_RESIZE: "resize",
    }
    for attr, action in (("KEY_A1", "home"), ("KEY_C1", "end"), ("KEY_FIND", "home"),
                         ("KEY_SELECT", "end")):
        if hasattr(curses, attr):
            names.setdefault(getattr(curses, attr), action)
    return names


# Keys as terminals send them when curses has not decoded them (normal cursor
# mode, or a terminfo entry that does not match the terminal).
ESCAPES = {
    "[A": "up", "[B": "down", "[C": "right", "[D": "left", "[H": "home", "[F": "end",
    "OA": "up", "OB": "down", "OC": "right", "OD": "left", "OH": "home", "OF": "end",
    "[1~": "home", "[4~": "end", "[7~": "home", "[8~": "end", "[5~": "pgup", "[6~": "pgdn",
    "[15~": "f5", "[[E": "f5",
}


def read_escape(win) -> str | None:
    """The rest of an escape sequence, after ESC, as an action; None if unknown."""
    seq = ""
    win.nodelay(True)
    try:
        while len(seq) < 6:
            ch = win.getch()
            if ch == -1:
                break
            seq += chr(ch) if 0 <= ch < 256 else "?"
            if seq in ESCAPES:
                return ESCAPES[seq]
            if len(seq) > 1 and (seq[-1].isalpha() or seq[-1] == "~"):
                break
    finally:
        win.nodelay(False)
        win.timeout(TICK_MS)
    return None


def translate(ch: int, names: dict) -> str | None:
    if ch in names:
        return names[ch]
    if 32 <= ch < 127:
        return chr(ch)
    return None


def _styles() -> dict:
    bold, rev, dim = curses.A_BOLD, curses.A_REVERSE, getattr(curses, "A_DIM", 0)
    mono = {
        "normal": 0, "info": 0, "border": 0, "title": bold, "tab": 0, "tab_current": rev | bold,
        "good": 0, "bad": bold, "warn": bold, "dim": dim, "header": bold, "selected": rev,
        "debug": bold, "prompt": rev | bold, "key": 0, "help": rev,
    }
    if not curses.has_colors():
        styles = mono
    else:
        curses.start_color()
        bg = curses.COLOR_BLACK
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            pass
        colors = {"green": curses.COLOR_GREEN, "red": curses.COLOR_RED,
                  "yellow": curses.COLOR_YELLOW, "cyan": curses.COLOR_CYAN,
                  "magenta": curses.COLOR_MAGENTA}
        pair = {}
        for n, (name, fg) in enumerate(sorted(colors.items()), start=1):
            try:
                curses.init_pair(n, fg, bg)
                pair[name] = curses.color_pair(n)
            except curses.error:
                pair[name] = 0
        styles = dict(mono)
        styles.update({
            "border": pair["cyan"], "title": pair["cyan"] | bold, "good": pair["green"],
            "bad": pair["red"] | bold, "warn": pair["yellow"], "debug": pair["magenta"] | bold,
            "prompt": pair["yellow"] | rev | bold, "key": pair["cyan"],
            "help": pair["cyan"] | rev,
        })
    for level in ("good", "bad", "warn"):
        styles["selected_" + level] = styles[level] | rev
    return styles


def draw(win, app: App, ascii: bool, styles: dict) -> str:
    height, width = win.getmaxyx()
    rows = layout(app, width, height, ascii)
    win.erase()
    for y, row in enumerate(rows):
        x = 0
        for text, style in row:
            if y == height - 1 and x + len(text) >= width:
                text = text[:max(0, width - 1 - x)]  # the last cell cannot be written
            if text:
                try:
                    win.addstr(y, x, text, styles.get(style, 0))
                except curses.error:
                    pass
            x += len(text)
    win.noutrefresh()
    curses.doupdate()
    return screen_text(rows)


def _dump(path: str, text: str) -> None:
    """For tests: the screen as text, replaced whole each time."""
    tmp = path + ".tmp"
    Path(tmp).write_text(text + "\n", encoding="utf-8")
    os.replace(tmp, path)


def run(app: App, ascii: bool = False) -> None:
    """Show the app until it is done. Debug sessions are closed however this ends."""
    dump = os.environ.get("CP_VPN_TUI_DUMP")
    pending = []

    def interrupted(signum, frame):
        pending.append(signum)

    old = {}
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        old[sig] = signal.signal(sig, interrupted)
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        ascii = True
    win = None
    os.environ.setdefault("ESCDELAY", "25")  # ms to wait after ESC for the rest of a key
    try:
        win = curses.initscr()
        curses.noecho()
        curses.cbreak()
        win.keypad(True)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        styles = _styles()
        names = key_names()
        win.timeout(TICK_MS)
        app.start()
        last = None
        while not app.done:
            while pending:
                sig = pending.pop(0)
                if sig == signal.SIGINT:
                    app.key("ctrl-c")
                else:  # terminated, or the terminal is gone: no time to wait
                    app.exit_messages.append(f"stopped by signal {sig}")
                    return
            app.tick()
            if app.done:
                break
            text = draw(win, app, ascii, styles)
            if dump and text != last:
                _dump(dump, text)
                last = text
            ch = win.getch()
            if ch == -1:
                continue
            action = read_escape(win) if ch == 27 else translate(ch, names)
            if action and action != "resize":
                app.key(action)
    finally:
        app.close()
        if win is not None:
            try:
                win.keypad(False)
                curses.nocbreak()
                curses.echo()
            except curses.error:
                pass
            curses.endwin()
        for sig, handler in old.items():
            signal.signal(sig, handler)
