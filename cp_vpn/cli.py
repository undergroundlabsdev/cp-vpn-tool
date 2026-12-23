# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Command line entry point: cp-vpn."""

from __future__ import annotations

import argparse
import copy
import os
import re
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import COPYRIGHT, __version__, gateways, render
from .collect import (DEFAULT_DEBUG_SECONDS, MAX_DEBUG_SECONDS, STOP_COMMANDS, CollectError,
                      Target, add_section, capture_problems, checked_ipv4, debug_may_be_on,
                      fetch_diag, fetch_mtu, fetch_raw, on_gateway)
from .model import UP, Snapshot, build, is_named, label, missing_data, select
from .names import NameCache


def _add_connection_options(ap: argparse.ArgumentParser) -> None:
    # The defaults are filled in by _require_target, which needs to know what was given.
    ap.add_argument("-u", "--user",
                    help="SSH user; needs a bash (expert) shell. Required, or set CP_VPN_USER")
    ap.add_argument("-p", "--port", type=int, help="SSH port (default 22)")
    ap.add_argument("-i", "--identity", help="SSH private key file")
    ap.add_argument("-o", dest="ssh_opts", action="append", default=[], metavar="OPT",
                    help="extra ssh -o option, may repeat (e.g. -o StrictHostKeyChecking=no)")


HOST_HELP = ("gateway address, or a section name of the gateways file. Required, or set CP_VPN_HOST; "
             "leave it out when running on the gateway itself")


def _add_gateways_option(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--gateways", metavar="FILE",
                    help=f"the gateways file to look names up in (default {gateways.default_path()})")


def _gateways_path(args: argparse.Namespace) -> Path:
    return Path(args.gateways).expanduser() if args.gateways else gateways.default_path()


def _require_target(ap: argparse.ArgumentParser, args: argparse.Namespace, how: str) -> None:
    """There is no built-in gateway or user: both must be given unless reading a
    file, or running on a gateway with no gateway given, which means that one."""
    args.host = args.host or os.environ.get("CP_VPN_HOST")
    if args.host and not args.from_file:
        try:
            g = gateways.find(args.host, _gateways_path(args))
        except gateways.GatewaysFileError as e:
            ap.error(f"cannot look up {args.host!r}: {e}")
        if g:  # what is given on the command line wins over the section
            args.host = g.host
            args.user = args.user or g.user
            args.port = args.port or g.port
            args.identity = args.identity or g.identity
    given = [opt for opt, value in (("-u", args.user), ("-p", args.port),
                                    ("-i", args.identity), ("-o", args.ssh_opts)) if value]
    if args.user is None:
        args.user = os.environ.get("CP_VPN_USER")
    if args.port is None:
        args.port = 22
    args.local = False
    if args.from_file:
        return
    if not args.host:
        if not on_gateway():
            ap.error(f"no gateway given; pass it {how}, or set CP_VPN_HOST; "
                     "on a Check Point gateway it runs without one")
        args.local = True
        if given:
            _say(f"running on this gateway, so {', '.join(given)} "
                 f"{'is' if len(given) == 1 else 'are'} ignored")
        return
    if not args.user:
        ap.error("no user given; pass it with -u USER, or set CP_VPN_USER")


def _require_targets(ap: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """--all-gateways: args.each has the arguments for each gateway of the file."""
    path = _gateways_path(args)
    try:
        found = gateways.load(path)
    except gateways.GatewaysFileError as e:
        ap.error(str(e))
    if not found:
        ap.error(f"--all-gateways: {path} {'has no gateways' if path.exists() else 'does not exist'}. "
                 "To make it: cp-vpn tui HOST ... -u USER --save")
    args.each, args.local, seen = [], False, set()
    for g in found:
        one = copy.copy(args)
        # As in the live view: the options are for what the file leaves out.
        one.host, one.section = g.host, g.name
        one.user = g.user or args.user or os.environ.get("CP_VPN_USER")
        one.port, one.identity = g.port or args.port or 22, g.identity or args.identity
        if not one.user:
            ap.error(f"no user for [{g.name}] in {path}; add 'user = NAME' there, or pass it with -u USER")
        if (one.host.lower(), one.port) not in seen:  # one gateway under two names counts once
            args.each.append(one)
        seen.add((one.host.lower(), one.port))


def _target(args: argparse.Namespace) -> Target:
    if args.local:
        return Target("", "", local=True)
    return Target(args.host, args.user, args.port, args.identity,
                  extra_ssh_opts=[x for o in args.ssh_opts for x in ("-o", o)],
                  batch=getattr(args, "all_gateways", False))  # several password prompts at a time would mix


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    def _format_action_invocation(self, action):
        if action.dest == "cplog":
            return "--cplog[=ADDRESS]"
        return super()._format_action_invocation(action)


def _bare_cplog(argv: list[str]) -> list[str]:
    """--cplog takes its value only as --cplog=ADDRESS. After a blank, argparse would
    take the gateway for it: `cp-vpn --cplog 203.0.113.10`."""
    end = argv.index("--") if "--" in argv else len(argv)
    return ["--cplog=" if len(a) > 2 and "--cplog".startswith(a) else a for a in argv[:end]] + argv[end:]


def _cplog_address(text: str) -> str:
    try:
        return checked_ipv4(text) if text else ""
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _confirm_count(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 1 <= int(text[:9]) <= 100):
        raise argparse.ArgumentTypeError(f"N must be a whole number from 1 to 100, not {text!r}")
    return int(text)


def _remind_seconds(text: str) -> int:
    m = re.fullmatch(r"([0-9]{1,6})([mhd])", text)
    seconds = int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)] if m else 0
    if not 60 <= seconds <= 365 * 86400:
        raise argparse.ArgumentTypeError(f"TIME must be like 30m, 4h or 1d, not {text!r}")
    return seconds


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="cp-vpn",
        usage="%(prog)s [options] [HOST]\n"
              "       %(prog)s --all-gateways [options]\n"
              "       %(prog)s diagnose PEER [--host HOST] [--debug [SECONDS]] [options]\n"
              "       %(prog)s diagnose --all [--host HOST] [--debug [SECONDS]] [options]\n"
              "       %(prog)s tui [HOST ...] [--save] [options]",
        formatter_class=_HelpFormatter,
        description=f"cp-vpn {__version__}: show site-to-site VPN tunnel status from a Check Point\n"
                    "gateway (via SSH, or on the gateway itself), and explain why a tunnel is\n"
                    "failing.\n"
                    "\n"
                    "commands:\n"
                    "  (no command)     status: the table of peers, then each peer's tunnels\n"
                    "  diagnose PEER    explain why the tunnel to one peer is failing;\n"
                    "                   read-only unless --debug or --mtu is given.\n"
                    "                   With --all: every peer that is not up.\n"
                    "                   See: cp-vpn diagnose --help\n"
                    "  tui [HOST ...]   live view of several gateways, refreshed every 10 s,\n"
                    "                   with keys to reset a tunnel or switch debug on.\n"
                    "                   See: cp-vpn tui --help\n"
                    "  upgrade          install the newest version; with --check, only tell\n"
                    "                   whether there is one\n"
                    "\n"
                    "The options below are for the status command.",
        epilog="Exit status: 0 = every configured peer is up, 1 = at least one is not,\n"
               "2 = error. With --peer or --ignore, only the peers shown count.\n"
               "With --all-gateways, a gateway without data is an error.\n"
               f"\n{COPYRIGHT}",
    )
    ap.add_argument("host_argument", nargs="?", metavar="HOST", help=HOST_HELP)
    ap.add_argument("--host", help="the same as HOST")
    _add_connection_options(ap)
    _add_gateways_option(ap)
    ap.add_argument("--peer", action="append", default=[], metavar="PEER",
                    help="only this peer, by name or IP address; may repeat")
    ap.add_argument("--ignore", action="append", default=[], metavar="PEER",
                    help="leave this peer out, by name or IP address; may repeat")
    ap.add_argument("--all-gateways", action="store_true",
                    help="every gateway in the gateways file, in one table; needs SSH keys, as it cannot "
                         "ask for passwords. The options -u, -p and -i are for what the file leaves out")
    ap.add_argument("--state", metavar="FILE",
                    help="remember the status of the peers in FILE and print only what has changed since "
                         "the last run, or nothing; for cron. The first run says what it saved")
    ap.add_argument("--confirm", type=_confirm_count, metavar="N",
                    help="with --state: report a change only when N checks in a row have seen it")
    ap.add_argument("--remind", type=_remind_seconds, metavar="TIME",
                    help="with --state: report a peer that stays not up again every TIME: 30m, 4h, 1d")
    ap.add_argument("--why", action="store_true",
                    help="with --state: when a peer is no longer up, diagnose it and add the likely cause; "
                         "read-only, takes up to about two minutes more")
    ap.add_argument("--cplog", type=_cplog_address, metavar="ADDRESS",
                    help="with --state: also write each change to the Check Point logs, for SmartLog; the "
                         "gateway needs the send_cplog command. ADDRESS is the management server, if "
                         "cp-vpn cannot find it out")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a table")
    ap.add_argument("--brief", action="store_true", help="table only, no per-tunnel detail")
    ap.add_argument("-w", "--watch", type=float, metavar="SECONDS",
                    help="refresh every SECONDS until Ctrl-C")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--save-raw", metavar="FILE", help="also write the raw gateway output to FILE")
    _add_anonymize_option(ap)
    ap.add_argument("--from-file", metavar="FILE",
                    help="parse a saved raw capture instead of connecting")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(_bare_cplog(sys.argv[1:] if argv is None else argv))
    if args.host and args.host_argument and args.host != args.host_argument:
        ap.error(f"two gateways given: {args.host_argument} and --host {args.host}")
    args.host = args.host_argument or args.host
    both = [w for w in args.peer if any(w.lower() == i.lower() for i in args.ignore)]
    if both:
        ap.error(f"{both[0]!r} is in both --peer and --ignore")
    if args.cplog is not None and not args.state:
        ap.error("--cplog needs --state FILE: only changes are logged")
    for opt, given in (("--confirm", args.confirm), ("--remind", args.remind), ("--why", args.why)):
        if given and not args.state:
            ap.error(f"{opt} needs --state FILE")
    if args.all_gateways:
        for opt, given in ((f"a gateway ({args.host})", args.host), ("--from-file", args.from_file),
                           ("--save-raw", args.save_raw)):
            if given:
                ap.error(f"--all-gateways cannot be used with {opt}")
    for opt, given in (("--watch", args.watch), ("--from-file", args.from_file), ("--brief", args.brief)):
        if args.state and given:
            ap.error(f"--state cannot be used with {opt}")
    _check_anonymize(ap, args)
    if args.all_gateways:
        _require_targets(ap, args)
    else:
        _require_target(ap, args, "as the first argument")
        args.section, args.each = "", [args]
    return args


def _add_anonymize_option(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--anonymize", action="store_true",
                    help="with --save-raw: replace the addresses and names in FILE, and leave out what "
                         "cannot be replaced safely")


def _check_anonymize(ap: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.anonymize and not args.save_raw:
        ap.error("--anonymize needs --save-raw FILE")


def _save_capture(args: argparse.Namespace, raw: str) -> None:
    if args.anonymize:
        from .anonymize import anonymize
        original, raw = raw, anonymize(raw)
        # So that the user, and nobody else, can tell who is who in the file.
        for a, b in zip(build(original).peers, build(raw).peers):
            _say(f"{label(a)} is {label(b)} in {args.save_raw}")
    _save_private(args.save_raw, raw)


def fetch_once(args: argparse.Namespace) -> str:
    raw = Path(args.from_file).read_text() if args.from_file else fetch_raw(_target(args))
    if args.save_raw:
        _save_capture(args, raw)
    return raw


def _snapshot(args: argparse.Namespace, raw: str) -> Snapshot:
    snap = build(raw)
    if not args.from_file:
        snap.source = "local" if args.local else "ssh"
        NameCache().apply(snap)
    return snap


class UnknownPeer(LookupError):
    pass


def _unknown_peer(want: str, snap: Snapshot) -> str:
    return (f"{want!r} is not a peer of this gateway; known peers: "
            f"{', '.join(map(label, snap.peers)) or 'none'}")


def _check_overlap(args: argparse.Namespace, snap: Snapshot) -> None:
    for p in snap.peers:
        if any(is_named(w, p.ip, p.name) for w in args.peer) and any(
                is_named(w, p.ip, p.name) for w in args.ignore):
            raise UnknownPeer(f"{label(p)} is in both --peer and --ignore")


def _select(args: argparse.Namespace, snap: Snapshot) -> Snapshot:
    """The snapshot with the peers wanted. UnknownPeer if --peer fits none."""
    _check_overlap(args, snap)
    shown, unknown = select(snap, args.peer, args.ignore)
    for want in unknown:
        if want in args.peer:
            raise UnknownPeer(_unknown_peer(want, snap))
    for want in unknown:
        if not getattr(args, "told", False):  # once is enough with --watch
            _say(f"note: --ignore {want}: no such peer on this gateway")
    args.told = True
    return shown


def snapshot_once(args: argparse.Namespace) -> Snapshot:
    raw = fetch_once(args)
    args.missing = missing_data(raw)
    return _select(args, _snapshot(args, raw))


def _status_code(args: argparse.Namespace, snap: Snapshot) -> int:
    # A peer asked for by name counts even if it is not in the policy.
    return 0 if all(p.status == UP for p in snap.peers if p.configured or args.peer) else 1


GATEWAYS_AT_ONCE = 8
WHY_SECONDS = 100  # for the diagnosis of --why, on top of connecting; an alert must not wait for long


def _at_once(work, items: list) -> list:
    """work(item) for each, several at a time. The results are in the order of the items."""
    if len(items) == 1:
        return [work(items[0])]
    with ThreadPoolExecutor(GATEWAYS_AT_ONCE) as pool:
        futures = [pool.submit(work, x) for x in items]
        try:
            return [f.result() for f in futures]
        except BaseException:
            for f in futures:
                f.cancel()
            raise


@dataclass
class _Look:
    """What one check of a gateway found: snap, or else the error."""
    args: argparse.Namespace
    started: float
    snap: Snapshot | None = None
    error: str = ""
    why: dict[str, str] = field(default_factory=dict)  # by peer address


def _look(args: argparse.Namespace) -> _Look:
    look = _Look(args, time.time())
    try:
        raw = fetch_once(args)
        look.error = missing_data(raw)
        if not look.error:
            look.snap = _snapshot(args, raw)
    except CollectError as e:
        look.error = str(e)
    except ValueError as e:  # output that does not parse
        look.error = f"it returned output that cannot be read: {e}"
    except Exception as e:  # whatever it is, the other gateways must not suffer
        look.snap, look.error = None, f"{type(e).__name__}: {e}"
    return look


def _nowhere(wants: list[str], looks: list[_Look]) -> list[str]:
    """The names and addresses that are of no peer of these gateways."""
    return [w for w in wants if not any(is_named(w, p.ip, p.name) for x in looks if x.snap for p in x.snap.peers)]


def _all_status(args: argparse.Namespace, show) -> int:
    """--all-gateways without --state."""
    looks = _at_once(_look, args.each)
    complete = all(x.snap for x in looks)
    found = []
    for x in looks:
        if x.snap:
            _check_overlap(args, x.snap)
        snap = select(x.snap, args.peer, args.ignore)[0] if x.snap else None
        found.append((x.args.section, x.args.host, snap, x.error))
    unknown = _nowhere(args.peer, looks)
    if unknown and complete:
        raise UnknownPeer(f"{unknown[0]!r} is not a peer of any of these gateways")
    show(found)
    if complete and not getattr(args, "told", False):
        for want in _nowhere(args.ignore, looks):
            _say(f"note: --ignore {want}: no such peer on any of these gateways")
        args.told = True
    if not complete:
        return 2
    return max(_status_code(args, s) for _, _, s, _ in found)


def _debug_seconds(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 1 <= int(text[:9]) <= MAX_DEBUG_SECONDS):
        raise argparse.ArgumentTypeError(
            f"SECONDS must be a whole number from 1 to {MAX_DEBUG_SECONDS}, not {text!r} "
            "(if that is the peer, put it before --debug)")
    return int(text)


def _mtu_host(text: str) -> str:
    try:
        return checked_ipv4(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def parse_diagnose_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="cp-vpn diagnose",
        description=f"cp-vpn {__version__}: explain why the VPN tunnel to one peer is failing. "
                    "Read-only unless --debug or --mtu is given.",
        epilog="Exit status: 0 = the peer is up (with --all: every configured peer), 1 = it has a "
               "problem or the cause is unclear, 2 = error or unknown peer.",
    )
    ap.add_argument("peer", metavar="PEER", nargs="?", help="peer name or IP address")
    ap.add_argument("--all", action="store_true",
                    help="every configured peer that is not up, with one short result each")
    ap.add_argument("--host", help=HOST_HELP)
    _add_connection_options(ap)
    _add_gateways_option(ap)
    ap.add_argument("--debug", nargs="?", type=_debug_seconds, default=0,
                    const=DEFAULT_DEBUG_SECONDS, metavar="SECONDS",
                    help="record a new attempt: for SECONDS (default "
                         f"{DEFAULT_DEBUG_SECONDS}, at most {MAX_DEBUG_SECONDS}) switch on both the IKE "
                         "trace and the VPN daemon debug, for all peers. Send traffic to the peer during "
                         "that time. Both are OFF afterwards, even if someone had them on before")
    ap.add_argument("--mtu", type=_mtu_host, metavar="HOST",
                    help="also find the largest packet that gets through the tunnel, with pings from the "
                         "gateway to HOST, the IPv4 address of a host behind the peer; takes up to a minute")
    ap.add_argument("--message", action="store_true",
                    help="print a message to send to the administrator of the peer instead")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--save-raw", metavar="FILE",
                    help="also write the raw gateway output to FILE; it can contain sensitive network details")
    _add_anonymize_option(ap)
    ap.add_argument("--from-file", metavar="FILE",
                    help="diagnose from a saved raw capture instead of connecting")
    args = ap.parse_args(argv)
    if args.debug and args.from_file:
        ap.error("--debug needs a gateway, so it cannot be used with --from-file")
    if args.mtu and args.from_file:
        ap.error("--mtu needs a gateway, so it cannot be used with --from-file")
    if args.all == bool(args.peer):
        ap.error("give either a PEER or --all")
    for opt, given in (("--message", args.message), ("--mtu", args.mtu)):
        if args.all and given:
            ap.error(f"{opt} is for one PEER, so it cannot be used with --all")
    if args.message and args.json:
        ap.error("--message prints text, so it cannot be used with --json")
    _check_anonymize(ap, args)
    _require_target(ap, args, "with --host")
    return args


def _say(message: str) -> None:
    print(f"cp-vpn: {render.clean(message)}", file=sys.stderr, flush=True)


def _fetch_for_diagnosis(args: argparse.Namespace) -> str:
    if not args.debug:
        return fetch_diag(_target(args), args.peer)
    whom = args.peer or "every peer that is not up"

    where = (f"for {args.debug} seconds on this gateway" if args.local
             else f"at {args.host} for {args.debug} seconds")
    _say(f"switching VPN debug on {where} (IKE trace and VPN daemon, "
         f"all peers); send traffic to {whom} during that time")
    try:
        return fetch_diag(_target(args), args.peer, args.debug,
                          on_debug=lambda: _say(f"debug is on: send traffic to {whom} now"))
    except (CollectError, KeyboardInterrupt) as e:
        if isinstance(e, KeyboardInterrupt) or debug_may_be_on(e.output):
            _say("warning: stopped early, so it is not confirmed that VPN debug is off. The gateway is "
                 "set to switch it off by itself; to be sure, run these on the gateway: "
                 + STOP_COMMANDS)
        raise


def _save_private(path: str, text: str) -> None:
    """Write a capture; a new file is readable by its owner only."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _diagnosis_capture(args: argparse.Namespace) -> str:
    """Collect, or read the file, and save it if asked to."""
    if args.from_file:
        raw = Path(args.from_file).read_text(encoding="utf-8", errors="replace")
    else:
        raw = _fetch_for_diagnosis(args)
    # First, so that nothing that fails later can hide that debug is still on.
    for problem in capture_problems(raw):
        _say(f"warning{' from when this was captured' if args.from_file else ''}: {problem}")

    if args.mtu:
        from .diagnose import mtu_source
        _say(f"testing the packet size to {args.mtu}; this takes up to a minute")
        try:
            section = fetch_mtu(_target(args), args.mtu, mtu_source(raw))
        except CollectError as e:
            _say(f"warning: no packet size test: {e}")
        else:
            raw = add_section(raw, "mtu", section)
    if args.save_raw:
        _save_capture(args, raw)
    return raw


def _diagnose_peer(args: argparse.Namespace, raw: str):
    from .diagnose import diagnose  # only this command needs it
    names = {}
    if not args.from_file:
        snap = build(raw)
        NameCache().apply(snap)
        names = {p.name.lower(): p for p in snap.peers if p.name}
    try:
        return diagnose(raw, args.peer)
    except LookupError:
        # The gateway does not name a peer without SAs, but we may remember it.
        known = names.get(args.peer.lower())
        if not known:
            raise
        d = diagnose(raw, known.ip)
        return replace(d, peer=f"{known.name} ({known.ip})") if d.peer == known.ip else d


def _diagnose_all(args: argparse.Namespace, raw: str) -> int:
    from .diagnose import Capture
    c = Capture(raw)
    if not args.from_file:
        NameCache().apply(c.snap)
    total = sum(p.configured for p in c.snap.peers)
    if not total:  # exit status 0 would say that all is well
        raise CollectError("this gateway has no configured peers, or did not return its VPN policy")
    found = [c.diagnose(p.ip) for p in c.not_up()]
    print(render.summary_json(found, c.snap.gateway, total) if args.json
          else render.summary(found, total, width=render.output_width()))
    return 1 if found else 0


def _diagnose(args: argparse.Namespace) -> int:
    raw = _diagnosis_capture(args)
    missing = missing_data(raw)
    code = _diagnose_all(args, raw) if args.all else _diagnose_one(args, raw)
    if missing:
        _say(missing.replace("it", "the gateway", 1) + "; the status is not complete")
    return 2 if missing else code


def _diagnose_one(args: argparse.Namespace, raw: str) -> int:
    d = _diagnose_peer(args, raw)
    if args.message:
        from .message import remote_message
        text = remote_message(d)
        if text:
            print("\n".join(map(render.clean_line, text.splitlines())))
        else:
            _say("there is nothing to tell the other side: the tunnel is up")
    else:
        print(render.diagnosis_json(d) if args.json else render.diagnosis(d, width=render.output_width()))
    return 0 if d.status == UP else 1


def diagnose_main(argv: list[str]) -> int:
    args = parse_diagnose_args(argv)
    try:
        return _diagnose(args)
    except KeyboardInterrupt:
        return 2  # 0 would mean that the peer is up
    except (CollectError, OSError) as e:
        _say(str(e))
        return 2
    except Exception as e:
        if isinstance(e, LookupError) and not isinstance(e, (KeyError, IndexError)):
            _say(str(e))
            return 2
        # A bug. Python would exit with 1, which here means "peer has a problem".
        for line in traceback.format_exc().splitlines():
            print(render.clean(line), file=sys.stderr)
        return 2


# ---------------------------------------------------------------- tui

TUI_PERSIST = 360  # the shared SSH connections outlive the longest refresh interval


def _refresh_seconds(text: str) -> int:
    from .tui import MAX_REFRESH, MIN_REFRESH
    if not (text.isascii() and text.isdigit() and MIN_REFRESH <= int(text[:9]) <= MAX_REFRESH):
        raise argparse.ArgumentTypeError(
            f"SECONDS must be a whole number from {MIN_REFRESH} to {MAX_REFRESH}, not {text!r}")
    return int(text)


def parse_tui_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="cp-vpn tui",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"cp-vpn {__version__}: a live view of the site-to-site VPNs of several Check "
                    "Point gateways,\none tab each, refreshed every 10 seconds or more.\n"
                    "\n"
                    "Gateways: the HOSTs given, or else those in the gateways file. On a gateway,\n"
                    "that gateway is the first tab, read locally.\n"
                    "\n"
                    "keys:\n"
                    "  Left/Right  gateway         Up/Down, Home, End  peer\n"
                    "  F5, Space   refresh now     + / -   refresh interval (10 s at least)\n"
                    "  r           reset the peer's IKE and IPsec SAs: vpn tu del IP (asks first)\n"
                    "  R           reset its IPsec SAs only: vpn tu del ipsec IP (asks first)\n"
                    "  d           VPN debug on this gateway for 15 s; each press adds 15 s\n"
                    "              (10 minutes in all); when it ends, the selected peer is\n"
                    "              diagnosed from what was logged\n"
                    "  D           debug off now\n"
                    "  Enter       diagnose the selected peer (read-only)\n"
                    "  PgUp/PgDn   scroll the events     ?  help\n"
                    "  q, Ctrl-C   quit; debug is switched off first",
        epilog=f"Gateways file: {gateways.default_path()} (INI: one [name] section per gateway,\n"
               "with host, and user, port, identity if needed). Edit it freely; --save adds to it.\n"
               "Passwords are never stored.",
    )
    ap.add_argument("hosts", nargs="*", metavar="HOST",
                    help="gateway addresses, or section names of the gateways file; leave them out "
                         "to use the whole file")
    _add_connection_options(ap)
    ap.add_argument("--save", action="store_true",
                    help="also add the HOSTs (with -u, -p, -i) to the gateways file, named after "
                         "each gateway's host name")
    ap.add_argument("--gateways", metavar="FILE",
                    help="the gateways file to read and --save to")
    ap.add_argument("--refresh", type=_refresh_seconds, default=10, metavar="SECONDS",
                    help="refresh every SECONDS (default and least 10)")
    ap.add_argument("--ascii", action="store_true",
                    help="draw with ASCII characters only (automatic if the locale is not UTF-8)")
    args = ap.parse_args(argv)
    if args.save and not args.hosts:
        ap.error("--save saves the HOSTs given, and none were")
    return args


def _unique_label(label: str, taken: set) -> str:
    out, n = label, 2
    while out.lower() in taken:
        out, n = f"{label}-{n}", n + 1
    taken.add(out.lower())
    return out


def tui_main(argv: list[str]) -> int:
    import socket

    from .collect import TUI_SCRIPT, local_addresses, own_addresses, split_sections
    from .tui import App, Tab

    args = parse_tui_args(argv)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        _say("tui needs a terminal")
        return 2
    path = _gateways_path(args)
    user = args.user or os.environ.get("CP_VPN_USER")
    ssh_opts = [x for o in args.ssh_opts for x in ("-o", o)]
    if args.hosts:
        try:
            entries, sections = [], set()
            for h in args.hosts:
                g = gateways.find(h, path)
                if g:
                    sections.add(g.host)
                    entries.append(gateways.Gateway(g.name, g.host, args.user or g.user, args.port or g.port,
                                                    args.identity or g.identity))
                else:
                    entries.append(gateways.Gateway(h, gateways.check_host(h)))
        except ValueError as e:
            _say(str(e))
            return 2
        from_file = False
    else:
        try:
            entries = gateways.load(path)
            sections = {e.host for e in entries}
        except gateways.GatewaysFileError as e:
            _say(str(e))
            return 2
        from_file = True

    local = on_gateway()
    tabs: list = []
    taken: set = set()
    if local:
        me = socket.gethostname().split(".")[0] or "this gateway"
        mine = {me.lower(), socket.gethostname().lower()} | set(local_addresses())
        for e in [e for e in entries if e.host.lower() in mine]:
            _say(f"{e.host} is this gateway: it is the first tab, read locally")
        entries = [e for e in entries if e.host.lower() not in mine]
        tabs.append(Tab(_unique_label(me, taken), Target("", "", local=True), host=""))
    if not entries and not local:
        _say(f"no gateways given; pass them (cp-vpn tui HOST ... -u USER), or save some to "
             f"{path} with --save; on a Check Point gateway it runs without any")
        return 2

    targets = []
    for e in entries:
        who = e.user or user
        if not who:
            where = f"[{e.name}] in {path}" if from_file else e.host
            _say(f"no user for {where}; pass it with -u USER, set CP_VPN_USER"
                 + (", or add 'user = NAME' to the section" if from_file else ""))
            return 2
        targets.append((e, Target(e.host, who, e.port or args.port or 22, e.identity or args.identity,
                                  extra_ssh_opts=ssh_opts, persist=TUI_PERSIST)))

    # Log in before the screen is up: a password prompt needs the plain terminal.
    first = {}
    try:
        for e, t in targets:
            name = e.name if e.host in sections else e.host
            _say(f"connecting to {name}" + (f" ({e.host})" if name != e.host else "") + "...")
            try:
                raw = fetch_raw(t, TUI_SCRIPT)
                snap = build(raw)
                first[e.host] = (snap, own_addresses(split_sections(raw).get("addresses", "")), "")
            except CollectError as err:
                _say(str(err))
                first[e.host] = (None, [], str(err))
            except ValueError as err:  # output that does not parse
                first[e.host] = (None, [], f"internal error: {err}")
            t.batch = True  # no prompts once the screen is up
    except KeyboardInterrupt:
        return 2

    for e, t in targets:
        snap = first[e.host][0]
        title = e.name if e.host in sections else (snap.gateway if snap and snap.gateway else e.host)
        tabs.append(Tab(_unique_label(render.clean(title) or e.host, taken), t, host=e.host))

    if args.save:
        new = [gateways.Gateway(first[e.host][0].gateway if first[e.host][0] else e.host, e.host,
                                user=t.user, port=t.port if t.port != 22 else None,
                                identity=t.identity) for e, t in targets]
        try:
            added, already = gateways.save(path, new)
        except (OSError, ValueError) as err:
            _say(f"could not save the gateways: {err}")
        else:
            _say(f"saved {len(added)} gateway{'' if len(added) == 1 else 's'} to {path}"
                 + (f" ({', '.join(g.host for g in already)} already there)" if already else ""))

    from . import tui_curses
    app = App(tabs, interval=args.refresh, names=NameCache())
    for tab in tabs:
        snap, addresses, error = first.get(tab.host, (None, [], "")) if tab.host else (None, [], "")
        if snap is not None:
            snap.source = "ssh"
            NameCache().apply(snap)
            app.apply(tab, snap, addresses)
        elif error:
            tab.error = error
            app.event(tab.label, f"cannot collect: {error}", "bad")
    try:
        tui_curses.run(app, ascii=args.ascii or tui_curses.ascii_wanted())
    finally:
        for message in app.exit_messages:
            _say(message)
    return 0


def _wanted(args: argparse.Namespace):
    return lambda ip, name: ((not args.peer or any(is_named(w, ip, name) for w in args.peer))
                             and not any(is_named(w, ip, name) for w in args.ignore))


def _named(args: argparse.Namespace):
    return lambda p: any(is_named(w, p.ip, p.name) for w in args.peer)


def _changes(known: dict, x: _Look) -> list[dict]:
    """The changes that this look found. They are put into `known`."""
    from . import state
    args, k = x.args, state.key(x.args.host or "", x.args.port)
    confirm = args.confirm or 1
    if state.outdated(known, k, x.started):
        return []
    if x.snap is None:
        return state.failure(known, k, x.started, x.error, confirm)
    changes = state.compare(known, k, x.started, x.snap, _wanted(args), _named(args), confirm, args.remind or 0)
    for c in changes:
        if _went_down(c) and c["ip"] in x.why:
            c["why"] = x.why[c["ip"]]
    return changes


def _went_down(c: dict) -> bool:
    return c["type"] in ("status", "added") and c["to"] != UP


def _look_and_diagnose(args: argparse.Namespace, f) -> _Look:
    """With --why, diagnose the peers that will be reported as not up. This is done
    before the state file is locked, so that no other run has to wait for it."""
    x = _look(args)
    if not args.why or not x.snap:
        return x
    known = f.load()
    down = [c["ip"] for c in _changes(known, x) if _went_down(c)]
    if not down:
        return x
    from . import state
    from .diagnose import Capture, in_short
    try:
        c = Capture(fetch_diag(_target(args), "", limit=WHY_SECONDS))
    except Exception as e:  # whatever it is, the alert must go out
        x.why = dict.fromkeys(down, f"The cause is not known, as the diagnosis failed: {e}")
        return x
    peers = known[state.key(args.host or "", args.port)]["peers"]
    for ip in down:
        try:
            x.why[ip] = in_short(c.diagnose(ip, peers[ip].get("up")))
        except Exception as e:
            x.why[ip] = "The cause is not known, as " + (
                "the gateway did not list this peer any more when cp-vpn looked for it"
                if ip not in {p.ip for p in c.snap.peers} else f"the diagnosis failed: {e}")
    return x


def _print_changes(args: argparse.Namespace, told: list[tuple]) -> None:
    """told: (section, host, name, changes) of each gateway that has changes."""
    from . import state
    if not told:
        return
    if args.json:
        print(render.all_changes_json(told) if args.all_gateways else render.changes_json(*told[0][1:]), flush=True)
        return
    text = "\n\n".join(state.text(host, name or section, changes) for section, host, name, changes in told)
    print("\n".join(map(render.clean_line, text.splitlines())), flush=True)


def state_main(args: argparse.Namespace) -> int:
    """--state: print what has changed since the last run, then save the new state."""
    from . import cplog, state
    f = state.StateFile(args.state)
    try:
        f.load()  # find out now if it is no good, not after a minute of collecting
        looks = _at_once(lambda one: _look_and_diagnose(one, f), args.each)
        told, to_send, log_error = [], [], ""
        absent = _nowhere(args.peer + args.ignore, looks) if any(x.snap for x in looks) else []
        with f.locked() as known:
            keys = [state.key(x.args.host or "", x.args.port) for x in looks]
            # One that was there before is told as removed.
            unknown = [w for w in absent if not any(state.known(known, k, w) for k in keys)]
            for x, k in zip(looks, keys):
                changes = _changes(known, x)
                if changes:
                    told.append((x.args.section, x.args.host or "this gateway", known[k]["name"], changes))
                if args.cplog is None:
                    continue
                if x.snap:  # without data there is no way to log either
                    cplog.queue(known[k], cplog.logs(changes, x.snap, x.args.host or ""))
                    claimed = cplog.claim(known[k], time.time())
                    if claimed:
                        to_send.append((x, k, claimed))
                        continue
                log_error = log_error or _counts(args, known[k].get("cplog", {}).get("error", ""))
            _print_changes(args, told)
            # Saved after it is told: rather twice than never.
        if to_send:
            sent = _at_once(lambda s: _send_logs(s[0].args, f, s[1], s[2], s[0].snap), to_send)
            for message in (m for _, messages in sent for m in messages):  # in the order of the gateways
                _say(message)
            log_error = max(_counts(args, error, messages) for error, messages in sent) or log_error
    except (state.StateError, OSError) as e:
        _say(str(e))
        return 2
    except KeyboardInterrupt:
        return 2
    complete = all(x.snap for x in looks)
    for want in unknown if complete else []:
        if want in args.peer:
            _say(_unknown_peer(want, looks[0].snap) if len(looks) == 1
                 else f"{want!r} is not a peer of any of these gateways")
        elif any(c["type"] == "first_run" for t in told for c in t[3]):  # not by mail every five minutes
            _say(f"note: --ignore {want}: no such peer on "
                 + ("any of these gateways" if args.all_gateways else "this gateway"))
    if not complete or log_error or any(w in args.peer for w in absent):
        return 2
    wanted, named = _wanted(args), _named(args)
    return 0 if all(p.status == UP for x in looks for p in x.snap.peers
                    if (p.configured or named(p)) and wanted(p.ip, p.name)) else 1


def _counts(args: argparse.Namespace, error: str, told: list[str] | None = None) -> str:
    """The error of --cplog, if it is one for the exit status. Some of many gateways
    may never be able to log: once that is told, it must not hide what else fails."""
    from . import cplog
    return "" if args.all_gateways and error == cplog.NO_TOOL and not told else error


def _send_logs(args: argparse.Namespace, f, k: str, claimed: tuple,
               snap: Snapshot) -> tuple[str, list[str]]:
    """Send the waiting logs. Returns why they could not be sent, or "", and what to say."""
    from . import cplog
    claim, items = claimed
    result = None  # interrupted: the logs wait for the next run
    try:
        result = cplog.send(_target(args), items, args.cplog, snap.address)
    finally:
        with f.locked() as known:
            told = cplog.settle(known[k], claim, result) if k in known else []
    return result.error, [f"{args.section}: {m}" if args.section else m for m in told]


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["diagnose"]:
        return diagnose_main(argv[1:])
    if argv[:1] == ["tui"]:
        return tui_main(argv[1:])
    if argv[:1] == ["upgrade"]:
        from . import upgrade  # only here: nothing else may contact the internet
        return upgrade.main(argv[1:])
    args = parse_args(argv)
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ

    if args.state:
        return state_main(args)

    def show(snap):
        if args.json:
            print(render.as_json(snap))
        else:
            print(render.text(snap, color=color, detail=not args.brief, width=render.output_width()))

    def show_all(found):
        print(render.all_json(found) if args.json
              else render.all_text(found, color=color, width=render.output_width()))

    try:
        if not args.watch and args.all_gateways:
            return _all_status(args, show_all)
        if not args.watch:
            snap = snapshot_once(args)
            show(snap)
            if args.missing:
                _say(args.missing.replace("it", "the gateway", 1) + "; the status is not complete")
                return 2  # 0 would mean that every peer is up
            return _status_code(args, snap)
        while True:
            def clear():
                if sys.stdout.isatty() and not args.json:
                    print("\033[H\033[2J", end="")

            if args.all_gateways:
                _all_status(args, lambda found: (clear(), show_all(found)))
            else:
                try:
                    snap = snapshot_once(args)
                    body = None
                except CollectError as e:
                    snap, body = None, f"error: {render.clean(str(e))}"
                clear()
                if snap:
                    show(snap)
                else:
                    print(body)
            if not args.json:
                print(f"\n(refreshing every {args.watch:g}s, Ctrl-C to quit)")
            sys.stdout.flush()
            time.sleep(args.watch)
    except (CollectError, UnknownPeer) as e:
        _say(str(e))
        return 2
    except (ValueError, OverflowError) as e:  # 1 would mean that a peer is not up
        _say(f"the gateway returned output that cannot be read: {e}")
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
