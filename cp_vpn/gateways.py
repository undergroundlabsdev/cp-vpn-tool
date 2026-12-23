# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""The gateways file: the gateways `cp-vpn tui` shows when none are given, and
names to use for them wherever a host is given.

An INI file, one section per gateway, meant to be read and edited by people::

    [gw-hq]
    host = 203.0.113.10
    user = admin

Saving appends new sections as text, so that comments and hand edits stay as
they are. Passwords are never written.
"""

from __future__ import annotations

import configparser
import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path

HEADER = """\
# cp-vpn gateways: one section per gateway, used by "cp-vpn tui"
# and "cp-vpn --all-gateways".
# Give the section name in place of a host to use one: cp-vpn NAME
# Edit freely. Keys: host (required), user, port, identity (SSH key file).
# The section name is the tab label; the order here is the order of the tabs.
# Passwords are never stored here.
"""

KEYS = ("host", "user", "port", "identity")
_SAFE = re.compile(r"[A-Za-z0-9_.:%\[\]-]+\Z")  # host and user: no spaces, quotes or shell syntax


@dataclass
class Gateway:
    name: str
    host: str
    user: str | None = None
    port: int | None = None
    identity: str | None = None


class GatewaysFileError(ValueError):
    pass


def default_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "cp-vpn" / "gateways.ini"


def _parser() -> configparser.ConfigParser:
    return configparser.ConfigParser(interpolation=None, strict=True,
                                     inline_comment_prefixes=("#", ";"),
                                     default_section="\x00 no default section")


def check_host(host: str) -> str:
    if not host or host.startswith("-") or not _SAFE.match(host):
        raise ValueError(f"not a host name or address: {host!r}")
    return host


def _check_user(user: str) -> str:
    if not user or user.startswith("-") or not _SAFE.match(user):
        raise ValueError(f"not a user name: {user!r}")
    return user


def _port(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 1 <= int(text[:6]) <= 65535):
        raise ValueError(f"port must be a number from 1 to 65535, not {text!r}")
    return int(text)


def load(path: Path) -> list[Gateway]:
    """The gateways in the file, in file order; [] if there is no file."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as e:
        raise GatewaysFileError(f"cannot read {path}: {e}") from e
    return _parse(text, path)


def _parse(text: str, path: Path) -> list[Gateway]:
    cp = _parser()
    try:
        cp.read_string(text, source=str(path))
    except configparser.MissingSectionHeaderError as e:  # a ParsingError, so first
        raise GatewaysFileError(f"{path}, line {e.lineno}: a line before the first [section]") from e
    except configparser.ParsingError as e:
        line = e.errors[0][0] if e.errors else "?"
        raise GatewaysFileError(f"{path}, line {line}: not a 'key = value' line or a [section]") from e
    except configparser.DuplicateSectionError as e:
        raise GatewaysFileError(f"{path}, line {e.lineno}: section [{e.section}] is there twice") from e
    except configparser.DuplicateOptionError as e:
        raise GatewaysFileError(f"{path}, line {e.lineno}: [{e.section}] has '{e.option}' twice") from e
    except configparser.Error as e:
        raise GatewaysFileError(f"{path}: {e.message}") from e

    out = []
    for name in cp.sections():
        sec = cp[name]
        where = f"{path}, section [{name}]"
        unknown = [k for k in sec if k not in KEYS]
        if unknown:
            raise GatewaysFileError(f"{where}: unknown key '{unknown[0]}' "
                                    f"(known: {', '.join(KEYS)})")
        if not sec.get("host", "").strip():
            raise GatewaysFileError(f"{where}: has no 'host = ADDRESS' line")
        try:
            g = Gateway(name, check_host(sec["host"].strip()),
                        user=_check_user(sec["user"].strip()) if sec.get("user") else None,
                        port=_port(sec["port"].strip()) if sec.get("port") else None,
                        identity=sec.get("identity", "").strip() or None)
        except ValueError as e:
            raise GatewaysFileError(f"{where}: {e}") from e
        out.append(g)
    return out


def find(host: str, path: Path | None = None) -> Gateway | None:
    """The gateway whose section has this name, if any.

    A name in the file wins over a host of that name, as in ~/.ssh/config. An
    address is always an address, and works even if the file does not."""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    known = load(path or default_path())
    return next((g for g in known if g.name == host), None) or \
        next((g for g in known if g.name.lower() == host.lower()), None)


def clean_name(name: str) -> str:
    """A section name that needs no quoting and cannot break the file."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")


def _unique(name: str, taken: set) -> str:
    if name.lower() not in taken:
        return name
    n = 2
    while f"{name}-{n}".lower() in taken:
        n += 1
    return f"{name}-{n}"


def _section(g: Gateway) -> str:
    lines = [f"[{g.name}]", f"host = {g.host}"]
    if g.user:
        lines.append(f"user = {g.user}")
    if g.port and g.port != 22:
        lines.append(f"port = {g.port:d}")
    if g.identity:
        lines.append(f"identity = {g.identity}")
    return "\n".join(lines) + "\n"


def save(path: Path, new: list[Gateway]) -> tuple[list[Gateway], list[Gateway]]:
    """Append the gateways whose host is not in the file yet.

    Returns (added, already there). Existing text is never rewritten; a new
    directory is made 0700 and a new file 0600."""
    path = Path(path)
    for g in new:
        check_host(g.host)
        if g.user:
            _check_user(g.user)
        if g.identity and ("\n" in g.identity or "\r" in g.identity):
            raise ValueError(f"not a file name: {g.identity!r}")
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        text = None
    except (OSError, UnicodeDecodeError) as e:
        raise GatewaysFileError(f"cannot read {path}: {e}") from e
    existing = _parse(text, path) if text else []

    hosts = {g.host.lower() for g in existing}
    taken = {g.name.lower() for g in existing}
    added, already = [], []
    for g in new:
        if g.host.lower() in hosts:
            already.append(g)
            continue
        name = _unique(clean_name(g.name) or clean_name(g.host) or "gateway", taken)
        g = Gateway(name, g.host, g.user, g.port, g.identity)
        hosts.add(g.host.lower())
        taken.add(name.lower())
        added.append(g)
    if not added:
        return added, already

    out = "" if text else HEADER
    if text and not text.endswith("\n"):
        out += "\n"
    out += "".join("\n" + _section(g) for g in added)
    if text is None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with open(fd, "w", encoding="utf-8") as f:
        f.write(out)
    return added, already
