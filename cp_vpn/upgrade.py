# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""cp-vpn upgrade: replace this file with the newest published version.

This module is the only code that contacts the internet, and only the upgrade
command loads it. Everything that comes from there is checked before use, since
the result may run as root on a firewall."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import glob
import hashlib
import io
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass

from . import __version__
from .render import clean

# On purpose there is no option or environment variable for these.
REPOSITORY = "undergroundlabsdev/cp-vpn-tool"
RELEASES = f"https://github.com/{REPOSITORY}/releases/"
# GitHub redirects release files to one of these, from https://api.github.com/meta.
# Not *.githubusercontent.com: other names there serve the files of any user.
HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
         "objects-origin.githubusercontent.com", "github-releases.githubusercontent.com"}
MAX_REDIRECTS = 4           # GitHub was seen to use two
LATEST = "latest/download/latest.json"
FORMAT = 1
MAX_LATEST = 10_000         # bytes
MAX_SIZE = 5_000_000        # bytes; the file has about 0.1 MB
MAX_UNPACKED = 50_000_000
LATEST_SECONDS = 20
FILE_SECONDS = 120
RUN_SECONDS = 30
CHECK_POINT_CAS = "/opt/CPshrd-*/conf/ca-bundle.crt"
BY_HAND = ('to upgrade without internet access here, see "Upgrade" in the README: '
           "copy the new file from a computer that has it")


class UpgradeError(RuntimeError):
    pass


@dataclass
class Release:
    version: str
    sha256: str
    size: int
    min_python: str


def _file_path(version: str) -> str:
    return f"download/v{version}/cp-vpn.pyz"


def numbers(version: str) -> tuple:
    return tuple(map(int, version.split(".")))


# ---------------------------------------------------------------- download

def _context() -> ssl.SSLContext:
    """Certificates are always verified. Gaia's python3 comes without CA
    certificates, so there Check Point's own list is used."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if not context.get_ca_certs():
        for name in glob.glob(CHECK_POINT_CAS):
            with contextlib.suppress(OSError):  # ssl.SSLError is one: not readable, or no list
                context.load_verify_locations(name)
    return context


def _check_url(url: str) -> None:
    u = urllib.parse.urlsplit(url)
    # The whole of netloc, so with a user name or a port it is another place.
    if u.scheme != "https" or u.netloc.lower() not in HOSTS:
        raise UpgradeError(f"refused to download from {u.scheme}://{u.netloc[:100]}, which is not GitHub over HTTPS")


class _Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(path: str, limit: int) -> bytes:
    _check_url(RELEASES + path)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_context()), _Redirects)
    request = urllib.request.Request(RELEASES + path, headers={"User-Agent": f"cp-vpn/{__version__}"})
    with opener.open(request, timeout=15) as r:
        if r.status != 200:
            raise UpgradeError(f"{RELEASES}{path}: unexpected answer {r.status}")
        return r.read(limit + 1)


def download(path: str, limit: int, seconds: float) -> bytes:
    """At most `limit` bytes, in at most `seconds`.

    In a thread, because a socket timeout starts again with every byte, and does
    not cover the name lookup."""
    result: list = []

    def work() -> None:
        try:
            result.append(_get(path, limit))
        except Exception as e:
            result.append(e)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(seconds)
    url = RELEASES + path
    if not result:
        raise UpgradeError(f"{url}: no complete answer within {seconds:g} seconds; {BY_HAND}")
    got = result[0]
    if isinstance(got, bytes):
        if len(got) > limit:
            raise UpgradeError(f"{url} is larger than expected")
        return got
    if isinstance(got, UpgradeError):
        raise got
    if isinstance(got, urllib.error.HTTPError):
        if 300 <= got.code < 400:
            raise UpgradeError(f"{url} redirects too often, or in a way that is not supported")
        if got.code == 404 and path == LATEST:
            raise UpgradeError(f"no release is published at {RELEASES} (404)")
        raise UpgradeError(f"{url}: the server answered {got.code} {got.reason}")
    reason = getattr(got, "reason", got)
    if isinstance(reason, ssl.SSLCertVerificationError):
        raise UpgradeError(f"the certificate of {url} cannot be verified ({reason.verify_message}). Either this "
                           f"computer has no list of trusted CAs, or something intercepts the connection; {BY_HAND}")
    raise UpgradeError(f"cannot get {url}: {reason}; {BY_HAND}")


def latest() -> Release:
    """What the newest version is.

    The hash in latest.json vouches for the file, so a signature of latest.json
    would vouch for both. It is to be checked here, over the bytes as they came
    and before anything reads them."""
    return parse_latest(download(LATEST, MAX_LATEST, LATEST_SECONDS))


def parse_latest(data: bytes) -> Release:
    try:
        d = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        d = None
    if not isinstance(d, dict) or type(d.get("format")) is not int or d["format"] < 1:
        raise UpgradeError(f"{RELEASES}{LATEST} is damaged")
    if d["format"] > FORMAT:
        raise UpgradeError("the newest version cannot be installed by this one; install it by hand")

    def text(key: str, pattern: str) -> str:
        value = d.get(key)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise UpgradeError(f"{RELEASES}{LATEST} is damaged: {key}")
        return value

    number = "(0|[1-9][0-9]{0,5})"
    version = text("version", rf"{number}\.{number}\.{number}")
    size = d.get("size")
    if type(size) is not int or not 0 < size <= MAX_SIZE:
        raise UpgradeError(f"{RELEASES}{LATEST} is damaged: size")
    return Release(version, text("sha256", "[0-9a-f]{64}"), size, text("min_python", rf"{number}\.{number}"))


# ---------------------------------------------------------------- checks

def check_file(data: bytes, release: Release) -> None:
    if len(data) != release.size:
        raise UpgradeError(f"the download has {len(data)} bytes instead of {release.size}")
    if hashlib.sha256(data).hexdigest() != release.sha256:
        raise UpgradeError("the download is damaged: its SHA-256 is not the published one")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            good = (data.startswith(b"#!/usr/bin/env python3\n")
                    and {"__main__.py", "cp_vpn/__init__.py", "cp_vpn/cli.py"} <= set(names)
                    and sum(i.file_size for i in z.infolist()) <= MAX_UNPACKED
                    and z.testzip() is None)
    except Exception:  # zipfile raises many kinds for a broken file
        good = False
    if not good:
        raise UpgradeError("the download is not a cp-vpn file")


def check_runs(path: str, version: str) -> None:
    try:
        p = subprocess.run([sys.executable or "python3", "-I", path, "--version"], cwd="/",
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=RUN_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise UpgradeError(f"the new version does not run here: {e}") from e
    out = p.stdout.decode(errors="replace").strip()
    if p.returncode or out != f"cp-vpn {version}":
        said = (out or p.stderr.decode(errors="replace").strip()).splitlines()[-1:]
        raise UpgradeError(f"the new version does not run here as cp-vpn {version}: "
                           f"{said[0][:200] if said else 'no output'}")


# ---------------------------------------------------------------- replacing the file

def installed() -> str:
    """The file that is running, not a symbolic link to it."""
    archive = getattr(globals().get("__loader__"), "archive", None)
    if not archive or not os.path.isfile(archive):
        raise UpgradeError("this runs from the source code, not from the single file cp-vpn.pyz, "
                           "so there is nothing to replace; update the source instead")
    return os.path.realpath(archive)


def _version_in(path: str) -> str:
    try:
        with zipfile.ZipFile(path) as z:
            m = re.search(rb'^__version__ = "([^"]+)"', z.read("cp_vpn/__init__.py"), re.M)
        return m.group(1).decode() if m else ""
    except Exception:
        return ""


def check_writable(path: str) -> None:
    folder = os.path.dirname(path)
    if not os.access(folder, os.W_OK | os.X_OK):
        why = f"you may not write in {folder}"
    elif os.geteuid() not in (0, os.stat(path).st_uid):
        why = f"{path} belongs to another user"
    else:
        return
    raise UpgradeError(f"{why}. Nothing was changed. Run it as a user who may, for example: "
                       f"sudo {shlex.quote(path)} upgrade")


@contextlib.contextmanager
def _only_one(folder: str) -> Iterator[None]:
    fd = os.open(folder, os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise UpgradeError("another upgrade is running") from None
        yield
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def _beside(path: str, data: bytes) -> Iterator[str]:
    """A temporary file in the same directory, gone at the end unless it was renamed."""
    fd, tmp = tempfile.mkstemp(prefix=".cp-vpn-upgrade-", dir=os.path.dirname(path))  # mode 0600
    try:
        with open(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        yield tmp
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def _like(tmp: str, st: os.stat_result) -> None:
    now = os.stat(tmp)
    if (now.st_uid, now.st_gid) != (st.st_uid, st.st_gid):
        os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)  # after chown, which may clear bits


def install(path: str, release: Release) -> str:
    """Replace the file at path. At every moment there is a whole one under its name."""
    with _only_one(os.path.dirname(path)):
        data = download(_file_path(release.version), release.size, FILE_SECONDS)
        check_file(data, release)
        with _beside(path, data) as new:
            check_runs(new, release.version)
            if _version_in(path) != __version__:
                raise UpgradeError(f"{path} was changed in the meantime; nothing was done")
            st = os.stat(path)
            with open(path, "rb") as f:
                before = f.read()
            with _beside(path, before) as old:
                _like(old, st)
                _like(new, st)
                os.replace(old, path + ".old")
                os.replace(new, path)
    return path + ".old"


# ---------------------------------------------------------------- command

def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="cp-vpn upgrade", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"Replace this file with the newest release at\n{RELEASES}\n\n"
                    "The download is checked before anything is replaced, and the old file is kept\n"
                    "as NAME.old. No other cp-vpn command contacts the internet.",
        epilog="Exit status: 0 = upgraded, or already up to date, 2 = error.\n"
               "With --check: 0 = up to date, 1 = there is a newer version, 2 = error.")
    ap.add_argument("--check", action="store_true", help="only tell whether there is a newer version")
    return ap.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        path = "" if args.check else installed()
        release = latest()
        if numbers(release.version) <= numbers(__version__):
            print(f"cp-vpn {__version__} is up to date (published: {release.version})")
            return 0
        here = "{}.{}".format(*sys.version_info)
        too_old = ""
        if numbers(release.min_python) > sys.version_info[:2]:
            too_old = f"cp-vpn {release.version} needs Python {release.min_python} or later; this is {here}"
        if args.check:
            print(f"cp-vpn {release.version} is available; this is {__version__}. "
                  + (f"But {too_old}." if too_old else "To install it: cp-vpn upgrade"))
            return 1
        if too_old:
            raise UpgradeError(too_old)
        check_writable(path)
        old = install(path, release)
    except (UpgradeError, OSError) as e:
        print(f"cp-vpn: {clean(str(e))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("cp-vpn: interrupted", file=sys.stderr)
        return 2
    print(f"{path}: upgraded from {__version__} to {release.version}. The old version is {old}")
    return 0
