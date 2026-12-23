# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""cp-vpn upgrade, with a real single file and an HTTPS server on this computer."""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from cp_vpn import __version__, cli, upgrade

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import make_pyz  # noqa: E402

NEW = "99.10.0"
JSON, FILE = "/assets/1?token=x", "/assets/2?token=x"
# What a test sets here cannot be set from outside the program.
DRIVER = """
import os, ssl, sys
pyz, source, ca, before = sys.argv[1:5]
sys.path.insert(0, pyz)
from cp_vpn import cli, upgrade
upgrade.RELEASES = source
upgrade.HOSTS = {source.split("/")[2]}
upgrade._context = lambda: ssl.create_default_context(cafile=ca)
exec(before)
sys.exit(cli.main(sys.argv[5:]))
"""


def rebuilt(pyz: bytes, version: str, **files) -> bytes:
    """The same file as another version. files: name with _ for / and . -> new text"""
    out = io.BytesIO()
    out.write(b"#!/usr/bin/env python3\n")
    with zipfile.ZipFile(io.BytesIO(pyz)) as src, zipfile.ZipFile(out, "a", zipfile.ZIP_DEFLATED) as dst:
        for name in src.namelist():
            data = src.read(name)
            if name == "cp_vpn/__init__.py":
                data = data.replace(__version__.encode(), version.encode())
            data = files.get(re.sub(r"\W", "_", name), data)
            if data is not None:
                dst.writestr(name, data)
    return out.getvalue()


def described(data: bytes, version: str = NEW, **changes) -> dict:
    d = {"format": 1, "version": version,
         "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "min_python": "3.7"}
    d.update(changes)
    return d


class LatestTests(unittest.TestCase):
    def test_good(self):
        r = upgrade.parse_latest(json.dumps(described(b"x", later="ignored")).encode())
        self.assertEqual((r.version, r.size), (NEW, 1))

    def test_every_field_is_checked(self):
        bad = [("format", None), ("format", "1"), ("format", True), ("format", 0),
               ("version", "1.2"), ("version", "1.2.3-rc1"), ("version", "01.2.3"), ("version", "1.2.3\n"),
               ("version", "../../x"), ("version", "\u0661.2.3"), ("version", 5), ("version", None),
               ("sha256", "A" * 64), ("sha256", "a" * 63), ("sha256", None),
               ("size", 0), ("size", -1), ("size", "5"), ("size", True), ("size", 1.5), ("size", 10 ** 9),
               ("min_python", "3"), ("min_python", 3.7), ("min_python", None)]
        for key, value in bad:
            with self.assertRaises(upgrade.UpgradeError, msg=(key, value)):
                upgrade.parse_latest(json.dumps(described(b"x", **{key: value})).encode())
        for data in (b"", b"[]", b"null", b"\xff", b"{", b"[" * 9000, b"<html>"):
            with self.assertRaises(upgrade.UpgradeError, msg=data[:9]):
                upgrade.parse_latest(data)

    def test_newer_format(self):
        with self.assertRaisesRegex(upgrade.UpgradeError, "by hand"):
            upgrade.parse_latest(b'{"format": 2}')

    def test_versions_compare_as_numbers(self):
        self.assertGreater(upgrade.numbers("1.10.0"), upgrade.numbers("1.9.9"))

    def test_only_https_and_only_our_host(self):
        self.assertEqual(upgrade.RELEASES, "https://github.com/undergroundlabsdev/cp-vpn-tool/releases/")
        text = (ROOT / "cp_vpn" / "upgrade.py").read_text()
        self.assertIsNone(re.search(r"environ\b|getenv", text))
        for good in ("https://github.com/x", "https://release-assets.githubusercontent.com/x?a=b"):
            upgrade._check_url(good)
        for bad in ("http://github.com/x", "https://github.com.example.com/x", "https://xgithub.com/",
                    "https://github.com@example.com/", "https://u:p@github.com/", "https://github.com:444/",
                    "https://raw.githubusercontent.com/x", "https://example.com/github.com", "file:///etc/passwd", ""):
            with self.assertRaises(upgrade.UpgradeError, msg=bad):
                upgrade._check_url(bad)
        with mock.patch.object(upgrade, "RELEASES", "http://127.0.0.1:1/"):
            with self.assertRaisesRegex(upgrade.UpgradeError, "not GitHub over HTTPS"):
                upgrade.download("x", 5, 5)

    def test_certificates_are_always_verified(self):
        c = upgrade._context()
        self.assertEqual((c.verify_mode, c.check_hostname), (ssl.CERT_REQUIRED, True))

    def test_no_other_module_goes_online(self):
        for f in (ROOT / "cp_vpn").glob("*.py"):
            text = f.read_text(encoding="utf-8")
            if f.name != "upgrade.py":
                self.assertIsNone(re.search(r"^\s*(import|from) (urllib|http|ssl)\b", text, re.M), f.name)
        code = "import sys; from cp_vpn import cli; cli.main(['--from-file', sys.argv[1]]); " \
               "sys.exit('cp_vpn.upgrade' in sys.modules)"
        p = subprocess.run([sys.executable, "-c", code, str(ROOT / "tests/fixtures/lab_one_up.txt")],
                           cwd=str(ROOT), stdout=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0)

    def test_from_source_it_refuses_without_going_online(self):
        err = io.StringIO()
        with mock.patch.object(upgrade, "_get", side_effect=AssertionError), \
                mock.patch.object(sys, "stderr", err):
            self.assertEqual(cli.main(["upgrade"]), 2)
        self.assertIn("runs from the source code", err.getvalue())


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append((self.path, dict(self.headers)))
        answer = self.server.files.get(self.path, (404, b"no"))
        if callable(answer):
            return answer(self)
        code, body = answer
        self.send_response(code)
        if code == 302:
            self.send_header("Location", body.decode())
            body = b""
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # the client went away on purpose


@unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
class InstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.pem = cls.base / "both.pem"
        key, crt = cls.base / "key.pem", cls.base / "crt.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "2", "-subj", "/CN=test",
                        "-addext", "subjectAltName=IP:127.0.0.1"], check=True, stderr=subprocess.DEVNULL)
        cls.ca = crt
        cls.current = make_pyz.build(cls.base / "cp-vpn.pyz").read_bytes()
        cls.new = rebuilt(cls.current, NEW)
        cls.server = QuietServer(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(crt), str(key))
        cls.server.socket = tls.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name).resolve()
        self.file = self.dir / "cp-vpn"
        self.file.write_bytes(self.current)
        self.file.chmod(0o750)
        self.server.seen = []
        self.publish(self.new)

    def publish(self, data, version=NEW, **changes):
        """As GitHub does it: two redirects for latest.json, one for the file."""
        tag = f"/download/v{version}/"
        self.server.files = {
            "/latest/download/latest.json": (302, f"{tag}latest.json".encode()),
            f"{tag}latest.json": (302, b"/assets/1?token=x"), f"{tag}cp-vpn.pyz": (302, b"/assets/2?token=x"),
            JSON: (200, json.dumps(described(data, version, **changes)).encode()), FILE: (200, data)}

    def upgrade(self, *args, file=None, before="", host="127.0.0.1", ca=None):
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        p = subprocess.run([sys.executable, "-I", "-c", DRIVER, str(file or self.file),
                            f"https://{host}:{self.port}/", str(ca or self.ca), before, "upgrade", *args],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                           timeout=60, env=env, cwd="/")
        self.assertNotIn("Traceback", p.stderr)
        return p.returncode, p.stdout, p.stderr

    def refused(self, *words, **kw):
        code, out, err = self.upgrade(**kw)
        self.assertEqual((code, out), (2, ""), err)
        for w in words:
            self.assertIn(w, err)
        self.unchanged()
        return err

    def unchanged(self):
        self.assertEqual(self.file.read_bytes(), self.current)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["cp-vpn"])

    def test_upgrade(self):
        code, out, err = self.upgrade()
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"from {__version__} to {NEW}", out)
        self.assertEqual(self.file.read_bytes(), self.new)
        old = self.dir / "cp-vpn.old"
        self.assertEqual(old.read_bytes(), self.current)
        for f in (self.file, old):
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o750)
        self.assertEqual(len(list(self.dir.iterdir())), 2)
        self.assertEqual(subprocess.run([str(self.file), "--version"], stdout=subprocess.PIPE).stdout,
                         f"cp-vpn {NEW}\n".encode())
        self.assertEqual([p for p, _ in self.server.seen], [
            "/latest/download/latest.json", f"/download/v{NEW}/latest.json", JSON, f"/download/v{NEW}/cp-vpn.pyz", FILE])
        for _, headers in self.server.seen:
            self.assertEqual(headers.pop("User-Agent"), f"cp-vpn/{__version__}")
            self.assertLessEqual(set(headers), {"Host", "Connection", "Accept-Encoding"})

    def test_check_changes_nothing(self):
        code, out, _ = self.upgrade("--check")
        self.assertEqual(code, 1)
        self.assertIn(f"{NEW} is available", out)
        self.publish(self.new, min_python="9.0")
        code, out, _ = self.upgrade("--check")
        self.assertEqual(code, 1)
        self.assertIn("needs Python 9.0", out)
        self.publish(self.current, __version__)
        self.assertEqual(self.upgrade("--check")[0], 0)
        self.server.files = {}
        self.assertEqual(self.upgrade("--check")[0], 2)
        self.unchanged()

    def test_same_or_older_is_not_installed(self):
        for version in (__version__, "0.99.99"):
            self.publish(rebuilt(self.current, version), version)
            code, out, _ = self.upgrade()
            self.assertEqual(code, 0)
            self.assertIn("up to date", out)
            self.unchanged()

    def test_minimum_python(self):
        self.publish(self.new, min_python="9.0")
        self.refused("needs Python 9.0")

    def test_symbolic_link_stays(self):
        (self.dir / "bin").mkdir()
        link = self.dir / "bin" / "cp-vpn"
        link.symlink_to("../cp-vpn")
        self.assertEqual(self.upgrade(file=link)[0], 0)
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.read_bytes(), self.new)
        self.assertEqual([p.name for p in (self.dir / "bin").iterdir()], ["cp-vpn"])

    def test_damaged_downloads(self):
        path = FILE
        good = self.server.files[path][1]
        for body, word in ((good[:-1], "bytes instead of"), (good + b"x", "larger"),
                           (good[:-1] + b"x", "SHA-256"), (b"", "bytes instead of")):
            self.server.files[path] = (200, body)
            self.refused(word)
        self.server.files[path] = (404, b"")
        self.refused("404")

    def test_not_our_file(self):
        for data in (b"#!/usr/bin/env python3\nprint(1)\n", b"PK", self.new[23:],
                     rebuilt(self.current, NEW, cp_vpn_cli_py=None)):
            self.publish(data)
            self.refused("not a cp-vpn file")

    def test_must_run_and_tell_the_right_version(self):
        for data in (rebuilt(self.current, "99.9.9"), rebuilt(self.current, NEW, __main___py=b"raise SystemExit(3)"),
                     rebuilt(self.current, NEW, __main___py=b"import nonsense_module")):
            self.publish(data)
            self.refused("does not run here")

    def test_redirects_to_other_places(self):
        for path in (JSON, FILE):
            good = self.server.files[path]
            for to in (f"https://localhost:{self.port}/x", f"http://127.0.0.1:{self.port}/x", "https://example.com/x"):
                self.server.files[path] = (302, to.encode())
                self.refused("refused to download from")
            self.server.files[path] = (302, path.encode())
            self.refused("redirects too often")
            self.server.files[path] = good

    def test_nothing_published(self):
        self.server.files = {}
        self.refused("no release is published at")
        self.assertEqual(self.upgrade("--check")[0], 2)

    def test_certificates(self):
        system = "/nonexistent" if not ssl.get_default_verify_paths().cafile else ssl.get_default_verify_paths().cafile
        if os.path.exists(system):
            self.refused("cannot be verified", "Upgrade", ca=system)
        self.refused("cannot be verified", host="localhost")  # not the name in the certificate
        self.assertEqual(self.server.seen, [])

    def test_too_slow(self):
        def slow(h):
            h.send_response(200)
            h.end_headers()
            for _ in range(100):
                h.wfile.write(b" ")
                time.sleep(0.1)
        self.server.files[JSON] = slow
        start = time.monotonic()
        self.refused("within 1 seconds", before="upgrade.LATEST_SECONDS = 1")
        self.assertLess(time.monotonic() - start, 5)

    def test_no_connection(self):
        self.refused("cannot get", "copy the new file", before="upgrade.RELEASES = 'https://127.0.0.1:1/'; upgrade.HOSTS = {'127.0.0.1:1'}")

    def test_a_failure_at_any_step_leaves_a_whole_file(self):
        for step in ("os.fsync", "os.chmod", "os.replace"):
            for n in (1, 2):
                before = f"""
real, count = {step}, []
def broken(*a, **k):
    count.append(1)
    if len(count) == {n}: raise OSError("disk full")
    return real(*a, **k)
{step} = broken"""
                code, _, err = self.upgrade(before=before)
                self.assertEqual(code, 2, (step, n))
                self.assertIn("disk full", err)
                self.assertEqual(self.file.read_bytes(), self.current)
                old = self.dir / "cp-vpn.old"
                if old.exists():
                    self.assertEqual(old.read_bytes(), self.current)
                    old.unlink()
                self.unchanged()

    def test_killed_just_before_the_end(self):
        before = """
real, count = os.replace, []
def killed(*a):
    count.append(1)
    if len(count) == 2: os.kill(os.getpid(), 9)
    return real(*a)
os.replace = killed"""
        self.assertEqual(self.upgrade(before=before)[0], -9)
        self.assertEqual(self.file.read_bytes(), self.current)
        self.assertEqual(self.upgrade()[0], 0)
        self.assertEqual(self.file.read_bytes(), self.new)

    def test_two_at_once(self):
        self.refused("another upgrade", before=f"import fcntl; keep = os.open({str(self.dir)!r}, os.O_RDONLY); "
                                               "fcntl.flock(keep, fcntl.LOCK_EX)")

    def test_replaced_by_someone_else_meanwhile(self):
        other = rebuilt(self.current, "98.0.0")
        body = self.new

        def swap(h):
            self.file.write_bytes(other)
            h.send_response(200)
            h.send_header("Content-Length", str(len(body)))
            h.end_headers()
            h.wfile.write(body)
        self.server.files[FILE] = swap
        code, _, err = self.upgrade()
        self.assertEqual(code, 2)
        self.assertIn("in the meantime", err)
        self.assertEqual(self.file.read_bytes(), other)

    @unittest.skipIf(os.geteuid() == 0, "root may write everywhere")
    def test_directory_not_writable(self):
        self.dir.chmod(0o555)
        try:
            self.refused("may not write", f"sudo {self.file} upgrade", "Nothing was changed")
        finally:
            self.dir.chmod(0o755)

    def test_file_of_another_user(self):
        self.refused("belongs to another user", "sudo ", before="os.geteuid = lambda: 54321")


if __name__ == "__main__":
    unittest.main()
