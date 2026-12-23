# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""The gateways file that `cp-vpn tui` reads, and --save writes."""
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cp_vpn import gateways
from cp_vpn.gateways import Gateway, GatewaysFileError, load, save


class PathTests(unittest.TestCase):
    def test_default_path_honours_xdg_config_home(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "/x/conf"}):
            self.assertEqual(gateways.default_path(), Path("/x/conf/cp-vpn/gateways.ini"))

    def test_default_path_without_xdg(self):
        env = {k: v for k, v in os.environ.items() if k != "XDG_CONFIG_HOME"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(gateways.default_path(),
                             Path.home() / ".config" / "cp-vpn" / "gateways.ini")


class FileCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "conf" / "cp-vpn" / "gateways.ini"

    def write(self, text):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(text)


class LoadTests(FileCase):
    def test_missing_file_is_empty(self):
        self.assertEqual(load(self.path), [])

    def test_sections_in_file_order(self):
        self.write("# my gateways\n\n[gw-03]\nhost = 10.50.103.131\nuser = admin\n\n"
                   "[gw-01]\nhost = 10.50.103.103\nport = 2222\nidentity = ~/.ssh/lab\n")
        self.assertEqual(load(self.path), [
            Gateway("gw-03", "10.50.103.131", user="admin"),
            Gateway("gw-01", "10.50.103.103", port=2222, identity="~/.ssh/lab"),
        ])

    def test_semicolon_comments_and_case_of_keys(self):
        self.write("; note\n[gw]\nHost = 10.0.0.1\n")
        self.assertEqual(load(self.path), [Gateway("gw", "10.0.0.1")])

    def test_syntax_error_names_file_and_line(self):
        self.write("[gw]\nhost = 10.0.0.1\nthis line is wrong\n")
        with self.assertRaises(GatewaysFileError) as e:
            load(self.path)
        self.assertIn(str(self.path), str(e.exception))
        self.assertIn("line 3", str(e.exception))

    def test_key_before_any_section(self):
        self.write("host = 10.0.0.1\n")
        with self.assertRaises(GatewaysFileError) as e:
            load(self.path)
        self.assertIn("line 1", str(e.exception))

    def test_duplicate_section(self):
        self.write("[gw]\nhost = 10.0.0.1\n[gw]\nhost = 10.0.0.2\n")
        with self.assertRaises(GatewaysFileError) as e:
            load(self.path)
        self.assertIn("line 3", str(e.exception))

    def test_section_without_host(self):
        self.write("[gw]\nuser = admin\n")
        with self.assertRaises(GatewaysFileError) as e:
            load(self.path)
        self.assertIn("[gw]", str(e.exception))
        self.assertIn("host", str(e.exception))
        self.assertIn(str(self.path), str(e.exception))

    def test_bad_port(self):
        for port in ("ssh", "0", "70000", "-1"):
            with self.subTest(port):
                self.write(f"[gw]\nhost = 10.0.0.1\nport = {port}\n")
                with self.assertRaises(GatewaysFileError) as e:
                    load(self.path)
                self.assertIn("port", str(e.exception))

    def test_unknown_key(self):
        self.write("[gw]\nhost = 10.0.0.1\npassword = secret\n")
        with self.assertRaises(GatewaysFileError) as e:
            load(self.path)
        self.assertIn("password", str(e.exception))
        self.assertNotIn("secret", str(e.exception))

    def test_host_that_looks_like_an_option(self):
        self.write("[gw]\nhost = -oProxyCommand=x\n")
        with self.assertRaises(GatewaysFileError):
            load(self.path)

    def test_no_interpolation(self):
        self.write("[gw]\nhost = 10.0.0.1\nidentity = ~/keys/%(x)s\n")
        self.assertEqual(load(self.path)[0].identity, "~/keys/%(x)s")

    def test_unreadable_file(self):
        self.path.mkdir(parents=True)  # a directory where the file should be
        with self.assertRaises(GatewaysFileError) as e:
            load(self.path)
        self.assertIn(str(self.path), str(e.exception))


class SaveTests(FileCase):
    def test_new_file_has_a_header_and_private_modes(self):
        added, already = save(self.path, [Gateway("gw-01", "10.50.103.103", user="admin")])
        self.assertEqual([g.name for g in added], ["gw-01"])
        self.assertEqual(already, [])
        text = self.path.read_text()
        self.assertTrue(text.startswith("# cp-vpn gateways"))
        self.assertIn("Passwords are never stored here", text)
        self.assertIn("[gw-01]\nhost = 10.50.103.103\nuser = admin\n", text)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)
        self.assertEqual(load(self.path), [Gateway("gw-01", "10.50.103.103", user="admin")])

    def test_port_22_is_not_written(self):
        save(self.path, [Gateway("a", "10.0.0.1", user="u", port=22),
                         Gateway("b", "10.0.0.2", user="u", port=2222, identity="/k")])
        text = self.path.read_text()
        self.assertEqual(text.count("port ="), 1)
        self.assertIn("[b]\nhost = 10.0.0.2\nuser = u\nport = 2222\nidentity = /k\n", text)

    def test_existing_text_is_kept_exactly(self):
        original = ("# my own notes\n[lab]   ; the lab box\nhost = 10.0.0.9\n"
                    "user = me\n# trailing comment without newline")
        self.write(original)
        save(self.path, [Gateway("new", "10.0.0.10", user="u")])
        text = self.path.read_text()
        self.assertTrue(text.startswith(original + "\n"))
        self.assertEqual([g.name for g in load(self.path)], ["lab", "new"])

    def test_known_host_is_not_added_again(self):
        self.write("[lab]\nhost = 10.0.0.9\n")
        added, already = save(self.path, [Gateway("other-name", "10.0.0.9"),
                                          Gateway("x", "10.0.0.10")])
        self.assertEqual([g.host for g in added], ["10.0.0.10"])
        self.assertEqual([g.host for g in already], ["10.0.0.9"])
        self.assertEqual(self.path.read_text().count("10.0.0.9"), 1)

    def test_same_host_twice_in_one_save(self):
        added, _ = save(self.path, [Gateway("a", "10.0.0.1"), Gateway("b", "10.0.0.1")])
        self.assertEqual(len(added), 1)

    def test_name_clashes_get_numbers(self):
        self.write("[gw]\nhost = 10.0.0.1\n[gw-2]\nhost = 10.0.0.2\n")
        added, _ = save(self.path, [Gateway("gw", "10.0.0.3"), Gateway("GW", "10.0.0.4")])
        self.assertEqual([g.name for g in added], ["gw-3", "GW-4"])
        self.assertEqual(len(load(self.path)), 4)

    def test_names_are_cleaned(self):
        added, _ = save(self.path, [Gateway("bad [name]\nhost = 1.2.3.4", "10.0.0.1"),
                                    Gateway("", "10.0.0.2"), Gateway("###", "10.0.0.3")])
        self.assertEqual([g.name for g in added], ["bad-name-host-1.2.3.4", "10.0.0.2", "10.0.0.3"])
        self.assertEqual([g.host for g in load(self.path)], ["10.0.0.1", "10.0.0.2", "10.0.0.3"])

    def test_values_with_newlines_are_refused(self):
        with self.assertRaises(ValueError):
            save(self.path, [Gateway("a", "10.0.0.1\nuser = root")])
        with self.assertRaises(ValueError):
            save(self.path, [Gateway("a", "10.0.0.1", identity="/k\n[b]")])
        self.assertFalse(self.path.exists())

    def test_existing_file_mode_is_left_alone(self):
        self.write("[lab]\nhost = 10.0.0.9\n")
        self.path.chmod(0o640)
        save(self.path, [Gateway("x", "10.0.0.10")])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o640)

    def test_bad_existing_file_is_not_touched(self):
        self.write("garbage\n")
        with self.assertRaises(GatewaysFileError):
            save(self.path, [Gateway("x", "10.0.0.10")])
        self.assertEqual(self.path.read_text(), "garbage\n")

    def test_nothing_new_writes_nothing(self):
        self.write("[lab]\nhost = 10.0.0.9\n")
        before = self.path.stat().st_mtime_ns
        added, already = save(self.path, [Gateway("lab", "10.0.0.9")])
        self.assertEqual((added, len(already)), ([], 1))
        self.assertEqual(self.path.stat().st_mtime_ns, before)


if __name__ == "__main__":
    unittest.main()
