# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Build cp-vpn as one file, to copy to a gateway and run with python3.

    python3 make_pyz.py [OUT]     (default: dist/cp-vpn.pyz next to this script)

Standard library only, and it runs on Python 3.7 like the tool itself.
"""
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# What zipapp would write drops main()'s return value, and with it the exit status.
MAIN = """\
import sys

from cp_vpn.cli import main

sys.exit(main())
"""


def build(out):
    """The same source gives the same bytes, on any computer: fixed order, times and
    modes, and no compression, because zlib versions compress differently."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    files = {"__main__.py": MAIN.encode("utf-8"),
             "LICENSE": (HERE / "LICENSE").read_bytes()}  # the GPL goes with every copy
    for f in (HERE / "cp_vpn").glob("*.py"):
        files["cp_vpn/" + f.name] = f.read_bytes()
    with open(str(out), "wb") as raw:
        raw.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(raw, "w", zipfile.ZIP_STORED) as z:
            for name in sorted(files):
                info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3  # Unix
                info.external_attr = 0o100644 << 16
                z.writestr(info, files[name])
    out.chmod(0o755)
    return out


def main(argv):
    if len(argv) > 1 or argv[:1] in (["-h"], ["--help"]):
        print(__doc__.strip(), file=sys.stderr)
        return 0 if argv[:1] in (["-h"], ["--help"]) else 2
    out = build(argv[0] if argv else HERE / "dist" / "cp-vpn.pyz")
    print(f"{out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
