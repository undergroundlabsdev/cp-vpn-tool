# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Make the files of a GitHub release, for `cp-vpn upgrade`.

    python3 make_release.py vVERSION DIR

Writes cp-vpn.pyz, SHA256SUMS and latest.json to DIR, a new or empty directory, and
checks them as the upgrade command will. The version in the tag, cp_vpn/__init__.py
and pyproject.toml must be the same. Nothing is uploaded.

Exit status: 0 = the files are good, 2 = error. Standard library only.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import make_pyz
from cp_vpn import upgrade

HERE = Path(__file__).resolve().parent
ASSETS = ("cp-vpn.pyz", "SHA256SUMS", "latest.json")


class ReleaseError(RuntimeError):
    pass


def _find(path, pattern):
    m = re.search(pattern, path.read_text(encoding="utf-8"), re.M)
    if not m:
        raise ReleaseError(f"{path.name}: no version found")
    return m.group(1)


def version_for(tag, root=HERE):
    """The version, if the tag and the source agree about it."""
    found = {"the tag": tag[1:] if tag.startswith("v") else tag,
             "cp_vpn/__init__.py": _find(root / "cp_vpn" / "__init__.py", r'^__version__ = "(.*)"$'),
             "pyproject.toml": _find(root / "pyproject.toml", r'^version = "(.*)"$')}
    if not tag.startswith("v") or len(set(found.values())) != 1:
        raise ReleaseError(f"the tag must be v and the version, and all must agree; the tag is {tag!r}, "
                           + ", ".join(f"{k} has {v}" for k, v in list(found.items())[1:]))
    return found["the tag"]


def make(tag, folder):
    version = version_for(tag)
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise ReleaseError(f"{folder} is not empty")
    data = make_pyz.build(folder / "cp-vpn.pyz").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    (folder / "SHA256SUMS").write_text(f"{digest}  cp-vpn.pyz\n", encoding="utf-8")
    min_python = _find(HERE / "pyproject.toml", r'^requires-python = ">=([0-9.]+)"$')
    (folder / "latest.json").write_text(json.dumps({
        "format": upgrade.FORMAT, "version": version, "sha256": digest,
        "size": len(data), "min_python": min_python}, indent=2) + "\n", encoding="utf-8")
    check(tag, folder)
    return [folder / name for name in ASSETS]


def check(tag, folder):
    """Read the files back and check them with the code of the upgrade command."""
    release = upgrade.parse_latest((folder / "latest.json").read_bytes())
    if tag != f"v{release.version}":
        raise ReleaseError(f"latest.json is for {release.version}, not for {tag}")
    upgrade.check_file((folder / "cp-vpn.pyz").read_bytes(), release)
    upgrade.check_runs(str((folder / "cp-vpn.pyz").resolve()), release.version)
    if (folder / "SHA256SUMS").read_text(encoding="utf-8") != f"{release.sha256}  cp-vpn.pyz\n":
        raise ReleaseError("SHA256SUMS does not match latest.json")


def main(argv):
    if argv in (["-h"], ["--help"]):
        print(__doc__.strip())
        return 0
    if len(argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        files = make(*argv)
    except (ReleaseError, upgrade.UpgradeError, OSError) as e:
        print(f"make_release.py: {e}", file=sys.stderr)
        return 2
    for f in files:
        print(f)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
