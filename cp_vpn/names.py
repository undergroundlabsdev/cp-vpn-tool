# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Remember peer names seen while a tunnel was up.

The gateway only reports a peer's object name while it has live SAs. Down
peers are named from the policy's gateway objects (see model.build), but only
by the object's main address; this cache covers the rest, such as a peer
reached at another of its addresses, or a capture made without that section.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .model import Snapshot


def _default_path() -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "cp-vpn" / "peer_names.json"


_LOCK = threading.Lock()  # --all-gateways reads several gateways at a time


class NameCache:
    def __init__(self, path: Path | None = None):
        self.path = path or _default_path()

    def load(self) -> dict[str, dict[str, str]]:
        try:
            data = json.loads(self.path.read_text())
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def apply(self, snap: Snapshot) -> None:
        """Fill in missing names from the cache and record any new ones."""
        with _LOCK:
            self._apply(snap)

    def _apply(self, snap: Snapshot) -> None:
        data = self.load()
        gw = data.setdefault(snap.gateway or "?", {})
        changed = False
        for p in snap.peers:
            if p.name and gw.get(p.ip) != p.name:
                gw[p.ip] = p.name
                changed = True
            elif not p.name and p.ip in gw:
                p.name = gw[p.ip]
        if changed:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(json.dumps(data, indent=2, sort_keys=True))
            except OSError:
                pass  # the cache is a convenience only
