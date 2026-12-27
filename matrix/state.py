"""A small JSON file the cycle writes as it goes and the report reads at the end.

Each step stores one record under a key such as "install.deb.previous". If a step
crashes, the record says so ({"gate_error": ...}) and later steps that need it are
skipped, so one broken step never loses the rest of the run.
"""

from __future__ import annotations

import json
import os
import time
import traceback
from pathlib import Path
from typing import Any


class State:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.data: dict[str, Any] = {}
        if self.path.exists():
            self.data = json.loads(self.path.read_text())

    def put(self, key: str, value: Any) -> Any:
        self.data[key] = value
        self.save()
        return value

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def ok(self, key: str) -> bool:
        r = self.data.get(key)
        return isinstance(r, dict) and bool(r.get("ok")) and "gate_error" not in r

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, default=str) + "\n")
        os.replace(tmp, self.path)

    def step(self, key: str, fn, *args, **kwargs) -> dict:
        """Run fn, store its dict result under key. A crash is stored, not raised."""
        t0 = time.monotonic()
        try:
            out = fn(*args, **kwargs) or {}
        except Exception as e:  # the gate broke, not the release
            out = {
                "ok": False,
                "gate_error": f"{type(e).__name__}: {e}"[:500],
                "trace": traceback.format_exc()[-2000:],
            }
        out.setdefault("step_ms", int((time.monotonic() - t0) * 1000))
        self.put(key, out)
        return out
