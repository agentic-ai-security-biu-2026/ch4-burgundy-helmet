"""Append-only, hash-chained audit log (JSON Lines).

Each entry carries `prev` (the previous entry's hash) and `hash` (SHA-256 of
the entry's canonical JSON without `hash`), so editing, dropping or reordering
any line breaks verification from that point on. Every entry is passed
through the content detectors before it is written: policy P3 says national
ID numbers must never appear in logs, and this log is a log.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from . import ir
from .detectors import redact

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path, clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.lock = threading.Lock()
        self.seq, self.prev = 0, GENESIS
        if self.path.exists():
            ok, count, last, error = verify(self.path)
            if not ok:
                raise RuntimeError(f"refusing to append to a broken audit chain: {error}")
            self.seq, self.prev = count, last

    def append(self, event: dict) -> dict:
        with self.lock:
            entry = {"seq": self.seq + 1, "ts": round(self.clock(), 3), **redact(event), "prev": self.prev}
            entry["hash"] = ir.sha256(ir.canonical(entry))
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.seq, self.prev = entry["seq"], entry["hash"]
            return entry


def entries(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def verify(path: str | Path) -> tuple[bool, int, str, str]:
    """Return (ok, entries_checked, last_hash, error)."""
    prev, n = GENESIS, 0
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return False, n - 1, prev, f"line {n}: not JSON"
        claimed = entry.pop("hash", None)
        if entry.get("seq") != n:
            return False, n - 1, prev, f"line {n}: seq {entry.get('seq')} != {n} (dropped or reordered entry)"
        if entry.get("prev") != prev:
            return False, n - 1, prev, f"line {n}: prev hash does not match line {n - 1}"
        if ir.sha256(ir.canonical(entry)) != claimed:
            return False, n - 1, prev, f"line {n}: content does not match its hash (edited entry)"
        prev = claimed
    return True, n, prev, ""
