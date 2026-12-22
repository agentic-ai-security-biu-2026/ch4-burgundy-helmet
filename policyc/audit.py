"""Append-only, hash-chained audit log (JSON Lines).

Each entry carries `prev` (the previous entry's hash) and `hash` (SHA-256 of
the entry's canonical JSON without `hash`), so editing, dropping or reordering
any line breaks verification from that point on. A log that was cut off at the
end, or rebuilt, is still a valid chain, so the gateway also hands out a
receipt for every entry (it prints them, and the container's own output is kept
elsewhere), and `verify` can check that the log still holds every one. Entries
are passed through the content detectors before they are written: policy P3 says
national ID numbers must never appear in logs, and this log is a log. An entry
is written whole or not at all, and nothing the PEP decides happens without one.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from . import ir
from .detectors import redact

GENESIS = "0" * 64
RECEIPT = 16  # hex digits of an entry's hash


class AuditLog:
    def __init__(self, path: str | Path, clock=time.time, receipt: Callable[[str], object] = lambda _: None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock, self.receipt = clock, receipt
        self.lock = threading.Lock()
        self.path.touch()
        ok, self.seq, self.prev, error = verify(self.path)
        if not ok:
            raise RuntimeError(f"refusing to append to a broken audit chain: {error}")
        if self.seq:  # this container's receipts vouch for the entries of earlier ones, too
            receipt(self.prev[:RECEIPT])

    def append(self, event: dict) -> dict:
        event = redact(event)
        with self.lock:
            entry = {"seq": self.seq + 1, "ts": round(self.clock(), 3), **event, "prev": self.prev}
            entry["hash"] = ir.sha256(ir.canonical(entry))
            line = _line(entry)
            with self.path.open("ab", buffering=0) as f:
                end = f.tell()
                try:
                    if f.write(line) != len(line):
                        raise OSError("no space for a whole audit entry")
                    os.fsync(f.fileno())
                except OSError:
                    f.truncate(end)  # half an entry would break the chain for good
                    raise
            self.seq, self.prev = entry["seq"], entry["hash"]
            self.receipt(entry["hash"][:RECEIPT])
            return entry


def _line(entry: dict) -> bytes:
    """The one way an entry is written; `verify` accepts no other spelling of it."""
    return json.dumps(entry, ensure_ascii=False, sort_keys=True).encode() + b"\n"


def _lines(path: str | Path) -> list[bytes]:
    with Path(path).open("rb") as f:  # binary: only "\n" ends a line; str.splitlines() also cuts at U+2028
        return f.readlines()


def entries(path: str | Path, count: int | None = None) -> list[dict]:
    return [json.loads(line) for line in _lines(path)[:count]]


def verify(path: str | Path, receipts: Iterable[str] = ()) -> tuple[bool, int, str, str]:
    """Return (ok, entries_checked, last_hash, error). Every receipt must belong to an entry of the log."""
    prev, n, given = GENESIS, 0, set(receipts)
    missing = set(given)
    if not Path(path).exists():  # the gateway makes one, even if it is empty, before it answers anybody
        return False, 0, prev, f"{path} is gone"
    for n, line in enumerate(_lines(path), 1):
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            return False, n - 1, prev, f"line {n}: not JSON"
        if not isinstance(entry, dict) or _line(entry) != line:  # e.g. a second "decision", which a parser drops
            return False, n - 1, prev, f"line {n}: not as the gateway wrote it (edited entry)"
        claimed = entry.pop("hash", None)
        if entry.get("seq") != n:
            return False, n - 1, prev, f"line {n}: seq {entry.get('seq')} != {n} (dropped or reordered entry)"
        if entry.get("prev") != prev:
            return False, n - 1, prev, f"line {n}: prev hash does not match line {n - 1}"
        if ir.sha256(ir.canonical(entry)) != claimed:
            return False, n - 1, prev, f"line {n}: content does not match its hash (edited entry)"
        prev = claimed
        missing.discard(claimed[:RECEIPT])
    if missing:
        return False, n, prev, (f"{len(missing)} of the {len(given)} entries the gateway wrote are gone "
                                "(cut off at the end, or rebuilt)")
    return True, n, prev, ""
