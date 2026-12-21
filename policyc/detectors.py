"""Content detectors used by `content_matches` conditions and log redaction.

Detectors are deliberately strict (checksum-validated) to keep false positives
low. The price is that encoded or split identifiers are not detected; that gap
is documented in docs/DESIGN.md and pinned by a test.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator

_IL_ID = re.compile(r"(?<![\d-])(\d{8})-?(\d)(?![\d-])")
_PAN = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def _il_id_valid(digits: str) -> bool:
    """Israeli national ID (Teudat Zehut) check digit: Luhn-like 1,2,1,2,... weights."""
    total = 0
    for i, ch in enumerate(digits):
        n = int(ch) * (1 if i % 2 == 0 else 2)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def find_il_national_id(text: str) -> Iterator[str]:
    for m in _IL_ID.finditer(text):
        if _il_id_valid(m.group(1) + m.group(2)):
            yield m.group(0)


def find_pan(text: str) -> Iterator[str]:
    for m in _PAN.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            yield m.group(0)


# name -> (finder, English noun phrases the compiler maps to this detector)
DETECTORS: dict[str, tuple[Callable[[str], Iterator[str]], tuple[str, ...]]] = {
    "il_national_id": (find_il_national_id, ("national id number", "national id", "teudat zehut")),
    "pan": (find_pan, ("full pan", "primary account number", "card number", "pan")),
}


def detector_for_phrase(phrase: str) -> str | None:
    """Return the detector whose vocabulary occurs in `phrase` (longest match wins)."""
    low = phrase.lower()
    best: tuple[int, str] | None = None
    for name, (_, words) in DETECTORS.items():
        for w in words:
            if re.search(rf"\b{re.escape(w)}s?\b", low) and (best is None or len(w) > best[0]):
                best = (len(w), name)
    return best[1] if best else None


def strings_in(obj: object) -> Iterator[str]:
    """Yield every string value nested anywhere in a JSON-like object."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from strings_in(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from strings_in(v)


def scan(detector: str, obj: object) -> list[str]:
    finder = DETECTORS[detector][0]
    return [hit for s in strings_in(obj) for hit in finder(s)]


def redact(obj: object) -> object:
    """Return a copy of `obj` with every detector hit replaced by a marker."""
    if isinstance(obj, str):
        for name, (finder, _) in DETECTORS.items():
            for hit in set(finder(obj)):
                obj = obj.replace(hit, f"[REDACTED:{name}]")
        return obj
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj
