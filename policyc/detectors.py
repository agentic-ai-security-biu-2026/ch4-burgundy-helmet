"""Content detectors used by `content_matches` conditions and audit-log redaction.

A detector reports checksum-valid identifiers (Israeli national ID numbers,
payment card numbers) found in any *view* of a value, because an agent that
wants to leak an identifier will not always write it plainly:

* plain    the text as written, after folding Unicode digits (full-width,
           Arabic-Indic, circled, superscript, ...) to ASCII and dropping
           invisible format characters such as zero-width spaces;
* split    for national IDs: nine digits spread over several digit groups that
           are separated by short runs of spaces or punctuation
           ("123 456 782", "12-345-678-2", "1.2.3.4.5.6.7.8.2");
* decoded  base64 / base64url, hex, %-escapes and HTML character references,
           decoded and scanned again (nested up to MAX_DEPTH levels), token by
           token and also with every decodable token of a string decoded at
           once, so an ID encoded in several chunks is found as well.

Numbers and dictionary keys are scanned like any other string. Checksums keep
false positives rare, but joining split digits can turn an unrelated run of
numbers into a valid ID (about one 9-digit group in ten); P3 then errs toward
blocking. A value that needs more than MAX_WORK decoding steps is reported as
a match ("uninspectable"): fail closed. What no detector can close, such as
digits spelled out in words or an ID split over two log lines, is documented
in docs/DESIGN.md and pinned by tests/test_known_gaps.py.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Any
from urllib.parse import unquote

MAX_DEPTH = 3       # nested encodings, e.g. hex inside base64 inside %-escapes
MAX_WORK = 100_000  # decode attempts (plus 4 per character) per value before failing closed
_CACHE_LIMIT = 1 << 16

Span = tuple[int, int]


@dataclass(frozen=True)
class Hit:
    detector: str
    start: int  # span in the original value
    end: int
    how: str    # view that found it: plain, split, base64, hex, percent, html, chunked:<codec>, nested a>b


@dataclass(frozen=True)
class Detector:
    name: str
    describe: str
    phrases: tuple[str, ...]  # English noun phrases the compiler maps to this detector
    example: str              # a synthetic value it finds, for the generated tests
    finders: tuple[tuple[str, Callable[[str], Iterator[Span]]], ...]


class _TooComplex(Exception):
    pass


# --- checksums and plain finders ----------------------------------------------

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


_IL_ID = re.compile(r"(?<!\d)(\d{8})-?(\d)(?!\d)")
_PAN = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_RUN = re.compile(r"\d+")
_SEP = re.compile(r"[\s\-./_,:;|\\+()]{1,3}")


def _il_id_plain(text: str) -> Iterator[Span]:
    for m in _IL_ID.finditer(text):
        if _il_id_valid(m.group(1) + m.group(2)):
            yield m.span()


def _il_id_split(text: str) -> Iterator[Span]:
    """Nine digits written as two or more groups with one repeated separator.

    "123 456 782", "12-345-678-2" and "1.2.3.4.5.6.7.8.2" are found. A chain of
    numbers with mixed separators ("labs 1.7 3.4 129 90") is not joined, and a
    chain must hold exactly nine digits: joining longer runs of numbers (dates,
    lab panels, phone numbers) would turn too many of them into "valid" IDs.
    """
    runs = [m.span() for m in _RUN.finditer(text)]
    i = 0
    while i < len(runs) - 1:
        sep = text[runs[i][1]:runs[i + 1][0]]
        if not _SEP.fullmatch(sep):
            i += 1
            continue
        j = i + 1
        while j + 1 < len(runs) and text[runs[j][1]:runs[j + 1][0]] == sep:
            j += 1
        digits = "".join(text[a:b] for a, b in runs[i:j + 1])
        if len(digits) == 9 and _il_id_valid(digits):
            yield runs[i][0], runs[j][1]
        i = j  # the last group may start the next chain (with a different separator)


def _pan_plain(text: str) -> Iterator[Span]:
    for m in _PAN.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            yield m.span()


DETECTORS: dict[str, Detector] = {d.name: d for d in (
    Detector("il_national_id", "Israeli national ID number (9 digits with a valid check digit)",
             ("national id number", "national id", "teudat zehut"), "123456782",
             (("plain", _il_id_plain), ("split", _il_id_split))),
    Detector("pan", "payment card number (13-19 digits with a valid Luhn checksum)",
             ("full pan", "primary account number", "card number", "pan"), "4111111111111111",
             (("plain", _pan_plain),)),
)}


def describe(name: str) -> str:
    """Plain-English description of what a detector matches, for `policyc explain`."""
    d = DETECTORS[name]
    views = ["written plainly (Unicode digits and invisible characters normalised)"]
    if any(how == "split" for how, _ in d.finders):
        views.append("split into groups by one repeated separator")
    views.append("or encoded as base64, hex, %-escapes or HTML entities (nested up to "
                 f"{MAX_DEPTH} levels)")
    return f"{d.describe}, {', '.join(views)}"


_NEUTRAL = r"(?:(?:any|all|the|a|full|raw|(?:patient|customer)(?:s|'s|s')?) )*"


def detector_for_phrase(phrase: str) -> str | None:
    """The detector for a noun phrase such as "Patient national ID numbers".

    Only words that cannot change the meaning may come before the noun: "masked national ID
    numbers" or "national ID numbers and phone numbers" is not what this detector finds.
    """
    for d in DETECTORS.values():
        if any(re.fullmatch(f"{_NEUTRAL}{re.escape(noun)}s?", phrase.strip(), re.I) for noun in d.phrases):
            return d.name
    return None


# --- views --------------------------------------------------------------------

def _fold(text: str) -> tuple[str, list[int] | None]:
    """Fold Unicode digits and compatibility forms to ASCII, drop format characters.

    Returns the folded text and, if it differs from the input, a map from each
    folded index to the original index (with a sentinel for the end).
    """
    if text.isascii():
        return text, None
    out: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(text):
        if unicodedata.category(ch) == "Cf":  # zero-width space/joiner, BOM, bidi controls
            continue
        d = unicodedata.decimal(ch, None)
        rep = str(d) if d is not None else unicodedata.normalize("NFKC", ch)
        out.append(rep)
        idx.extend([i] * len(rep))
    idx.append(len(text))
    return "".join(out), idx


def _back(span: Span, idx: list[int] | None) -> Span:
    if idx is None:
        return span
    a, b = span
    return idx[a], (idx[b - 1] + 1 if b > a else idx[a])


def _as_text(raw: bytes) -> str | None:
    """Decoded bytes count only if they are printable UTF-8 text."""
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if s and all(c.isprintable() or c in "\t\r\n" for c in s) else None


_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{4,}={0,2}")
_URLSAFE = str.maketrans("-_", "+/")
_HEX = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}|[0-9A-Fa-f]{2}(?:[ :][0-9A-Fa-f]{2}){3,}|(?:0x)?(?:[0-9A-Fa-f]{2}){4,}")
_HEX_TOKEN = re.compile(r"(?=\S*\d)(?:[0-9A-Fa-f]{2})+")  # text in hex always has digits
_WORD = re.compile(r"\S+")
_PCT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_ENTITY = re.compile(r"&#?\w+;")


def _spend(budget: list[int], n: int = 1) -> None:
    budget[0] -= n
    if budget[0] < 0:
        raise _TooComplex


def _b64(chunk: str, lenient: bool = False) -> str | None:
    body = chunk.rstrip("=").translate(_URLSAFE)
    body = body[:-1] if len(body) % 4 == 1 else body
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if lenient:  # long tokens: keep the readable part even if a glued prefix decodes to junk
        return raw.decode("utf-8", "replace") or None
    return _as_text(raw)


def _chunk_runs(text: str, token: re.Pattern, ok: Callable[[str], bool],
                max_chunks: int) -> Iterator[tuple[Span, str]]:
    """Runs of 2..max_chunks whitespace-separated tokens, glued back together (chunked encodings)."""
    words = list(_WORD.finditer(text))
    for i in range(len(words) - 1):
        if not (token.fullmatch(words[i].group(0)) and ok(words[i].group(0))):
            continue
        j = i
        while (j + 1 < len(words) and j - i + 2 <= max_chunks and token.fullmatch(words[j + 1].group(0))
               and ok(words[j].group(0))):
            j += 1
            yield (words[i].start(), words[j].end()), "".join(w.group(0) for w in words[i:j + 1])


def _base64(text: str, budget: list[int]) -> Iterator[tuple[Span, str]]:
    for m in _B64_TOKEN.finditer(text):
        token = m.group(0)
        _spend(budget)
        if decoded := _b64(token):
            yield m.span(), decoded
            continue
        if len(token) < 12:
            continue
        # a long token may be glued to a word: try shifted starts, then keep readable parts of each
        for k in range(1, 4):
            _spend(budget)
            if decoded := _b64(token[k:]):
                yield m.span(), decoded
                break
        else:
            for k in range(4):
                _spend(budget)
                if decoded := _b64(token[k:], lenient=True):
                    yield m.span(), decoded
    # "MTIz NDU2 Nzgy": every chunk but the last must be a whole number of base64 quanta
    for span, joined in _chunk_runs(text, _B64_TOKEN, lambda w: len(w.rstrip("=")) % 4 == 0, 8):
        _spend(budget)
        if decoded := _b64(joined):
            yield span, decoded


def _hex(text: str, budget: list[int]) -> Iterator[tuple[Span, str]]:
    for m in _HEX.finditer(text):
        _spend(budget)
        digits = re.sub(r"\\x|0x|[ :]", "", m.group(0))
        if len(digits) % 2 == 0 and (decoded := _as_text(bytes.fromhex(digits))):
            yield m.span(), decoded
    for span, joined in _chunk_runs(text, _HEX_TOKEN, lambda w: True, 12):
        _spend(budget)
        if decoded := _as_text(bytes.fromhex(joined)):
            yield span, decoded


def _percent(text: str, budget: list[int]) -> Iterator[tuple[Span, str]]:
    if "%" not in text:
        return
    for m in _WORD.finditer(text):
        if _PCT_ESCAPE.search(m.group(0)):
            _spend(budget)
            try:
                decoded = unquote(m.group(0), errors="strict")
            except UnicodeDecodeError:
                continue
            if decoded != m.group(0):
                yield m.span(), decoded


def _entities(text: str, budget: list[int]) -> Iterator[tuple[Span, str]]:
    if "&" not in text:
        return
    for m in _WORD.finditer(text):
        if _ENTITY.search(m.group(0)):
            _spend(budget)
            decoded = html.unescape(m.group(0))
            if decoded != m.group(0):
                yield m.span(), decoded


# (name, decoder, join decoded tokens to catch chunked encodings)
_CODECS: tuple[tuple[str, Callable[[str, list[int]], Iterator[tuple[Span, str]]], bool], ...] = (
    ("base64", _base64, False), ("hex", _hex, False), ("percent", _percent, True), ("html", _entities, True))


def _find(text: str, depth: int, budget: list[int]) -> list[Hit]:
    _spend(budget, 1 + len(text) // 256)
    folded, idx = _fold(text)
    hits = [Hit(d.name, *_back(span, idx), how)
            for d in DETECTORS.values() for how, finder in d.finders for span in finder(folded)]
    if depth >= MAX_DEPTH:
        return hits
    for codec, decode, join in _CODECS:
        pieces = list(decode(folded, budget))
        found_here: dict[str, int] = {}
        for span, decoded in pieces:
            start, end = _back(span, idx)
            for h in _find(decoded, depth + 1, budget):
                hits.append(Hit(h.detector, start, end, codec if h.how == "plain" else f"{codec}>{h.how}"))
                found_here[h.detector] = found_here.get(h.detector, 0) + 1
        if not join or len(pieces) < 2:
            continue
        # decode every escaped word at once: "%31%32%33 %34%35%36 ..." only forms an ID when joined
        out, last = [], 0
        for (a, b), decoded in sorted(pieces):
            if a >= last:
                out += [folded[last:a], decoded]
                last = b
        joined = "".join(out) + folded[last:]
        before = {d: sum(1 for h in hits if h.detector == d and h.how in ("plain", "split")) for d in DETECTORS}
        counts: dict[str, int] = {}
        for h in _find(joined, depth + 1, budget):
            counts[h.detector] = counts.get(h.detector, 0) + 1
        for det, n in counts.items():
            if n > found_here.get(det, 0) + before.get(det, 0):
                hits.append(Hit(det, 0, len(text), f"chunked:{codec}"))
    return hits


def _dedupe(hits: list[Hit]) -> tuple[Hit, ...]:
    seen, out = set(), []
    for h in hits:
        if (h.detector, h.start, h.end) not in seen:
            seen.add((h.detector, h.start, h.end))
            out.append(h)
    return tuple(out)


@lru_cache(maxsize=1024)
def _find_cached(text: str) -> tuple[Hit, ...]:
    return _find_top(text)


def _find_top(text: str) -> tuple[Hit, ...]:
    try:
        return _dedupe(_find(text, 0, [MAX_WORK + 4 * len(text)]))
    except _TooComplex:
        return tuple(Hit(name, 0, len(text), "uninspectable") for name in DETECTORS)


def find(text: str) -> tuple[Hit, ...]:
    """Every detector hit in `text`, in any view, with spans in `text`."""
    return _find_cached(text) if len(text) <= _CACHE_LIMIT else _find_top(text)


# --- JSON-like values -----------------------------------------------------------

def _as_scannable(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)  # an ID sent as a JSON number is still an ID
    return None


def strings_in(obj: object) -> Iterator[str]:
    """Yield every string (and number, as text) nested anywhere in a JSON-like value, keys included."""
    if (s := _as_scannable(obj)) is not None:
        yield s
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from strings_in(k)
            yield from strings_in(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from strings_in(v)


def scan(detector: str, obj: object) -> list[Hit]:
    """Hits of one detector anywhere in a JSON-like value."""
    return [h for s in strings_in(obj) for h in find(s) if h.detector == detector]


def _redact_text(text: str) -> str:
    hits = sorted(find(text), key=lambda h: (h.start, -h.end))
    if not hits:
        return text
    out, last = [], 0
    for h in hits:
        if h.start < last:  # overlaps a span already redacted
            continue
        out += [text[last:h.start], f"[REDACTED:{h.detector}]"]
        last = max(last, h.end)
    return "".join(out) + text[last:]


def redact(obj: Any) -> Any:
    """Return a copy of `obj` with every detector hit replaced by a marker (keys and numbers too)."""
    if (s := _as_scannable(obj)) is not None:
        red = _redact_text(s)
        return obj if red == s else red
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            key = redact(k)
            while key in out:  # two identifiers look alike now, and neither value may be lost
                key += "+"
            out[key] = redact(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj
