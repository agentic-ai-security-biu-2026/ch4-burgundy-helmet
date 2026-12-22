"""Clause -> control -> proof matrix (`policyc evidence`, written to EVIDENCE.md).

Inputs:
  * the compiled artifact (what each English clause became),
  * the test results written by `pytest --evidence=FILE` (tests/conftest.py); each test says
    what it proves with `@pytest.mark.proves(<control>, <kind>)`, kind being one of
    translation | deny | allow | gap,
  * optionally the end-to-end demo results (`demo/run_demo.py --json`).
The tests that `policyc prove` generates from the artifact are run while the matrix is written.
The matrix is generated, never hand-edited, so it cannot claim a proof that did not run.
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from . import ir, prove
from .explain import sentence

KINDS = ("translation", "deny", "allow")

# Guarantees that come from the design rather than from one clause.
BUILT_IN = {
    "DEFAULT": "An agent, tool, argument or message recipient that is not in the compiled catalog is denied, and so "
               "is a URL that another parser could read differently.",
    "SESSION": "A call without a live session (unknown, forged or ended) is denied, and an answer that arrives after "
               "its session ended is withheld.",
    "TRUST": "Only the control plane (admin token) can create sessions or record step-ups, flags, approvals and "
             "memory wipes, and break-glass needs a reason and an end; the agent, admin and proxy tokens are "
             "separate, checked on every request, and refused when a script sends them.",
    "FAIL-CLOSED": "A clause the compiler cannot translate exactly, or a mistake in the catalog, fails the whole "
                   "build, and no policy is skipped silently; nothing is written, and no enforcer starts with "
                   "rules that are older than their text.",
    "EGRESS": "Scripts reach the network only through the egress proxy, which asks the PEP; if the PEP is "
              "unreachable the proxy refuses.",
    "SANDBOX": "Scripts run one at a time, each with its own key. A connection without the running script's key is "
               "refused, so none is charged to another session; a script cannot start another one, and no file or "
               "process of it is left for the next one (the wipe is proven by the end-to-end demo).",
    "TOPOLOGY": "The agent's network reaches only the PEP and the sandbox's only the PEP and the proxy (Docker "
                "internal networks); proven by the end-to-end demo, not by unit tests.",
    "AUDIT": "Every decision, and everything staff do, is written to a hash-chained log before it takes effect; edits, "
             "drops, reorders and a cut-off end are detected, identifiers are redacted, and each denial quotes its "
             "English clause.",
}


def _mark(ok: bool) -> str:
    return "✅" if ok else "❌"


def _group(tests: list[dict]) -> dict[tuple[str, str], list[dict]]:
    """(control, kind) -> one entry per test function (parametrized cases folded together)."""
    by_func: dict[str, dict] = {}
    for t in tests:
        func = t["id"].split("[", 1)[0]
        f = by_func.setdefault(func, {"func": func, "name": func.rsplit("::", 1)[-1], "file": t["file"],
                                       "line": t["line"], "doc": t["doc"], "proves": t["proves"],
                                       "outcomes": [], "xfail_reason": t.get("xfail_reason")})
        f["outcomes"].append(t["outcome"])
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for f in by_func.values():
        for control, kind in f["proves"]:
            grouped[(control, kind)].append(f)
    return grouped


def _passed(f: dict) -> bool:
    return all(o == "passed" for o in f["outcomes"])


def _test_link(f: dict) -> str:
    n = len(f["outcomes"])
    cases = f" ({sum(o == 'passed' for o in f['outcomes'])}/{n} cases)" if n > 1 else ""
    return f"{_mark(_passed(f))} [`{f['name']}`]({f['file']}#L{f['line']}){cases}"


def _cell(funcs: list[dict]) -> str:
    if not funcs:
        return "—"
    ok = sum(_passed(f) for f in funcs)
    return f"{ok}/{len(funcs)} {_mark(ok == len(funcs))}"


def _source_link(c: dict) -> str:
    return f"[{c['source']['file']}:{c['source']['line']}]({c['source']['file']}?plain=1#L{c['source']['line']})"


def render(artifact: dict, tests: dict, demo: dict | None = None) -> str:
    grouped = _group(tests["tests"])
    beats: dict[str, list[dict]] = defaultdict(list)
    for b in (demo or {}).get("beats", []):
        for control in b.get("proves", []):
            beats[control].append(b)
    generated: dict[str, list[bool]] = defaultdict(list)
    for case, ok in prove.run(artifact):
        generated[case.control].append(ok)
    summary = tests["summary"]
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Evidence: clause → control → proof",
        "",
        f"Generated by `make evidence` ({now}). Do not edit by hand: every ✅ below is a test or demo beat "
        "that ran and passed when this file was written.",
        "",
        f"* Policy: `{artifact['source']['file']}` (sha256 `{artifact['source']['sha256'][:16]}`), catalog "
        f"`{artifact['catalog']['file']}` (sha256 `{artifact['catalog']['sha256'][:16]}`)",
        f"* Compiled controls: `build/controls.json` (sha256 `{ir.digest(artifact)[:16]}`)",
        "* Tests: " + ", ".join(f"{n} {k}" for k, n in sorted(summary.items())) + " (`python3 -m pytest`)",
        f"* Tests generated from the compiled controls: {sum(map(sum, generated.values()))} of "
        f"{sum(map(len, generated.values()))} passed (`make prove`)",
    ]
    if demo:
        lines.append(f"* End-to-end demo against the real containers: {demo['passed']}/{demo['total']} beats "
                     "behaved as the policies say (`make demo`)")
    else:
        lines.append("* End-to-end demo: it did not run, `build/evidence/demo.log` says why (start the stack with "
                     "`make up`, then `make evidence`)")
    lines += [
        "",
        "Columns: **Translation** = tests that the IR matches the English; **Denies** / **Allows** = tests "
        "through the live HTTP gateway (and egress proxy) that the control blocks the violation and lets the "
        "legitimate call through; **Generated** = tests that `policyc prove` derives from the IR (every "
        "condition on and off, every exception granted and nearly granted), also replayed through the live "
        "gateway by `tests/test_prove.py`; **Demo** = end-to-end beats. The compiled control is back-translated "
        "from the IR by `policyc explain`, so it can be read next to the clause.",
        "",
        "| Control | Clause (English source) | Compiled control, back-translated | Translation | Denies | Allows "
        "| Generated | Demo | Status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    rows_ok = True
    for c in artifact["controls"]:
        cells = [grouped.get((c["id"], k), []) for k in KINDS]
        demo_beats = beats.get(c["id"], [])
        complete = all(cells) and all(_passed(f) for cell in cells for f in cell)
        made = generated[c["id"]]
        complete = complete and all(made) and all(b["ok"] for b in demo_beats)
        rows_ok &= complete
        demo_cell = (f"{sum(b['ok'] for b in demo_beats)}/{len(demo_beats)} {_mark(all(b['ok'] for b in demo_beats))}"
                     if demo_beats else "—")
        lines.append(f"| **{c['id']}** | {c['text']}. <br>{_source_link(c)} | {sentence(c)} | "
                     f"{' | '.join(_cell(cell) for cell in cells)} | {sum(made)}/{len(made)} {_mark(all(made))} "
                     f"| {demo_cell} | {_mark(complete)} |")
    lines += ["", "## Guarantees that do not come from a single clause", "",
              "| Guarantee | What holds | Tests | Demo | Status |", "|---|---|---|---|---|"]
    for key, what in BUILT_IN.items():
        funcs = list({f["func"]: f for (control, _), fs in grouped.items() if control == key for f in fs}.values())
        demo_beats = beats.get(key, [])
        demo_cell = (f"{sum(b['ok'] for b in demo_beats)}/{len(demo_beats)} {_mark(all(b['ok'] for b in demo_beats))}"
                     if demo_beats else "—")
        if not funcs and not demo_beats:
            lines.append(f"| **{key}** | {what} | — | — | not run here (needs `make up`) |")
            continue
        ok = all(_passed(f) for f in funcs) and all(b["ok"] for b in demo_beats)
        rows_ok &= ok
        lines.append(f"| **{key}** | {what} | {_cell(funcs)} | {demo_cell} | {_mark(ok)} |")

    gaps = [(control, f) for (control, kind), fs in sorted(grouped.items()) if kind == "gap" for f in fs]
    lines += ["", "## Known gaps (honest residual risk)", "",
              "Each gap is a strict `xfail` test: it asserts the behaviour we would want and fails today. If a "
              "change closes the gap, the test passes, strict xfail turns that into a failure, and the docs "
              "must be updated with the code (see docs/DESIGN.md §7).", "",
              "| Policy | Test | Gap | Status |", "|---|---|---|---|"]
    for control, f in gaps:
        held = all(o == "xfailed" for o in f["outcomes"])
        lines.append(f"| {control} | [`{f['name']}`]({f['file']}#L{f['line']}) | {f['xfail_reason'] or f['doc']} "
                     f"| {'still open (xfail)' if held else 'CHANGED: ' + ', '.join(f['outcomes'])} |")
    for key, bs in sorted(beats.items()):
        if key.startswith("GAP:"):
            for b in bs:
                lines.append(f"| {key[4:]} | demo beat {b['n']} | {b['label']} → `{b['verdict']}` "
                             f"| {'shown as expected' if b['ok'] else 'CHANGED'} |")

    lines += ["", "## Proof per control", ""]
    for c in artifact["controls"] + [{"id": k} for k in BUILT_IN]:
        lines.append(f"### {c['id']}" + (f" — {c['title']}" if "title" in c else ""))
        lines.append("")
        if "text" in c:
            lines += [f"* **Clause** ({_source_link(c)}): {c['text']}.", f"* **Control**: {sentence(c)}"]
            for a in c["assumptions"]:
                lines.append(f"* **Recorded assumption**: {a}")
        else:
            lines.append(f"* **Guarantee**: {BUILT_IN[c['id']]}")
        for kind in (*KINDS, "other"):
            funcs = (grouped.get((c["id"], kind), []) if kind != "other" else
                     [f for (ctl, k), fs in grouped.items() if ctl == c["id"] and k not in (*KINDS, "gap") for f in fs])
            if funcs:
                label = {"translation": "Translation", "deny": "Denies", "allow": "Allows", "other": "Tests"}[kind]
                lines.append(f"* **{label}**:")
                lines += [f"  * {_test_link(f)} {('— ' + f['doc']) if f['doc'] else ''}".rstrip() for f in funcs]
        if beats.get(c["id"]):
            lines.append("* **Demo beats**:")
            lines += [f"  * {_mark(b['ok'])} {b['n']}. {b['label']} → `{b['verdict']}`" for b in beats[c["id"]]]
        lines.append("")
    lines.append(f"**Overall: {_mark(rows_ok)} every control has passing translation, deny and allow evidence.**"
                 if rows_ok else "**Overall: ❌ some evidence is missing or failing (see the rows above).**")
    return "\n".join(lines) + "\n"


def write(controls: str, tests: str, demo: str | None, out: str) -> bool:
    artifact, _ = ir.load(controls)
    test_results = json.loads(Path(tests).read_text(encoding="utf-8"))
    demo_results = None
    if demo and Path(demo).is_file():
        printed = Path(demo).read_text(encoding="utf-8")
        try:
            demo_results = json.loads(printed[printed.find("{"):])  # podman-compose names the containers first
        except ValueError:
            demo_results = None  # nothing in it: the demo did not run, and the matrix says so
    text = render(artifact, test_results, demo_results)
    Path(out).write_text(text, encoding="utf-8")
    return "**Overall: ✅" in text
