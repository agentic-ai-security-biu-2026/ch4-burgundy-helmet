"""The proof is complete and readable: every control has translation, deny and allow tests."""
from __future__ import annotations

import copy
import importlib
import inspect
import json

import pytest
from conftest import ROOT

from policyc.__main__ import main
from policyc.evidence import BUILT_IN, render

MODULES = ("test_compiler", "test_enforcement", "test_egress", "test_audit", "test_known_gaps")


def _marks() -> dict[tuple[str, str], list[str]]:
    """(control, kind) -> test functions, read statically so it holds whatever subset of tests runs."""
    found: dict[tuple[str, str], list[str]] = {}
    for name in MODULES:
        for fname, func in inspect.getmembers(importlib.import_module(name), inspect.isfunction):
            for m in getattr(func, "pytestmark", []):
                if m.name == "proves":
                    found.setdefault(tuple(m.args), []).append(fname)
    return found


@pytest.mark.proves("AUDIT", "other")
def test_every_control_has_translation_deny_and_allow_tests(artifact):
    """A control without a translation, a deny and an allow test fails the build."""
    marks = _marks()
    missing = [(c["id"], kind) for c in artifact["controls"] for kind in ("translation", "deny", "allow")
               if (c["id"], kind) not in marks]
    assert not missing, f"controls without evidence: {missing}"
    assert {control for control, _ in marks} - {c["id"] for c in artifact["controls"]} - set(BUILT_IN) == set()


def _results(artifact: dict) -> dict:
    tests = []
    for i, c in enumerate(artifact["controls"]):
        for kind in ("translation", "deny", "allow"):
            tests.append({"id": f"tests/t.py::test_{i}_{kind}", "file": "tests/t.py", "line": 1, "doc": "",
                          "outcome": "passed", "proves": [[c["id"], kind]], "xfail_reason": None})
    for key in BUILT_IN:
        tests.append({"id": f"tests/t.py::test_{key}", "file": "tests/t.py", "line": 1, "doc": "",
                      "outcome": "passed", "proves": [[key, "deny"]], "xfail_reason": None})
    tests.append({"id": "tests/t.py::test_gap", "file": "tests/t.py", "line": 1, "doc": "", "outcome": "xfailed",
                  "proves": [["P3.2", "gap"]], "xfail_reason": "covert channel"})
    return {"summary": {"passed": len(tests) - 1, "xfailed": 1}, "tests": tests}


@pytest.mark.proves("AUDIT", "other")
def test_the_matrix_only_claims_what_ran(artifact):
    """A failing proof turns its row and the overall verdict red; nothing is hand-written."""
    results = _results(artifact)
    text = render(artifact, results)
    assert "**Overall: ✅" in text and "| **P1.2** |" in text and "covert channel" in text
    broken = copy.deepcopy(results)
    broken["tests"][4]["outcome"] = "failed"  # a deny test of the second control
    text = render(artifact, broken)
    assert "**Overall: ❌" in text and "0/1 ❌" in text
    demo = {"passed": 1, "total": 2, "beats": [
        {"n": 1, "label": "x", "expect": "deny:P4", "ok": False, "verdict": "ALLOW", "proves": ["P4"]}]}
    assert "**Overall: ❌" in render(artifact, results, demo)


@pytest.mark.proves("AUDIT", "other")
def test_a_failed_demo_is_shown_and_a_missing_one_is_named(artifact, tmp_path, capsys):
    """A demo step that went wrong turns the table red; it is not left out as if the demo had not run."""
    tests, demo, out = tmp_path / "tests.json", tmp_path / "demo.json", tmp_path / "EVIDENCE.md"
    tests.write_text(json.dumps(_results(artifact)))
    command = ["evidence", "--controls", str(ROOT / "build/controls.json"), "--tests", str(tests),
               "--demo", str(demo), "--out", str(out)]
    demo.write_text("ch4-burgundy-helmet_compiler_1\n" + json.dumps({"passed": 0, "total": 1, "beats": [
        {"n": 1, "label": "x", "expect": "deny:P4", "ok": False, "verdict": "ALLOW", "proves": ["P4"]}]}))
    assert main(command) == 1 and "FAILING" in capsys.readouterr().out
    assert "0/1 beats behaved" in out.read_text() and "❌ 1. x" in out.read_text()
    demo.write_text("")  # what is left when there is no stack to run the demo on
    assert main(command) == 0 and "End-to-end demo: it did not run" in out.read_text()


def test_explain_prints_every_control_next_to_its_clause(artifact, capsys):
    assert main(["explain", "--controls", str(ROOT / "build/controls.json")]) == 0
    out = capsys.readouterr().out
    ids = [c["id"] for c in artifact["controls"]]
    assert all(f"\n{cid}  " in out for cid in ids)
    assert out.count("  policy : ") == out.count("  control: ") == len(ids)
