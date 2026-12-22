"""The generated tests (`policyc prove`): the live gateway passes them, and a weakened control fails them."""
from __future__ import annotations

import copy
import json

import pytest
from conftest import ROOT, TOKENS, Harness, http

from policyc import prove
from policyc.__main__ import main
from policyc.compiler import compile_clauses


def _play(harness: Harness, case: prove.Case) -> list[str]:
    """Play a generated case over HTTP: staff grant what it says, then the agent (or its script) makes the call."""
    gw, clock = harness.gw, harness.clock
    clock.now = case.at
    gw.seen.clear()  # every case starts with agents that have seen nothing
    sid = harness.session(case.agent)
    gw._record_seen({case.agent: list(case.seen)}, "generated", case.at)
    for g in case.grants:
        call = {"tool": case.tool, "args": case.args if g.get("bound") == "this" else {}}
        if g["type"] == "step_up":
            clock.now = case.at - g["age"]
            code, _ = harness.admin(sid, "step-up", role=g["role"], user="dr.levi", **(call if g["bound"] else {}))
            clock.now = case.at
        else:
            clock.now = case.at - 60 + g["left"]
            code, _ = harness.admin(sid, "flags", flag=g["flag"], by="dr.levi", reason="ER", ttl_s=60)
            clock.now = case.at
        assert code == 200
    if gw.artifact["tools"][case.tool].get("via") != "egress-proxy":
        return harness.denied_by(sid, case.tool, **case.args)
    gw.running = "key", sid
    body = http(harness.base, "/pdp/decide", {"tool": case.tool, "args": case.args, "key": "key"}, TOKENS["proxy"])[1]
    return [d["control"] for d in body.get("denied_by", [])]


def test_the_live_gateway_passes_every_generated_test(harness, artifact):
    """Each generated call, sent over HTTP, is denied by its control exactly when the IR says so."""
    wrong = [c for c in prove.cases(artifact) if not prove.as_expected(c, _play(harness, c))]
    assert not wrong, wrong


def test_every_control_gets_calls_to_deny_and_calls_to_let_pass(artifact):
    cases = list(prove.cases(artifact))
    for control in artifact["controls"]:
        assert {c.deny for c in cases if c.control == control["id"]} == {True, False}, control["id"]


def test_the_organizers_samples_get_generated_tests_too():
    """The generator knows every condition the compiler can emit, human approval included."""
    bank = json.loads((ROOT / "catalog/bank.json").read_text())
    found, _ = compile_clauses((ROOT / "policies/sample.md").read_text(), bank)
    results = prove.run({"agents": bank["agents"], "tools": bank["tools"], "controls": found})
    assert {c.control for c, _ in results} == {"A", "B", "C", "D", "F"} and all(ok for _, ok in results)


def _altered(artifact: dict):
    """(what was altered, artifact): every condition and exception removed in turn, then single values changed."""
    for i, control in enumerate(artifact["controls"]):
        for part in ("when", "unless"):
            for j, c in enumerate(control[part]):
                broken = copy.deepcopy(artifact)
                del broken["controls"][i][part][j]
                yield f"{control['id']} without {c['type']}", broken
    by_id = {c["id"]: i for i, c in enumerate(artifact["controls"])}
    for cid, part, j, key, value in (
        ("P1.1", "when", 0, "end", "19:01"),
        ("P1.1", "when", 0, "days", ["sun", "mon", "tue", "wed", "thu", "fri"]),
        ("P1.1", "when", 0, "tz", "Europe/London"),
        ("P1.1", "when", 1, "fields", ["address", "date_of_birth", "name", "national_id"]),
        ("P1.1", "when", 1, "hosts", []),
        ("P1.2", "when", 0, "label", "PHI"),
        ("P2", "unless", 0, "max_age_s", 301),
        ("P2", "unless", 0, "max_age_s", 299),
        ("P2", "unless", 0, "role", None),
        ("P2", "unless", 0, "scope", "session"),
        ("P3.1", "when", 0, "sinks", ["agent:research"]),
        ("P3.1", "when", 1, "detector", "pan"),
        ("P3.2", "when", 1, "fields", {"sex": ["female", "male", "other"]}),
        ("P4", "when", 0, "hosts", ["fhir.st-burgundy.internal", "labs.st-burgundy.internal", "other.example"]),
        ("P4", "when", 0, "methods", None),
        ("P4", "when", 0, "methods", ["GET"]),
        ("P4", "when", 0, "methods", ["GET", "HEAD", "POST"]),
        ("P4", "when", 0, "methods", ["GET", "HEAD", "CONNECT"]),
    ):
        broken = copy.deepcopy(artifact)
        assert broken["controls"][by_id[cid]][part][j][key] != value
        broken["controls"][by_id[cid]][part][j][key] = value
        yield f"{cid} with {key}={value}", broken
    for hosts in ({}, *({"fhir.st-burgundy.internal": ["GET", "HEAD", m]} for m in ("POST", "CONNECT"))):
        broken = copy.deepcopy(artifact)
        broken["controls"][by_id["P2"]]["match"]["hosts"] = hosts
        yield f"P2 with hosts={hosts}", broken


@pytest.mark.proves("AUDIT", "other")
def test_generated_tests_notice_any_condition_that_is_dropped_or_changed(artifact):
    """Mutation check: enforce a control with one condition removed or one value changed, and some test fails."""
    unnoticed = [what for what, broken in _altered(artifact) if all(ok for _, ok in prove.run(artifact, broken))]
    assert not unnoticed, unnoticed


def test_the_prove_command_reports_and_fails_on_a_wrong_decision(tmp_path, capsys, monkeypatch):
    assert main(["prove", "--controls", str(ROOT / "build/controls.json"), "--list"]) == 0
    out = capsys.readouterr().out
    assert "P2    9 calls it must deny, 6 it must let pass: ok" in out and "0 failed" in out
    assert "deny  prescribe_medication physician step-up 301s ago" in out
    assert "deny  net.connect          sends POST to fhir.st-burgundy.internal" in out
    monkeypatch.setattr(prove, "_denied_by", lambda artifact, case: [])  # an enforcer that never denies
    assert main(["prove", "--controls", str(ROOT / "build/controls.json")]) == 1
    assert "P4    10 calls it must deny, 6 it must let pass: FAILED" in capsys.readouterr().out
