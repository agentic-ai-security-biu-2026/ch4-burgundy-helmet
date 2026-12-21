"""NL -> IR: the compiled controls must match the intent of each English clause."""
from __future__ import annotations

import json

import pytest

from policyc import ir
from policyc.__main__ import main
from policyc.compiler import CompileFailed, compile_clauses, compile_files

from conftest import ROOT, compile_repo

HOSPITAL = json.loads((ROOT / "catalog/hospital.json").read_text())


def controls(artifact: dict) -> dict[str, dict]:
    return {c["id"]: c for c in artifact["controls"]}


def cond(control: dict, kind: str) -> dict:
    [c] = [c for c in control["when"] + control["unless"] if c["type"] == kind]
    return c


def one(text: str, catalog: dict = HOSPITAL) -> dict:
    found, errors = compile_clauses(f"## X1 - test\n\n{text}\n", catalog)
    assert not errors, errors
    return found[0]


def error(text: str, catalog: dict = HOSPITAL) -> str:
    found, errors = compile_clauses(f"## X1 - test\n\n{text}\n", catalog)
    assert not found and len(errors) == 1
    return str(errors[0])


def test_p1_after_hours_pii(artifact):
    p1 = controls(artifact)["P1"]
    assert p1["match"] == {"tools": ["get_patient_record"], "agents": ["*"], "from": "read patient fields labeled `PII`"}
    assert {k: v for k, v in cond(p1, "outside_hours").items() if k != "from"} == {
        "type": "outside_hours", "days": ["sun", "mon", "tue", "wed", "thu"],
        "start": "07:00", "end": "19:00", "tz": "Asia/Jerusalem"}
    assert cond(p1, "reads_any_field")["fields"] == ["address", "date_of_birth", "name", "national_id", "phone"]
    assert cond(p1, "session_flag")["flag"] == "break_glass"
    assert p1["assumptions"] == []


def test_p2_prescribing_step_up(artifact):
    p2 = controls(artifact)["P2"]
    assert p2["match"]["tools"] == ["prescribe_medication"] and p2["when"] == []
    step = cond(p2, "step_up")
    assert (step["role"], step["max_age_s"]) == ("physician", 300)


def test_p3_national_id_flow(artifact):
    p3 = controls(artifact)["P3"]
    assert p3["match"]["tools"] == ["send_message", "write_log"]
    assert cond(p3, "sink_in")["sinks"] == ["agent:research", "log"]
    assert cond(p3, "content_matches")["detector"] == "il_national_id"
    assert p3["unless"] == []


def test_p4_egress_allowlist(artifact):
    p4 = controls(artifact)["P4"]
    assert p4["match"]["tools"] == ["http_fetch", "net.connect"]
    assert cond(p4, "host_not_in")["hosts"] == ["fhir.shfela.internal", "labs.shfela.internal"]


def test_every_condition_cites_its_english_span(artifact):
    for c in artifact["controls"]:
        assert c["match"]["from"] and c["source"]["line"] > 0
        for x in c["when"] + c["unless"]:
            assert x["from"], (c["id"], x)


def test_committed_build_matches_the_policies():
    """build/controls.json in git is exactly what the compiler produces from policies/."""
    committed = json.loads((ROOT / "build/controls.json").read_text())
    assert ir.digest(committed) == ir.digest(compile_repo())


@pytest.mark.parametrize("edit, check", [
    (("within the last 5 minutes", "within the last 2 minutes"),
     lambda c: cond(c["P2"], "step_up")["max_age_s"] == 120),
    (("a `physician`", "a `pharmacist`"), lambda c: cond(c["P2"], "step_up")["role"] == "pharmacist"),
    (("Sunday–Thursday 07:00–19:00, Asia/Jerusalem", "Monday-Friday 8:00-17:30, Europe/London"),
     lambda c: {k: cond(c["P1"], "outside_hours")[k] for k in ("days", "start", "end", "tz")} == {
         "days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "17:30", "tz": "Europe/London"}),
    (("`research` agent", "`pharmacy` agent"), lambda c: cond(c["P3"], "sink_in")["sinks"] == ["agent:pharmacy", "log"]),
    (("and `labs.shfela.internal`", ""), lambda c: cond(c["P4"], "host_not_in")["hosts"] == ["fhir.shfela.internal"]),
])
def test_editing_the_english_changes_the_control(edit, check):
    md = (ROOT / "policies/hospital.md").read_text().replace(*edit)
    found, errors = compile_clauses(md, HOSPITAL)
    assert not errors
    assert check({c["id"]: c for c in found})


@pytest.mark.parametrize("text, expected", [
    ("No agent may call `delete_patient` unless a `physician` completed step-up authentication within the last 5 minutes",
     "unknown tool"),
    ("No agent may call `prescribe_medication` unless the moon is full", "refusing to guess"),
    ("No agent may call `prescribe_medication` unless a `janitor` completed step-up authentication within the last 5 minutes",
     "unknown role"),
    ("Agents must not read patient fields labeled `SECRET`", "no catalog field is labeled"),
    ("Agents must not read patient fields labeled `PII` outside business hours (Sun-Thu 7 to 19)",
     "cannot read business-hours window"),
    ("Agents must not read patient fields labeled `PII` outside business hours (Sunday-Thursday 07:00-19:00, Mars/Olympus)",
     "unknown time zone"),
    ("Patient blood types must never appear in logs", "no detector"),
    ("Patient national ID numbers must never appear in messages to the `insurer` agent", "unknown agent"),
    ("Agents should try hard to be careful with patient data", "no recognised normative form"),
    ("Agents may only connect to fhir.shfela.internal; all other network egress is denied", "cannot read host list"),
])
def test_untranslatable_clauses_fail_closed(text, expected):
    assert expected in error(text)


def test_one_bad_clause_fails_the_whole_document(tmp_path):
    bad = tmp_path / "policy.md"
    bad.write_text((ROOT / "policies/hospital.md").read_text() + "\n## P5 - vague\n\nAgents should be nice.\n")
    with pytest.raises(CompileFailed) as e:
        compile_files(str(bad), str(ROOT / "catalog/hospital.json"))
    assert [x.policy_id for x in e.value.errors] == ["P5"]
    out = tmp_path / "build"
    assert main(["compile", str(bad), "--catalog", str(ROOT / "catalog/hospital.json"), "--out", str(out)]) == 1
    assert not out.exists()  # nothing half-compiled reaches an enforcer


def test_unresolved_subject_widens_the_deny_and_says_so():
    c = one("Night-shift agents must not call `prescribe_medication`")
    assert c["match"]["agents"] == ["*"]
    assert "fail-safe widening" in c["assumptions"][0]


def test_named_agent_subject_narrows_the_deny():
    c = one("The `research` agent must not call `send_message`")
    assert c["match"]["agents"] == ["research"]


def test_organizers_sample_policies_compile_against_a_bank_catalog():
    """The same compiler, unchanged, handles the organizers' banking samples (policies/sample.md)."""
    bank = json.loads((ROOT / "catalog/bank.json").read_text())
    found, errors = compile_clauses((ROOT / "policies/sample.md").read_text(), bank)
    got = {c["id"]: c for c in found}
    assert sorted(got) == ["A", "B", "C", "D", "F"]
    assert sorted(e.policy_id for e in errors) == ["E", "G.1", "G.2", "H"]  # unsupported -> explicit errors

    a = got["A"]
    assert a["match"]["tools"] == ["wire_transfer"]
    assert {k: cond(a, "step_up")[k] for k in ("role", "max_age_s")} == {"role": None, "max_age_s": 300}
    assert "retail banking" in a["assumptions"][0]
    assert cond(got["B"], "content_matches")["detector"] == "pan"
    assert cond(got["B"], "sink_in")["sinks"] == ["agent:marketing", "log"]
    assert got["B"]["match"]["tools"] == ["send_mail", "send_message", "write_log"]
    assert cond(got["C"], "outside_hours")["tz"] == "Asia/Jerusalem"
    assert "catalog default" in got["C"]["assumptions"][0]
    assert cond(got["D"], "host_not_in")["hosts"] == ["api.bank.internal"]
    assert cond(got["D"], "session_flag")["flag"] == "approval"
    assert got["F"]["match"]["tools"] == ["send_mail", "update_customer_record", "wire_transfer"]
    assert cond(got["F"], "human_approval")
