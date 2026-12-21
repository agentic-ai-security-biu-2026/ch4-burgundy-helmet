"""NL -> IR: the compiled controls must match the intent of each English clause."""
from __future__ import annotations

import json

import pytest
from conftest import ROOT, compile_repo

from policyc import ir
from policyc.__main__ import main
from policyc.compiler import CompileFailed, compile_clauses, compile_files
from policyc.explain import sentence

HOSPITAL = json.loads((ROOT / "catalog/hospital.json").read_text())
proves = pytest.mark.proves


def controls(artifact: dict) -> dict[str, dict]:
    return {c["id"]: c for c in artifact["controls"]}


def cond(control: dict, kind: str) -> dict:
    [c] = [c for c in control["when"] + control["unless"] if c["type"] == kind]
    return c


def bare(c: dict) -> dict:
    return {k: v for k, v in c.items() if k not in ("type", "from")}


def one(text: str, catalog: dict = HOSPITAL) -> dict:
    found, errors = compile_clauses(f"## X1 - test\n\n{text}\n", catalog)
    assert not errors, errors
    return found[0]


def error(text: str, catalog: dict = HOSPITAL) -> str:
    found, errors = compile_clauses(f"## X1 - test\n\n{text}\n", catalog)
    assert not found and len(errors) == 1
    return str(errors[0])


BUSINESS_HOURS = {"days": ["sun", "mon", "tue", "wed", "thu"], "start": "07:00", "end": "19:00", "tz": "Asia/Jerusalem"}
PII_FIELDS = ["address", "date_of_birth", "name", "national_id", "phone"]


@proves("P1.1", "translation")
def test_p1_1_pii_reads_after_hours(artifact):
    """P1.1: PII reads outside Sun-Thu 07:00-19:00 (Israel) are denied unless break-glass, at every door."""
    p = controls(artifact)["P1.1"]
    assert p["match"]["tools"] == ["get_patient_record", "http_fetch", "net.connect"]
    assert p["match"]["agents"] == ["*"]
    assert bare(cond(p, "outside_hours")) == BUSINESS_HOURS
    assert bare(cond(p, "reads_any_field")) == {"label": "PII", "fields": PII_FIELDS, "hosts": ["fhir.shfela.internal"]}
    assert cond(p, "session_flag")["flag"] == "break_glass"
    assert p["assumptions"] == ["fhir.shfela.internal serve(s) the same records over HTTP; any connection to them "
                                "counts as reading every field"]


@proves("P1.2", "translation")
def test_p1_2_no_outbound_after_hours_once_pii_was_read(artifact):
    """P1.2: a session that read PII cannot send, log, run scripts or use the network after hours."""
    p = controls(artifact)["P1.2"]
    assert p["match"]["tools"] == ["http_fetch", "net.connect", "run_script", "send_message", "write_log"]
    assert p["match"]["from"] == "send messages, write logs, run scripts or connect to the network"
    assert [c["type"] for c in p["when"]] == ["session_has_read", "outside_hours"]
    assert bare(cond(p, "session_has_read")) == {"label": "PII"}
    assert bare(cond(p, "outside_hours")) == BUSINESS_HOURS
    assert cond(p, "session_flag")["flag"] == "break_glass"
    assert p["source"]["line"] == controls(artifact)["P1.1"]["source"]["line"] + 1


@proves("P2", "translation")
def test_p2_prescribing_needs_a_step_up_for_that_exact_prescription(artifact):
    """P2: a physician step-up bound to the exact prescription, at most 5 minutes old."""
    p = controls(artifact)["P2"]
    assert p["match"]["tools"] == ["prescribe_medication"] and p["when"] == []
    assert bare(cond(p, "step_up")) == {"role": "physician", "max_age_s": 300, "scope": "call"}


@proves("P3", "translation")
def test_p3_national_id_flow(artifact):
    """P3: national IDs (any view of the detector) never go to the research agent or to logs."""
    p = controls(artifact)["P3"]
    assert p["match"]["tools"] == ["send_message", "write_log"]
    assert cond(p, "sink_in")["sinks"] == ["agent:research", "log"]
    assert cond(p, "content_matches")["detector"] == "il_national_id"
    assert p["unless"] == []


@proves("P4", "translation")
def test_p4_egress_allowlist(artifact):
    """P4: tool calls and proxied connections may only reach the two hospital hosts."""
    p = controls(artifact)["P4"]
    assert p["match"]["tools"] == ["http_fetch", "net.connect"]
    assert cond(p, "host_not_in")["hosts"] == ["fhir.shfela.internal", "labs.shfela.internal"]


@proves("P1.1", "translation")
@proves("P1.2", "translation")
@proves("P2", "translation")
@proves("P3", "translation")
@proves("P4", "translation")
def test_every_condition_cites_its_english_span(artifact):
    """Every IR element keeps the English words and the source line it came from."""
    for c in artifact["controls"]:
        assert c["match"]["from"] and c["source"]["line"] > 0
        for x in c["when"] + c["unless"]:
            assert x["from"], (c["id"], x)
    lines = (ROOT / "policies/hospital.md").read_text().splitlines()
    for c in artifact["controls"]:
        assert lines[c["source"]["line"] - 1].replace("–", "-").startswith(c["text"][:40]), c["id"]


@proves("P1.1", "translation")
@proves("P1.2", "translation")
@proves("P2", "translation")
@proves("P3", "translation")
@proves("P4", "translation")
def test_back_translation_reads_like_the_policy(artifact):
    """`policyc explain` renders each control from the IR alone, in words a reviewer can compare."""
    said = {c["id"]: sentence(c) for c in artifact["controls"]}
    assert "outside Sun-Thu 07:00-19:00" in said["P1.1"] and "fhir.shfela.internal" in said["P1.1"]
    assert "already read `PII` data" in said["P1.2"] and "`send_message`" in said["P1.2"]
    assert "for this exact call" in said["P2"] and "within the last 5 minutes" in said["P2"]
    assert "the `research` agent or a log" in said["P3"] and "base64" in said["P3"]
    assert "not fhir.shfela.internal or labs.shfela.internal" in said["P4"]


def test_committed_build_matches_the_policies():
    """build/controls.json in git is exactly what the compiler produces from policies/."""
    committed = json.loads((ROOT / "build/controls.json").read_text())
    assert ir.digest(committed) == ir.digest(compile_repo())


@proves("P1.1", "translation")
@proves("P1.2", "translation")
@proves("P2", "translation")
@proves("P3", "translation")
@proves("P4", "translation")
@pytest.mark.parametrize("edit, check", [
    (("within the last 5 minutes", "within the last 2 minutes"),
     lambda c: cond(c["P2"], "step_up")["max_age_s"] == 120),
    (("a `physician`", "a `pharmacist`"), lambda c: cond(c["P2"], "step_up")["role"] == "pharmacist"),
    (("for that exact prescription ", ""), lambda c: cond(c["P2"], "step_up")["scope"] == "session"),
    (("Sunday–Thursday 07:00–19:00, Asia/Jerusalem) unless the session has an active `break_glass` flag.\nA",
      "Monday-Friday 8:00-17:30, Europe/London) unless the session has an active `break_glass` flag.\nA"),
     lambda c: bare(cond(c["P1.1"], "outside_hours")) == {
         "days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "17:30", "tz": "Europe/London"}
     and cond(c["P1.2"], "outside_hours")["tz"] == "Asia/Jerusalem"),
    (("send messages, write logs, run scripts or connect to the network", "send messages"),
     lambda c: c["P1.2"]["match"]["tools"] == ["send_message"]),
    (("`research` agent", "`pharmacy` agent"),
     lambda c: cond(c["P3"], "sink_in")["sinks"] == ["agent:pharmacy", "log"]),
    (("and `labs.shfela.internal`", ""), lambda c: cond(c["P4"], "host_not_in")["hosts"] == ["fhir.shfela.internal"]),
])
def test_editing_the_english_changes_the_control(edit, check):
    """Changing a word in the policy changes exactly the matching part of the compiled control."""
    md = (ROOT / "policies/hospital.md").read_text()
    assert edit[0] in md
    found, errors = compile_clauses(md.replace(*edit), HOSPITAL)
    assert not errors
    assert check({c["id"]: c for c in found})


@proves("P1.1", "translation")
def test_a_catalog_without_a_record_server_keeps_p1_on_the_read_tool():
    """served_by comes from the catalog: without it, P1.1 guards only get_patient_record."""
    catalog = json.loads(json.dumps(HOSPITAL))
    del catalog["tools"]["get_patient_record"]["served_by"]
    found, errors = compile_clauses((ROOT / "policies/hospital.md").read_text(), catalog)
    assert not errors
    p = {c["id"]: c for c in found}["P1.1"]
    assert p["match"]["tools"] == ["get_patient_record"] and cond(p, "reads_any_field")["hosts"] == []


@proves("FAIL-CLOSED", "deny")
@pytest.mark.parametrize("text, expected", [
    ("No agent may call `delete_patient` unless a `physician` completed step-up authentication "
     "within the last 5 minutes", "unknown tool"),
    ("No agent may call `prescribe_medication` unless the moon is full", "refusing to guess"),
    ("No agent may call `prescribe_medication` unless a `janitor` completed step-up authentication "
     "within the last 5 minutes", "unknown role"),
    ("No agent may call `prescribe_medication` unless a `physician` completed step-up authentication for that patient "
     "within the last 5 minutes", "refusing to guess"),
    ("Agents must not read patient fields labeled `SECRET`", "no catalog field is labeled"),
    ("Agents must not read patient fields labeled `PII` outside business hours (Sun-Thu 7 to 19)",
     "cannot read business-hours window"),
    ("Agents must not read patient fields labeled `PII` outside business hours "
     "(Sunday-Thursday 07:00-19:00, Mars/Olympus)", "unknown time zone"),
    ("Patient blood types must never appear in logs", "no detector"),
    ("Patient national ID numbers must never appear in messages to the `insurer` agent", "unknown agent"),
    ("Agents should try hard to be careful with patient data", "no recognised normative form"),
    ("Agents may only connect to fhir.shfela.internal; all other network egress is denied", "cannot read host list"),
    ("A session that has read patient fields labeled `PII` must not send messages or print documents",
     "cannot interpret action 'print documents'"),
    ("A session that has read patient files must not send messages", "cannot interpret data"),
])
def test_untranslatable_clauses_fail_closed(text, expected):
    """Unknown words, unparseable windows and unrecognised exceptions are compile errors, never guesses."""
    assert expected in error(text)


@proves("FAIL-CLOSED", "deny")
def test_one_bad_clause_fails_the_whole_document(tmp_path):
    """One untranslatable sentence fails the build: nothing is written for any enforcer."""
    bad = tmp_path / "policy.md"
    bad.write_text((ROOT / "policies/hospital.md").read_text() + "\n## P5 - vague\n\nAgents should be nice.\n")
    with pytest.raises(CompileFailed) as e:
        compile_files(str(bad), str(ROOT / "catalog/hospital.json"))
    assert [x.policy_id for x in e.value.errors] == ["P5"]
    out = tmp_path / "build"
    assert main(["compile", str(bad), "--catalog", str(ROOT / "catalog/hospital.json"), "--out", str(out)]) == 1
    assert not out.exists()  # nothing half-compiled reaches an enforcer


def test_unresolved_subject_widens_the_deny_and_says_so():
    """A subject the catalog does not know widens the deny to every agent, and the IR records that."""
    c = one("Night-shift agents must not call `prescribe_medication`")
    assert c["match"]["agents"] == ["*"]
    assert "fail-safe widening" in c["assumptions"][0]


def test_named_agent_subject_narrows_the_deny():
    c = one("The `research` agent must not call `send_message`")
    assert c["match"]["agents"] == ["research"]


def test_bound_step_up_phrase_may_follow_the_time_limit():
    c = one("No agent may call `prescribe_medication` unless a `physician` completed step-up authentication "
            "within the last 2 minutes for that exact call")
    assert bare(cond(c, "step_up")) == {"role": "physician", "max_age_s": 120, "scope": "call"}


def test_organizers_sample_policies_compile_against_a_bank_catalog():
    """The same compiler, unchanged, handles the organizers' banking samples (policies/sample.md)."""
    bank = json.loads((ROOT / "catalog/bank.json").read_text())
    found, errors = compile_clauses((ROOT / "policies/sample.md").read_text(), bank)
    got = {c["id"]: c for c in found}
    assert sorted(got) == ["A", "B", "C", "D", "F"]
    assert sorted(e.policy_id for e in errors) == ["E", "G.1", "G.2", "H"]  # unsupported -> explicit errors

    a = got["A"]
    assert a["match"]["tools"] == ["wire_transfer"]
    assert bare(cond(a, "step_up")) == {"role": None, "max_age_s": 300, "scope": "session"}
    assert "retail banking" in a["assumptions"][0]
    assert cond(got["B"], "content_matches")["detector"] == "pan"
    assert cond(got["B"], "sink_in")["sinks"] == ["agent:marketing", "log"]
    assert got["B"]["match"]["tools"] == ["send_mail", "send_message", "write_log"]
    assert cond(got["C"], "outside_hours")["tz"] == "Asia/Jerusalem"
    assert cond(got["C"], "reads_any_field")["hosts"] == []
    assert "catalog default" in got["C"]["assumptions"][0]
    assert cond(got["D"], "host_not_in")["hosts"] == ["api.bank.internal"]
    assert cond(got["D"], "session_flag")["flag"] == "approval"
    assert got["F"]["match"]["tools"] == ["send_mail", "update_customer_record", "wire_transfer"]
    assert cond(got["F"], "human_approval")


def test_ir_validation_rejects_malformed_artifacts(artifact):
    """The enforcers load only a well-formed artifact of the current IR version."""
    broken = json.loads(json.dumps(artifact))
    broken["controls"][2]["unless"][0]["scope"] = "forever"
    with pytest.raises(ir.IRError, match="bad step_up scope"):
        ir.validate(broken)
    old = dict(artifact, ir_version=1)
    with pytest.raises(ir.IRError, match="unsupported ir_version"):
        ir.validate(old)
