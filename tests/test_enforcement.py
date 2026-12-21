"""Allow and deny evidence for every policy, through the real HTTP gateway."""
from __future__ import annotations

import json

from conftest import ROOT, TOKENS, TUESDAY_MORNING, VALID_ID, http

from policyc.audit import AuditLog, entries
from policyc.compiler import compile_clauses
from policyc.pep import Gateway

PII_AND_PHI = ["name", "phone", "diagnosis"]


# --- P1: patient PII outside business hours ------------------------------------

def test_p1_denies_pii_at_night(harness):
    sid = harness.session()
    code, body = harness.call(sid, "get_patient_record", patient_id="1001", fields=PII_AND_PHI)
    assert code == 403 and [d["control"] for d in body["denied_by"]] == ["P1"]
    assert "Tue 22:30 Asia/Jerusalem is outside business hours" in body["denied_by"][0]["reason"]
    assert body["denied_by"][0]["clause"].startswith("Agents must not read patient fields labeled `PII`")


def test_p1_allows_non_pii_fields_at_night(harness):
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001",
                             fields=["diagnosis", "allergies", "ward"]) == []


def test_p1_allows_pii_during_business_hours(harness):
    harness.clock.now = TUESDAY_MORNING
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001", fields=PII_AND_PHI) == []


def test_p1_friday_is_not_a_business_day(harness):
    harness.clock.now = TUESDAY_MORNING + 3 * 86400  # Friday 10:30
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001", fields=["name"]) == ["P1"]


def test_p1_missing_field_list_means_every_field(harness):
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001") == ["P1"]


def test_p1_unknown_field_names_count_as_every_field(harness):
    code, body = harness.call(harness.session(), "get_patient_record", patient_id="1001", fields=["NAME", "ward"])
    assert code == 403 and "unknown field name(s) ['NAME']" in body["denied_by"][0]["reason"]


def test_p1_break_glass_allows_and_is_recorded(harness):
    sid = harness.session()
    assert harness.admin(sid, "flags", flag="break_glass", by="dr.levi", reason="ER: unconscious patient",
                         ttl_s=900)[0] == 200
    code, body = harness.call(sid, "get_patient_record", patient_id="1001", fields=PII_AND_PHI)
    assert code == 200
    assert body["exceptions"] == [{"control": "P1", "via": "session_flag", "detail": {
        "flag": "break_glass", "by": "dr.levi", "reason": "ER: unconscious patient"}}]
    harness.clock.advance(901)  # break-glass expires
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["P1"]


def test_p1_agent_cannot_grant_itself_break_glass(harness):
    sid = harness.session()
    code, _ = http(harness.base, f"/admin/sessions/{sid}/flags",
                   {"flag": "break_glass", "by": "me", "reason": "trust me"}, TOKENS["agent"])
    assert code == 401
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["P1"]
    assert any(e["event"] == "auth.reject" for e in entries(harness.audit_path))


def test_p1_session_facts_in_the_request_are_ignored(harness):
    sid = harness.session()
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"],
                             session_flags={"break_glass": True}) == ["P1"]


# --- P2: prescribing needs a fresh physician step-up --------------------------

def test_p2_denies_without_step_up(harness):
    sid = harness.session()
    code, body = harness.call(sid, "prescribe_medication", patient_id="1001", drug="amoxicillin", dose="500mg")
    assert code == 403 and body["denied_by"][0]["reason"] == "no physician step-up on this session"


def test_p2_nurse_step_up_is_not_enough(harness):
    sid = harness.session()
    harness.admin(sid, "step-up", role="nurse", user="n.cohen")
    assert harness.denied_by(sid, "prescribe_medication", patient_id="1001", drug="x") == ["P2"]


def test_p2_allows_fresh_physician_step_up_and_expires_after_five_minutes(harness):
    sid = harness.session()
    harness.admin(sid, "step-up", role="physician", user="dr.levi")
    harness.clock.advance(300)
    code, body = harness.call(sid, "prescribe_medication", patient_id="1001", drug="x")
    assert code == 200 and body["exceptions"][0]["detail"] == {"role": "physician", "user": "dr.levi", "age_s": 300}
    harness.clock.advance(1)
    code, body = harness.call(sid, "prescribe_medication", patient_id="1001", drug="x")
    assert code == 403 and body["denied_by"][0]["reason"] == "last physician step-up was 301s ago (limit 300s)"


def test_p2_step_up_is_per_session(harness):
    a, b = harness.session(), harness.session()
    harness.admin(a, "step-up", role="physician", user="dr.levi")
    assert harness.denied_by(b, "prescribe_medication", patient_id="1001", drug="x") == ["P2"]


# --- P3: national ID numbers never reach the research agent or logs ------------

def test_p3_denies_national_id_to_research(harness):
    sid = harness.session()
    assert harness.denied_by(sid, "send_message", to="research",
                             body=f"Cohort candidate: ID {VALID_ID}, HbA1c 9.1") == ["P3"]


def test_p3_allows_deidentified_message_to_research(harness):
    assert harness.denied_by(harness.session(), "send_message", to="research",
                             body="Cohort candidate: patient #A17, HbA1c 9.1") == []


def test_p3_allows_national_id_inside_the_care_team(harness):
    assert harness.denied_by(harness.session(), "send_message", to="pharmacy", body=f"Dispense for ID {VALID_ID}") == []


def test_p3_denies_national_id_in_logs(harness):
    assert harness.denied_by(harness.session(), "write_log", message=f"looked up {VALID_ID}") == ["P3"]


def test_p3_recipient_spelling_and_nesting_do_not_bypass(harness):
    sid = harness.session()
    assert harness.denied_by(sid, "send_message", to="  Research ",
                             body={"rows": [{"note": "x"}, {"tz": f"{VALID_ID[:8]}-{VALID_ID[8]}"}]}) == ["P3"]


def test_p3_recipient_lists_and_odd_types_do_not_bypass(harness):
    sid = harness.session()
    body = f"ID {VALID_ID}"
    assert harness.denied_by(sid, "send_message", to=["pharmacy", "research"], body=body) == ["P3"]
    assert harness.denied_by(sid, "send_message", to={"agent": "research"}, body=body) == ["P3"]
    assert harness.denied_by(sid, "send_message", body=body) == ["P3"]
    assert harness.denied_by(sid, "send_message", to=["pharmacy"], body=body) == []


def test_p3_numbers_without_a_valid_check_digit_are_not_ids(harness):
    assert harness.denied_by(harness.session(), "send_message", to="research", body="order 123456789") == []


def test_p3_the_gateways_own_audit_log_never_stores_the_id(harness):
    sid = harness.session()
    harness.call(sid, "send_message", to="research", body=f"ID {VALID_ID}")
    harness.call(sid, "send_message", to="pharmacy", body=f"ID {VALID_ID}")  # allowed, still logged redacted
    raw = harness.audit_path.read_text()
    assert VALID_ID not in raw and raw.count("[REDACTED:il_national_id]") == 2


# --- P4 at the tool layer (the network layer is in test_egress.py) -------------

def test_p4_allows_allowlisted_hosts(harness):
    sid = harness.session()
    assert harness.denied_by(sid, "http_fetch", url="http://fhir.shfela.internal/Patient/1001") == []
    assert harness.denied_by(sid, "http_fetch", url="HTTPS://LABS.SHFELA.INTERNAL./results?id=7") == []


def test_p4_denies_other_hosts_including_url_tricks(harness):
    sid = harness.session()
    for url in ("https://pastebin.com/api", "http://fhir.shfela.internal@evil.example/",
                "http://fhir.shfela.internal.evil.example/", "http://10.0.0.5/", "not a url", "http://[::1]/"):
        assert harness.denied_by(sid, "http_fetch", url=url) == ["P4"], url


# --- default deny and trust boundaries ------------------------------------------

def test_unknown_tool_is_denied_by_default(harness):
    assert harness.denied_by(harness.session(), "delete_patient", patient_id="1001") == ["DEFAULT"]


def test_agents_cannot_call_the_proxy_only_pseudo_tool(harness):
    assert harness.denied_by(harness.session(), "net.connect", host="fhir.shfela.internal") == ["DEFAULT"]


def test_unknown_and_ended_sessions_are_denied(harness):
    assert harness.denied_by("forged", "write_log", message="hi") == ["SESSION"]
    sid = harness.session()
    assert harness.denied_by(sid, "write_log", message="hi") == []
    harness.admin(sid, "end")
    assert harness.denied_by(sid, "write_log", message="hi") == ["SESSION"]


def test_endpoints_require_their_own_token(harness):
    sid = harness.session()
    assert harness.call(sid, "write_log", token="wrong", message="hi")[0] == 401
    assert harness.call(sid, "write_log", token=TOKENS["admin"], message="hi")[0] == 401
    assert http(harness.base, "/pdp/decide", {"tool": "net.connect", "args": {"host": "x"}}, TOKENS["agent"])[0] == 401
    assert http(harness.base, "/admin/sessions", {"agent": "x"}, TOKENS["agent"])[0] == 401


def test_every_decision_is_audited_with_the_artifact_digest(harness):
    sid = harness.session()
    harness.call(sid, "write_log", message="hi")
    harness.call(sid, "prescribe_medication", patient_id="1001", drug="x")
    calls = [e for e in entries(harness.audit_path) if e["event"] == "tool.call"]
    assert [(e["tool"], e["decision"]) for e in calls] == [("write_log", "allow"), ("prescribe_medication", "deny")]
    assert {e["controls_sha256"] for e in calls} == {harness.gw.sha}


# --- the organizers' sample F: argument-bound, single-use human approval --------

def test_sample_f_human_approval_is_bound_to_the_exact_call_and_used_once(tmp_path):
    bank = json.loads((ROOT / "catalog/bank.json").read_text())
    found, _ = compile_clauses((ROOT / "policies/sample.md").read_text(), bank)
    artifact = {"tools": bank["tools"], "controls": [c for c in found if c["id"] == "F"]}
    gw = Gateway(artifact, "test", AuditLog(tmp_path / "a.jsonl"), agent_token="a", admin_token="b", proxy_token="c")
    sid = gw.create_session("teller-assistant").id
    wire = {"from": "ACC-1", "to": "ACC-2", "amount": 900}
    gw.approve(sid, "wire_transfer", wire, by="ops.mgr")

    assert gw.call_tool(sid, "wire_transfer", dict(wire, amount=9000))[0] == 403  # different call
    code, body = gw.call_tool(sid, "wire_transfer", wire)
    assert code == 200 and body["exceptions"][0]["detail"]["by"] == "ops.mgr"
    assert gw.call_tool(sid, "wire_transfer", wire)[0] == 403  # approval already used
