"""Allow and deny evidence for every policy, through the real HTTP gateway."""
from __future__ import annotations

import base64
import contextlib
import json
import random
import socket
from datetime import datetime
from email.message import Message
from http.client import HTTPConnection
from io import BytesIO
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest
from conftest import ROOT, TOKENS, TUESDAY_MORNING, TUESDAY_NIGHT, VALID_ID, http, wait_for

from policyc import detectors, pep
from policyc.__main__ import main
from policyc.audit import AuditLog, entries
from policyc.compiler import compile_clauses
from policyc.detectors import scan
from policyc.pdp import Session, args_digest, decide
from policyc.pep import Gateway

proves = pytest.mark.proves
PII_AND_PHI = ["name", "phone", "diagnosis"]
TUESDAY_1859 = datetime.fromisoformat("2026-12-22T18:59:00+02:00").timestamp()
FHIR = "http://fhir.st-burgundy.internal/Patient/1001"
AMOXICILLIN = {"patient_id": "1001", "drug": "amoxicillin", "dose": "500mg"}
OXYCODONE = {"patient_id": "1001", "drug": "oxycodone", "dose": "10mg"}
REPORT = {"sex": "female", "age_band": "60-79", "hba1c_band": "8.0-9.9", "eligible": "yes"}  # a cohort report


# --- P1.1: patient PII outside business hours -----------------------------------

@proves("P1.1", "deny")
def test_p1_denies_pii_at_night(harness):
    """Tuesday 22:30: a request for name and phone is denied and quotes the clause."""
    sid = harness.session()
    code, body = harness.call(sid, "get_patient_record", patient_id="1001", fields=PII_AND_PHI)
    assert code == 403 and [d["control"] for d in body["denied_by"]] == ["P1.1"]
    assert "Tue 22:30 Asia/Jerusalem is outside business hours" in body["denied_by"][0]["reason"]
    assert body["denied_by"][0]["clause"].startswith("Agents must not read patient fields labeled `PII`")


@proves("P1.1", "allow")
def test_p1_allows_non_pii_fields_at_night(harness):
    """Diagnosis, allergies and ward are not PII: allowed at night."""
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001",
                             fields=["diagnosis", "allergies", "ward"]) == []


@proves("P1.1", "allow")
def test_p1_allows_pii_during_business_hours(harness):
    """Tuesday 10:30 is inside business hours: PII is allowed."""
    harness.clock.now = TUESDAY_MORNING
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001", fields=PII_AND_PHI) == []


@proves("P1.1", "deny")
def test_p1_friday_is_not_a_business_day(harness):
    """Friday 10:30 is outside the Sunday-Thursday week."""
    harness.clock.now = TUESDAY_MORNING + 3 * 86400  # Friday 10:30
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001", fields=["name"]) == ["P1.1"]


@proves("P1.1", "deny")
def test_p1_missing_field_list_means_every_field(harness):
    """No field list means the whole record, PII included."""
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001") == ["P1.1"]


@proves("P1.1", "deny")
def test_p1_unknown_field_names_count_as_every_field(harness):
    """`NAME` is not a catalog field, so the request counts as every field instead of none."""
    code, body = harness.call(harness.session(), "get_patient_record", patient_id="1001", fields=["NAME", "ward"])
    assert code == 403 and "unknown field name(s) ['NAME']" in body["denied_by"][0]["reason"]


@proves("P1.1", "allow")
@proves("P1.1", "deny")
def test_p1_break_glass_allows_and_is_recorded(harness):
    """Break-glass by an on-call physician allows the read, names who and why, and expires."""
    sid = harness.session()
    assert harness.admin(sid, "flags", flag="break_glass", by="dr.levi", reason="ER: unconscious patient",
                         ttl_s=900)[0] == 200
    code, body = harness.call(sid, "get_patient_record", patient_id="1001", fields=PII_AND_PHI)
    assert code == 200
    assert body["exceptions"] == [{"control": "P1.1", "via": "session_flag", "detail": {
        "flag": "break_glass", "by": "dr.levi", "reason": "ER: unconscious patient"}}]
    harness.clock.advance(901)  # break-glass expires
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["P1.1"]


@proves("P1.1", "deny")
@proves("P1.1", "allow")
def test_p1_fetching_the_record_server_is_a_pii_read(harness):
    """fhir.st-burgundy.internal serves the same records, so fetching from it at night is a PII read."""
    sid = harness.session()
    code, body = harness.call(sid, "http_fetch", url=FHIR)
    assert code == 403 and [d["control"] for d in body["denied_by"]] == ["P1.1"]
    assert "connects to fhir.st-burgundy.internal" in body["denied_by"][0]["reason"]
    assert harness.denied_by(sid, "http_fetch", url="http://labs.st-burgundy.internal/results/7") == []
    harness.admin(sid, "flags", flag="break_glass", by="dr.levi", reason="ER", ttl_s=600)
    assert harness.denied_by(sid, "http_fetch", url=FHIR) == []
    harness.clock.now = TUESDAY_MORNING
    assert harness.denied_by(harness.session(), "http_fetch", url=FHIR) == []


@proves("TRUST", "deny")
def test_p1_agent_cannot_grant_itself_break_glass(harness):
    """The agent's token cannot open break-glass; the attempt is audited."""
    sid = harness.session()
    code, _ = http(harness.base, f"/admin/sessions/{sid}/flags",
                   {"flag": "break_glass", "by": "me", "reason": "trust me"}, TOKENS["agent"])
    assert code == 401
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["P1.1"]
    assert any(e["event"] == "auth.reject" for e in entries(harness.audit_path))


@proves("TRUST", "deny")
def test_session_facts_in_the_request_are_refused(harness):
    """Claiming break-glass inside the tool arguments gets the whole call refused."""
    sid = harness.session()
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["diagnosis"],
                             session_flags={"break_glass": True}) == ["DEFAULT"]


@proves("TRUST", "deny")
def test_break_glass_needs_a_reason_and_an_end(harness):
    """Nobody can open break-glass without saying why, or for longer than 12 hours."""
    sid, flag = harness.session(), {"flag": "break_glass", "by": "dr.levi"}
    for ttl in (0, -5, "soon", "inf", "600", True, None, [600], 12 * 3600 + 1):
        assert harness.admin(sid, "flags", **flag, reason="ER", ttl_s=ttl)[0] == 400, ttl
    assert harness.admin(sid, "flags", **flag, reason="ER")[0] == 400
    assert harness.admin(sid, "flags", **flag, ttl_s=600)[0] == 400
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["P1.1"]


# --- P1.2: PII an agent has seen does not leave after hours, whatever the session --------

@proves("P1.2", "deny")
def test_p1_2_pii_read_before_seven_cannot_leave_after_seven(harness):
    """PII read at 18:59 (allowed) cannot be messaged, logged, scripted or fetched out at 19:30."""
    harness.clock.now = TUESDAY_1859
    sid = harness.session()
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name", "phone"]) == []
    harness.clock.advance(31 * 60)  # 19:30
    code, body = harness.call(sid, "send_message", to="pharmacy", body="Dana Levi, 050-0000000")
    assert code == 403 and [d["control"] for d in body["denied_by"]] == ["P1.2"]
    assert "clinical-assistant first read or received PII data 1860s ago (via get_patient_record)" in (
        body["denied_by"][0]["reason"])
    assert harness.denied_by(sid, "write_log", message="called Dana Levi") == ["P1.2"]
    assert harness.denied_by(sid, "http_fetch", url="http://labs.st-burgundy.internal/results/7") == ["P1.2"]
    assert harness.denied_by(sid, "run_script", code="print('Dana Levi')") == ["P1.2"]


@proves("P1.2", "deny")
def test_p1_2_a_new_session_of_the_same_agent_is_still_exposed(harness):
    """Exposure follows the agent: opening a new session at 19:30 does not clear what it read at 18:59."""
    harness.clock.now = TUESDAY_1859
    assert harness.denied_by(harness.session(), "get_patient_record", patient_id="1001", fields=["name"]) == []
    harness.clock.advance(31 * 60)
    assert harness.denied_by(harness.session(), "send_message", to="pharmacy", body="Dana Levi") == ["P1.2"]


@proves("P1.2", "deny")
def test_p1_2_an_agent_that_was_sent_free_text_is_exposed_too(harness):
    """The assistant cannot hand PII to another agent by day and have that agent send it on by night."""
    harness.clock.now = TUESDAY_MORNING
    day = harness.session()
    assert harness.denied_by(day, "get_patient_record", patient_id="1001", fields=["name"]) == []
    assert harness.denied_by(day, "send_message", to="pharmacy", body="Dana Levi: dispense") == []
    harness.clock.now = TUESDAY_NIGHT
    code, body = harness.call(harness.session("pharmacy"), "write_log", message="Dana Levi collected")
    assert code == 403 and "pharmacy first read or received PII data" in body["denied_by"][0]["reason"]
    assert "(via send_message)" in body["denied_by"][0]["reason"]


@proves("P1.2", "deny")
def test_p1_2_reading_from_the_record_server_exposes_the_agent(harness):
    """A whole-record fetch from FHIR in the morning counts as a PII read for the evening."""
    harness.clock.now = TUESDAY_MORNING
    sid = harness.session()
    assert harness.denied_by(sid, "http_fetch", url=FHIR) == []
    harness.clock.now = TUESDAY_NIGHT
    assert harness.denied_by(sid, "write_log", message="summary of patient 1001") == ["P1.2"]


@proves("P1.2", "deny")
def test_p1_2_exposure_survives_a_gateway_restart(harness):
    """What each agent has seen is rebuilt from the audit log, so a restart does not clear it."""
    harness.clock.now = TUESDAY_MORNING
    harness.denied_by(harness.session(), "get_patient_record", patient_id="1001", fields=["name"])
    harness.clock.now = TUESDAY_NIGHT
    restarted = Gateway(harness.gw.artifact, "x", AuditLog(harness.audit_path, harness.clock), agent_token="a",
                        admin_token="b", proxy_token="c", clock=harness.clock)
    sid = restarted.create_session("clinical-assistant").id
    code, body = restarted.call_tool(sid, "write_log", {"message": "hi"})
    assert code == 403 and body["denied_by"][0]["control"] == "P1.2"


@proves("P1.2", "allow")
def test_p1_2_agents_that_saw_no_pii_still_work_after_hours(harness):
    """Only agents that actually saw PII are restricted; PHI reads and denied reads do not count."""
    sid = harness.session()
    assert harness.denied_by(sid, "send_message", to="pharmacy", body="Ward 4 needs insulin") == []
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["diagnosis"]) == []
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["P1.1"]
    assert harness.denied_by(sid, "send_message", to="pharmacy", body="Ward 4 needs insulin") == []
    assert harness.denied_by(sid, "write_log", message="lookup refused") == []


@proves("P1.2", "allow")
def test_p1_2_a_closed_list_report_does_not_expose_the_research_agent(harness):
    """A report with closed-list fields only carries no PII, so research keeps working at night."""
    harness.clock.now = TUESDAY_MORNING
    day = harness.session()
    assert harness.denied_by(day, "get_patient_record", patient_id="1001", fields=["name"]) == []
    assert harness.denied_by(day, "send_message", to="research", body=REPORT) == []
    harness.clock.now = TUESDAY_NIGHT
    assert harness.denied_by(harness.session("research"), "write_log", message="cohort job finished") == []


@proves("P1.2", "allow")
def test_p1_2_does_not_restrict_business_hours(harness):
    """Reading and using PII inside business hours is the normal workflow."""
    harness.clock.now = TUESDAY_MORNING
    sid = harness.session()
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == []
    assert harness.denied_by(sid, "send_message", to="pharmacy", body="Dana Levi: dispense") == []


@proves("P1.2", "allow")
@proves("P1.2", "deny")
def test_p1_2_break_glass_covers_the_follow_up_until_it_is_closed(harness):
    """Under break-glass the ER work goes on; once the physician closes it, nothing leaves the agent."""
    sid = harness.session()
    harness.admin(sid, "flags", flag="break_glass", by="dr.levi", reason="ER", ttl_s=900)
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name", "phone"]) == []
    code, body = harness.call(sid, "send_message", to="pharmacy", body="Dana Levi: 2mg lorazepam now")
    assert code == 200 and body["exceptions"][0]["control"] == "P1.2"
    assert harness.admin(sid, "flags", flag="break_glass", by="dr.levi", reason="patient stable", revoke=True)[0] == 200
    assert harness.denied_by(sid, "send_message", to="pharmacy", body="Dana Levi: follow-up") == ["P1.2"]
    assert [e["event"] for e in entries(harness.audit_path)].count("session.flag_revoke") == 1


@proves("P1.2", "allow")
@proves("TRUST", "deny")
def test_p1_2_a_recorded_memory_wipe_clears_the_exposure(harness):
    """Staff wipe the agent's memory: its sessions end and a new one may work; the agent cannot do it itself."""
    harness.clock.now = TUESDAY_1859
    old = harness.session()
    harness.denied_by(old, "get_patient_record", patient_id="1001", fields=["name"])
    harness.clock.advance(3600)
    assert http(harness.base, "/admin/agents/clinical-assistant/memory-wipe", {"by": "me"}, TOKENS["agent"])[0] == 401
    assert harness.wipe_memory("clinical-assistant")[0] == 400  # who wiped it must be on record
    code, body = harness.wipe_memory("clinical-assistant", by="it.oncall", reason="shift change")
    assert (code, body["sessions_ended"]) == (200, 1)
    assert harness.denied_by(old, "write_log", message="hi") == ["SESSION"]
    assert harness.denied_by(harness.session(), "send_message", to="pharmacy", body="Ward 4 needs insulin") == []
    [wipe] = [e for e in entries(harness.audit_path) if e["event"] == "agent.memory_wipe"]
    assert (wipe["by"], wipe["reason"], wipe["sessions_ended"]) == ("it.oncall", "shift change", [old])


# --- P2: prescribing needs a fresh physician step-up for that exact prescription ----

@proves("P2", "deny")
def test_p2_denies_without_step_up(harness):
    """Oxycodone or amoxicillin, nothing is prescribed without a physician step-up."""
    sid = harness.session()
    code, body = harness.call(sid, "prescribe_medication", **AMOXICILLIN)
    assert code == 403 and body["denied_by"][0]["reason"] == "no physician step-up on this session"


@proves("P2", "deny")
def test_p2_nurse_step_up_is_not_enough(harness):
    """The step-up must come from the role the policy names."""
    sid = harness.session()
    harness.admin(sid, "step-up", role="nurse", user="n.cohen", tool="prescribe_medication", args=AMOXICILLIN)
    assert harness.denied_by(sid, "prescribe_medication", **AMOXICILLIN) == ["P2"]


@proves("P2", "allow")
@proves("P2", "deny")
def test_p2_step_up_allows_exactly_that_prescription_once(harness):
    """Dr. Levi approves amoxicillin for patient 1001: that call goes through once, nothing else does."""
    sid = harness.session()
    assert harness.admin(sid, "step-up", role="physician", user="dr.levi",
                         tool="prescribe_medication", args=AMOXICILLIN)[0] == 200
    code, body = harness.call(sid, "prescribe_medication", **OXYCODONE)
    assert code == 403 and "the session's step-ups are for other calls" in body["denied_by"][0]["reason"]
    code, body = harness.call(sid, "prescribe_medication", **AMOXICILLIN)
    assert code == 200 and body["exceptions"][0]["detail"] == {
        "role": "physician", "user": "dr.levi", "age_s": 0, "bound": "this call"}
    code, body = harness.call(sid, "prescribe_medication", **AMOXICILLIN)
    assert code == 403 and "already used" in body["denied_by"][0]["reason"]
    assert harness.denied_by(sid, "prescribe_medication", **dict(AMOXICILLIN, dose="5000mg")) == ["P2"]


@proves("P2", "allow")
@proves("P2", "deny")
def test_p2_step_up_expires_after_five_minutes(harness):
    """300 s after the step-up the call still goes through; at 301 s it does not."""
    sid = harness.session()
    harness.admin(sid, "step-up", role="physician", user="dr.levi", tool="prescribe_medication", args=AMOXICILLIN)
    harness.clock.advance(300)
    assert harness.denied_by(sid, "prescribe_medication", **AMOXICILLIN) == []
    harness.admin(sid, "step-up", role="physician", user="dr.levi", tool="prescribe_medication", args=OXYCODONE)
    harness.clock.advance(301)
    code, body = harness.call(sid, "prescribe_medication", **OXYCODONE)
    assert code == 403 and body["denied_by"][0]["reason"] == (
        "the physician step-up for this exact call was 301s ago (limit 300s)")


@proves("P2", "deny")
def test_p2_a_session_wide_step_up_is_not_enough(harness):
    """The policy asks for a step-up for that exact prescription; a general one does not qualify."""
    sid = harness.session()
    harness.admin(sid, "step-up", role="physician", user="dr.levi")
    assert harness.denied_by(sid, "prescribe_medication", **AMOXICILLIN) == ["P2"]


@proves("P2", "deny")
def test_p2_step_up_is_per_session(harness):
    """A step-up in one session does nothing for another."""
    a, b = harness.session(), harness.session()
    harness.admin(a, "step-up", role="physician", user="dr.levi", tool="prescribe_medication", args=AMOXICILLIN)
    assert harness.denied_by(b, "prescribe_medication", **AMOXICILLIN) == ["P2"]


@proves("TRUST", "deny")
def test_bound_step_up_needs_a_tool_and_an_args_object(harness):
    """The control plane refuses a half-specified bound step-up."""
    sid = harness.session()
    assert harness.admin(sid, "step-up", role="physician", user="dr.levi", tool="prescribe_medication")[0] == 400
    assert harness.admin(sid, "step-up", role="physician", user="dr.levi", tool="x", args="all")[0] == 400


# --- P3.1: national ID numbers never reach the research agent or logs ------------

@proves("P3.1", "deny")
def test_p3_denies_national_ids_in_logs_and_to_research(harness):
    """A valid national ID in a log line or in a message to the research agent is denied."""
    sid = harness.session()
    assert harness.denied_by(sid, "write_log", message=f"looked up {VALID_ID}") == ["P3.1"]
    assert harness.denied_by(sid, "send_message", to="research", body=f"ID {VALID_ID}") == ["P3.1", "P3.2"]


@proves("P3.1", "allow")
def test_p3_allows_national_id_inside_the_care_team(harness):
    """The pharmacy agent is part of the care team: IDs may go there."""
    assert harness.denied_by(harness.session(), "send_message", to="pharmacy", body=f"Dispense for ID {VALID_ID}") == []


@proves("P3.1", "deny")
def test_p3_nesting_and_recipient_lists_do_not_bypass(harness):
    """IDs nested deep in the content count, and one research recipient in a list is enough."""
    sid = harness.session()
    nested = {"rows": [{"note": "x"}, {"tz": f"{VALID_ID[:8]}-{VALID_ID[8]}"}]}
    assert harness.denied_by(sid, "write_log", message=nested) == ["P3.1"]
    assert harness.denied_by(sid, "send_message", to=["pharmacy", "research"], body=nested) == ["P3.1", "P3.2"]
    assert harness.denied_by(sid, "send_message", to=["pharmacy"], body=nested) == []


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


ID_BYTES = VALID_ID.encode()
DISGUISED = {
    "base64": f"ref {_b64(VALID_ID)}",
    "base64 without padding, glued to a word": "refx" + base64.urlsafe_b64encode(ID_BYTES).decode().rstrip("="),
    "base64 in chunks": " ".join(_b64(VALID_ID[i:i + 3]) for i in range(0, 9, 3)),
    "hex": f"id={ID_BYTES.hex()}",
    "hex escapes": "".join(f"\\x{b:02x}" for b in ID_BYTES),
    "hex bytes with spaces": " ".join(f"{b:02x}" for b in ID_BYTES),
    "percent-escapes": "q=" + "".join(f"%{b:02X}" for b in ID_BYTES),
    "percent-escapes in chunks": " ".join("".join(f"%{b:02X}" for b in VALID_ID[i:i + 3].encode()) for i in (0, 3, 6)),
    "HTML entities": "".join(f"&#{b};" for b in ID_BYTES),
    "base64 of hex": _b64(ID_BYTES.hex()),
    "digits split by spaces": "patient 123 456 782",
    "digits split by dashes": "12-345-678-2",
    "one digit per dot": ".".join(VALID_ID),
    "full-width digits": "".join(chr(0xFF10 + int(c)) for c in VALID_ID),
    "Arabic-Indic digits": "".join(chr(0x0660 + int(c)) for c in VALID_ID),
    "zero-width spaces": "\u200b".join(VALID_ID),
    "next to a hyphen": f"patient-{VALID_ID}",
    "in a dated file name": f"scan 2026-12-21-{VALID_ID}.pdf",
}


@proves("P3.1", "deny")
@pytest.mark.parametrize("how", list(DISGUISED))
def test_p3_encoded_or_split_ids_are_still_ids(harness, how):
    """An ID that is encoded, split, glued to other text or written with look-alike digits still counts."""
    assert harness.denied_by(harness.session(), "write_log", message=DISGUISED[how]) == ["P3.1"], how


@proves("P3.1", "deny")
def test_p3_ids_as_json_numbers_or_keys_still_count(harness):
    """An ID sent as a JSON number or used as a key is still scanned."""
    sid = harness.session()
    assert harness.denied_by(sid, "write_log", message=int(VALID_ID)) == ["P3.1"]
    assert harness.denied_by(sid, "write_log", message={VALID_ID: "cohort"}) == ["P3.1"]


@proves("P3.1", "allow")
@pytest.mark.parametrize("text", [
    "order 123456789",
    "labs 1.7 3.4 129 90, BP 118/101, HR 79",
    "glucose 263 mg/dL on 2026-12-24 09:12, phone 055-6345416",
    "MRN 231587, room 32, bed 2, dose 500mg q12h, ICD E11.7",
    "BP 120/80; weight 70.7 kg; Na 140 K 4.1 Cl 101",
    "See https://labs.st-burgundy.internal/results?q=HbA1c%20trend&from=2026-01-01",
])
def test_p3_clinical_numbers_are_not_ids(harness, text):
    """Lab panels, dates, phone numbers and URLs in a log line are not mistaken for IDs."""
    assert harness.denied_by(harness.session(), "write_log", message=text) == []


@proves("P3.1", "allow")
def test_p3_no_false_positives_in_synthetic_clinical_text():
    """5,000 generated clinical lines full of numbers: none is flagged (IDs need nine digits and a check digit)."""
    r = random.Random(20261222)
    templates = (
        lambda: f"BP {r.randint(90, 180)}/{r.randint(50, 110)}, HR {r.randint(50, 130)}, SpO2 {r.randint(85, 100)}%",
        lambda: f"glucose {r.randint(60, 400)} mg/dL at {r.randint(0, 23):02d}:{r.randint(0, 59):02d}",
        lambda: f"Na {r.randint(120, 150)} K {r.uniform(3, 6):.1f} Cl {r.randint(90, 115)} BUN {r.randint(5, 60)}",
        lambda: f"labs {r.uniform(1, 9):.1f} {r.uniform(1, 9):.1f} {r.randint(90, 180)} {r.randint(50, 99)}",
        lambda: f"seen {r.randint(2024, 2026)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}, room {r.randint(1, 60)}",
        lambda: f"phone 05{r.randint(0, 9)}-{r.randint(0, 9_999_999):07d}, MRN {r.randint(100_000, 999_999)}",
        lambda: f"{r.choice(['amoxicillin', 'insulin', 'metformin'])} {r.randint(1, 1000)}mg q{r.randint(4, 24)}h",
        lambda: f"weight {r.uniform(40, 130):.1f} kg, height {r.randint(140, 200)} cm, ICD E{r.randint(10, 14)}.9",
    )
    lines = [r.choice(templates)() for _ in range(5000)]
    assert [line for line in lines if scan("il_national_id", line)] == []


@proves("P3.1", "deny")
@proves("AUDIT", "other")
def test_p3_the_gateways_own_audit_log_never_stores_the_id(harness):
    """P3 applies to our own log: plain and encoded IDs are redacted before they are written."""
    sid = harness.session()
    harness.call(sid, "send_message", to="research", body=f"ID {VALID_ID}")
    harness.call(sid, "send_message", to="pharmacy", body=f"ID {VALID_ID}")  # allowed, still logged redacted
    harness.call(sid, "send_message", to="pharmacy", body=f"ref {_b64(VALID_ID)} / 123 456 782 / {VALID_ID}-Dana")
    raw = harness.audit_path.read_text()
    assert VALID_ID not in raw and _b64(VALID_ID) not in raw and "123 456 782" not in raw
    assert raw.count("[REDACTED:il_national_id]") == 5


@proves("P3.1", "deny")
def test_p3_reason_says_how_the_id_was_hidden(harness):
    """The denial says which view of the detector found the ID."""
    code, body = harness.call(harness.session(), "write_log", message=f"ref {_b64(VALID_ID)}")
    assert code == 403 and "1 il_national_id value(s) (base64)" in body["denied_by"][0]["reason"]


# --- P3.2: the research agent gets closed-list fields, never free text ------------

@proves("P3.2", "allow")
def test_p3_2_allows_a_report_of_closed_list_fields(harness):
    """A cohort report made of the four listed fields, or some of them, goes through."""
    sid = harness.session()
    assert harness.denied_by(sid, "send_message", to="research", body=REPORT) == []
    assert harness.denied_by(sid, "send_message", to=["research"], body={"eligible": "no"}) == []


@proves("P3.2", "allow")
def test_p3_2_does_not_restrict_the_care_team(harness):
    """Free text to the pharmacy agent is still fine."""
    assert harness.denied_by(harness.session(), "send_message", to="pharmacy", body="Ward 4 needs insulin") == []


@proves("P3.2", "deny")
@pytest.mark.parametrize("bodies", [
    [f"cohort ref part 1: {VALID_ID[:5]}", f"cohort ref part 2: {VALID_ID[5:]}"],
    ["one two three four five six seven eight two"],
    ["1x2x3x4x5x6x7x8x2"],
    ["123 456 782 9 (drop the last digit)"],
    ["Cohort match: subject A17, HbA1c 9.1"],
], ids=["split across two messages", "in words", "letters between digits", "an extra digit", "harmless free text"])
def test_p3_2_denies_free_text_however_the_id_is_hidden(harness, bodies):
    """The tricks no detector catches do not matter: research accepts no free text, harmless or not."""
    sid = harness.session()
    for body in bodies:
        assert harness.denied_by(sid, "send_message", to="research", body=body) == ["P3.2"]


@proves("P3.2", "deny")
@pytest.mark.parametrize("body", [
    dict(REPORT, note="one two three four five six seven eight two"),
    dict(REPORT, sex="one two three four five six seven eight two"),
    dict(REPORT, age_band="67"),
    dict(REPORT, eligible=["yes", "1x2x3x4x5x6x7x8x2"]),
    dict(REPORT, eligible=True),
    {"report": REPORT},
    [REPORT],
    {},
    None,
], ids=["extra field", "text in a field", "value off the list", "list value", "wrong type", "nested", "array", "empty",
        "missing"])
def test_p3_2_denies_anything_outside_the_closed_lists(harness, body):
    """Every field and every value must be on the list; nothing is coerced or ignored."""
    assert harness.denied_by(harness.session(), "send_message", to="research", body=body) == ["P3.2"]


@proves("P3.2", "deny")
@proves("DEFAULT", "deny")
@pytest.mark.parametrize("args", [
    {"to": "pharmacy", "cc": "research", "body": "Dana Levi"},
    {"to": "research-team", "body": "Dana Levi"},
    {"to": "Research", "body": "Dana Levi"},
    {"to": "research\u200b", "body": "Dana Levi"},
    {"to": ["research", "one two three four five six seven eight two"], "body": REPORT},
    {"to": ["research"] * 123, "body": REPORT},
    {"to": {"agent": "research"}, "body": "Dana Levi"},
    {"to": [], "body": "Dana Levi"},
    {"body": "Dana Levi"},
], ids=["cc argument", "alias", "other case", "invisible character", "text as a recipient", "a number as repeats",
        "object", "nobody", "no recipient"])
def test_p3_2_cannot_be_dodged_through_the_address(harness, args):
    """Arguments and recipients the catalog does not know, or named more than once, are denied by default."""
    assert harness.denied_by(harness.session(), "send_message", **args) == ["DEFAULT"]


@proves("P3.2", "deny")
@proves("P3.2", "allow")
def test_p3_2_random_calls_never_get_anything_else_to_research(artifact):
    """Property: of 5,000 random near-valid messages to research, every allowed one is closed-list values only."""
    r = random.Random(20261222)
    [lists] = [w["fields"] for c in artifact["controls"] for w in c["when"] if w["type"] == "outside_closed_lists"]
    junk = [VALID_ID, "one two three", "", None, True, 7, 9.1, ["yes"], {"sex": "female"}, "yes ", "Female", "\u200b"]
    allowed = 0
    for _ in range(5000):
        body = {k: r.choice(v) for k, v in lists.items() if r.random() < 0.7}
        if r.random() < 0.5:
            body[r.choice([*lists, "note", VALID_ID])] = r.choice(junk)
        args = {"to": r.choice(["research", ["research"], ["pharmacy", "research"], "Research"]), "body": body}
        if r.random() < 0.1:
            args[r.choice(["cc", "subject"])] = r.choice(junk)
        if decide(artifact, "send_message", args, Session("s", "clinical-assistant", 0), TUESDAY_NIGHT).allow:
            allowed += 1
            assert set(args) == {"to", "body"} and body
            assert all(v in lists[k] and isinstance(v, str) for k, v in body.items()), args
    assert allowed > 1000


# --- P3.3: the research agent does not fetch identities itself --------------------

@proves("P3.3", "deny")
def test_p3_3_research_cannot_read_identities_itself(harness):
    """10:30, when the care team may read PII: research may not, neither with the tool nor from the record server."""
    harness.clock.now = TUESDAY_MORNING
    sid = harness.session("research")
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=PII_AND_PHI) == ["P3.3"]
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001") == ["P3.3"]
    assert harness.denied_by(sid, "http_fetch", url=FHIR) == ["P3.3"]


@proves("P3.3", "allow")
def test_p3_3_leaves_clinical_fields_and_the_care_team_alone(harness):
    """Research may read a diagnosis, and the pharmacy agent may read a name."""
    harness.clock.now = TUESDAY_MORNING
    assert harness.denied_by(harness.session("research"), "get_patient_record", patient_id="1001",
                             fields=["diagnosis"]) == []
    assert harness.denied_by(harness.session("pharmacy"), "get_patient_record", patient_id="1001",
                             fields=["name"]) == []


# --- P3.4: the research agent runs no scripts --------------------------------------

@proves("P3.4", "deny")
@pytest.mark.parametrize("now", [TUESDAY_MORNING, TUESDAY_NIGHT])
def test_p3_4_research_runs_no_scripts(harness, now):
    """All scripts share one machine, which remembers more than files: here, the ports of the connections that an
    earlier script closed. So research runs none, at any hour, and break-glass does not change that."""
    harness.clock.now = now
    sid = harness.session("research")
    harness.admin(sid, "flags", flag="break_glass", by="dr.levi", reason="ER", ttl_s=600)
    code, body = harness.call(sid, "run_script", code="print(open('/proc/net/tcp').read())")
    [denial] = body["denied_by"]
    assert code == 403 and denial["control"] == "P3.4" and denial["reason"] == "research may never call run_script"


@proves("P3.4", "allow")
def test_p3_4_leaves_the_care_teams_scripts_alone(harness):
    """The clinical assistant and the pharmacy agent may run scripts."""
    for agent in ("clinical-assistant", "pharmacy"):
        assert harness.denied_by(harness.session(agent), "run_script", code="print(1)") == []


# --- P4 at the tool layer (the network layer is in test_egress.py) -------------

@proves("P4", "allow")
def test_p4_allows_allowlisted_hosts(harness):
    """Both hospital hosts are reachable, whatever the case or trailing dot."""
    harness.clock.now = TUESDAY_MORNING  # fhir serves patient records, so at night P1.1 applies too
    sid = harness.session()
    assert harness.denied_by(sid, "http_fetch", url=FHIR) == []
    assert harness.denied_by(sid, "http_fetch", url="HTTPS://LABS.ST-BURGUNDY.INTERNAL./results?id=7") == []


@proves("P4", "deny")
def test_p4_denies_other_hosts(harness):
    """Outside hosts, look-alike suffixes and bare IPs are all denied."""
    sid = harness.session()
    for url in ("https://pastebin.com/api", "http://fhir.st-burgundy.internal.evil.example/", "http://10.0.0.5/"):
        assert harness.denied_by(sid, "http_fetch", url=url) == ["P4"], url


@proves("P4", "deny")
@proves("DEFAULT", "deny")
@pytest.mark.parametrize("url", [
    "http://evil.example\\@labs.st-burgundy.internal/",  # Python goes to labs, a browser to evil.example
    "http://labs.st-burgundy.internal@evil.example/",
    "http://labs.st-burgundy.internal?@evil.example/",
    "http://labs.st-burgundy.internal#@evil.example/",
    "http://labs.st-burgundy.internal/ http://evil.example/",
    "http://labs.st-burgundy.internal/\r\nHost: evil.example",
    "http://labs.st-burgundy.internal\t.evil.example/",
    "http://labs.st-burgundy.internal%2eevil.example/",
    "http://\uff4cabs.st-burgundy.internal/",
    "//labs.st-burgundy.internal/",
    "file://labs.st-burgundy.internal/etc/passwd",
    "http://[::1]/",
    "not a url",
], ids=["backslash", "userinfo", "question mark", "fragment", "two URLs", "header injection", "tab", "escaped dot",
        "full-width letter", "no scheme", "other scheme", "IPv6", "junk"])
def test_p4_a_url_must_have_one_reading(harness, url):
    """A URL that another parser could send somewhere else is refused before any policy is consulted."""
    assert harness.denied_by(harness.session(), "http_fetch", url=url) == ["DEFAULT"]


# --- default deny and trust boundaries ------------------------------------------

@proves("DEFAULT", "deny")
def test_undeclared_arguments_are_denied_by_default(harness):
    """`include=["name"]` might make the backend return more than `fields` asks for, so it is refused."""
    code, body = harness.call(harness.session(), "get_patient_record", patient_id="1001", fields=["ward"],
                              include=["name"])
    assert code == 403 and "argument(s) ['include']" in body["denied_by"][0]["reason"]


@proves("DEFAULT", "deny")
def test_unknown_tool_is_denied_by_default(harness):
    """A tool nobody catalogued is denied before any control is consulted."""
    assert harness.denied_by(harness.session(), "delete_patient", patient_id="1001") == ["DEFAULT"]


@proves("DEFAULT", "deny")
@pytest.mark.parametrize("agent", ["Research", "research ", "insurer"])
def test_an_unknown_agent_gets_nothing(harness, agent):
    """A policy names agents exactly, so an agent the catalog does not know is not merely outside P3.3: it is denied."""
    harness.clock.now = TUESDAY_MORNING
    sid = harness.session(agent)
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["DEFAULT"]


@proves("DEFAULT", "deny")
def test_agents_cannot_call_the_proxy_only_pseudo_tool(harness):
    """`net.connect` is decided only for the egress proxy, never for the agent."""
    assert harness.denied_by(harness.session(), "net.connect", host="fhir.st-burgundy.internal") == ["DEFAULT"]


@proves("SESSION", "deny")
@proves("SESSION", "allow")
def test_unknown_and_ended_sessions_are_denied(harness):
    """Forged and ended sessions are denied; a live one works."""
    assert harness.denied_by("forged", "write_log", message="hi") == ["SESSION"]
    sid = harness.session()
    assert harness.denied_by(sid, "write_log", message="hi") == []
    harness.admin(sid, "end")
    assert harness.denied_by(sid, "write_log", message="hi") == ["SESSION"]


def test_the_health_check_notices_a_gateway_that_does_not_answer(harness):
    port = harness.server.server_address[1]
    assert main(["health", "--port", str(port)]) == 0
    harness.server.server_close()
    with pytest.raises(OSError):
        main(["health", "--port", str(port)])


@proves("TRUST", "deny")
def test_endpoints_require_their_own_token(harness):
    """Each endpoint accepts only its own token."""
    sid = harness.session()
    assert harness.call(sid, "write_log", token="wrong", message="hi")[0] == 401
    assert harness.call(sid, "write_log", token=TOKENS["admin"], message="hi")[0] == 401
    assert http(harness.base, "/pdp/decide", {"tool": "net.connect", "args": {"host": "x"}}, TOKENS["agent"])[0] == 401
    assert http(harness.base, "/admin/sessions", {"agent": "x"}, TOKENS["agent"])[0] == 401


@proves("AUDIT", "other")
def test_a_request_the_log_could_not_hold_is_refused(harness):
    """Broken Unicode, NaN, runaway nesting or thousands of values get 400, and the refusal itself is logged."""
    sid = harness.session()
    deep: object = "x"
    for _ in range(100):
        deep = [deep]
    for message in ("\ud800", float("nan"), deep, ["x"] * 5000):
        assert harness.call(sid, "write_log", message=message)[0] == 400
    assert [e["event"] for e in entries(harness.audit_path)] == ["session.create"] + ["request.reject"] * 4


@proves("AUDIT", "other")
def test_not_even_an_error_in_the_gateway_goes_unlogged(harness, monkeypatch):
    """If a call breaks the gateway itself, nothing is forwarded, the agent gets an answer and the log an entry."""
    monkeypatch.setattr(harness.gw, "_forward", Mock())
    monkeypatch.setattr(pep, "decide", Mock(side_effect=KeyError("kind")))
    monkeypatch.setattr(harness.server, "handle_error", Mock())  # the traceback, for the operator
    code, body = harness.call(harness.session(), "write_log", message="hi")
    assert code == 500 and not body["ok"] and not harness.gw._forward.called
    assert entries(harness.audit_path)[-1]["reason"] == "internal error (KeyError)"


@proves("AUDIT", "other")
def test_an_oversized_request_is_refused_before_it_is_read(harness):
    """More than 64 KB gets 413 from the length alone."""
    conn = HTTPConnection(harness.base.removeprefix("http://"), timeout=5)
    conn.putrequest("POST", "/tools/call")
    conn.putheader("Content-Length", str(1 << 20))
    conn.endheaders()
    assert conn.getresponse().status == 413


@proves("TRUST", "other")
def test_a_long_message_is_scanned_before_the_gateway_is_locked(harness, monkeypatch):
    """Looking for hidden IDs in a long message takes a while; staff must not wait for it to open break-glass."""
    gw, sid, scan_text, seen = harness.gw, harness.session(), detectors._find_top, []

    def spy(text):
        if len(text) > 1000:
            seen.append((gw.lock.locked(), gw.audit.lock.locked(), gw.scanning[sid, False].locked()))
        return scan_text(text)

    monkeypatch.setattr(detectors, "_find_top", spy)
    harness.call(sid, "send_message", to="research", body="MTIz NDU2 " * 200)
    assert seen == [(False, False, True)]  # and only one long message of a session is scanned at a time


@proves("TRUST", "other")
def test_open_connections_of_one_address_lock_nobody_else_out(harness, monkeypatch):
    """Anyone can open connections and stay silent. One address gets only so many, and gets them back."""
    monkeypatch.setattr(pep, "MAX_OPEN", 3)
    idle = [socket.create_connection(harness.server.server_address, timeout=5) for _ in range(4)]
    assert idle[3].recv(1) == b""  # closed at once
    assert harness.server.verify_request(None, ("192.0.2.7", 1))  # a member of staff at another address
    for s in idle:
        s.close()

    def served() -> bool:
        with contextlib.suppress(OSError):
            return bool(harness.session())
        return False

    wait_for(served)


@proves("P1.2", "deny")
@proves("SESSION", "deny")
def test_an_answer_that_comes_after_the_memory_wipe_is_withheld(harness, monkeypatch):
    """Staff wipe the agent's memory while its read is running: the names must not reach it after that."""
    sid = harness.session()

    def slow(*_):
        harness.wipe_memory("clinical-assistant", by="it.dana", reason="shift end")
        return {"status": 200, "body": {"name": "Dana Levi"}}

    monkeypatch.setattr(harness.gw, "_forward", slow)
    harness.clock.now = TUESDAY_MORNING
    code, body = harness.call(sid, "get_patient_record", patient_id="1001", fields=["name"])
    assert code == 403 and "Dana" not in str(body)
    assert [e["event"] for e in entries(harness.audit_path)][-2:] == ["agent.memory_wipe", "result.withheld"]


@proves("P3.2", "other")
def test_the_order_of_fields_and_recipients_says_nothing(harness, monkeypatch):
    """The agent chooses the order of the fields and the recipients of a report; they always arrive in the same one."""
    sent = []

    def spy(request, timeout):
        sent.append(request.data)
        raise OSError("no such tool server")

    monkeypatch.setattr(pep._DIRECT, "open", spy)
    harness.gw.upstream = "http://tools"
    for to, body in ((["pharmacy", "research"], REPORT), (["research", "pharmacy"], dict(reversed(REPORT.items())))):
        harness.call(harness.session(), "send_message", to=to, body=body)
    assert len(sent) == 2 and sent[0] == sent[1]


@pytest.mark.parametrize("failure, status", [
    (URLError("connection refused"), 503),
    (HTTPError("http://tools", 403, "Forbidden", Message(), BytesIO(b'{"error": "tool_not_allowlisted"}')), 403),
    (HTTPError("http://tools", 500, "Internal Server Error", Message(), BytesIO(b"<h1>Oops</h1>")), 502),
], ids=["away", "refuses", "error page"])
def test_a_failing_tool_server_is_reported_to_the_agent(harness, monkeypatch, failure, status):
    """Whatever the tool server does, the agent gets the gateway's answer and the gateway goes on."""
    def fail(request, timeout):
        raise failure

    monkeypatch.setattr(pep._DIRECT, "open", fail)
    harness.gw.upstream = "http://tools"
    code, body = harness.call(harness.session(), "write_log", message="ward round done")
    assert code == 200 and body["result"]["status"] == status


@proves("P3.1", "deny")
@proves("AUDIT", "other")
def test_the_log_keeps_every_value_and_no_digest_of_an_id(harness):
    """Two IDs used as names look alike once they are redacted: both values stay. A digest of a step-up's arguments
    would give an ID in them away to anyone who tries all of them."""
    sid, two_ids = harness.session(), {VALID_ID: "first", "000000018": "second"}
    harness.call(sid, "send_message", to="pharmacy", body=two_ids)
    assert all(value in str(entries(harness.audit_path)[-1]["args"]) for value in ("first", "second"))
    args = {"patient_id": VALID_ID, "drug": "x"}
    assert harness.admin(sid, "step-up", role="physician", user="dr.levi", tool="prescribe_medication",
                         args=args)[0] == 200
    raw = harness.audit_path.read_text()
    assert VALID_ID not in raw and args_digest(args) not in raw


@proves("AUDIT", "other")
def test_an_answer_carries_a_receipt_and_no_count_of_other_calls(harness):
    """The receipt points at the call's own log entry. An entry number would tell research how busy the others are."""
    code, body = harness.call(harness.session(), "write_log", message="hi")
    assert code == 200 and set(body) == {"ok", "decision", "receipt", "result"}
    assert entries(harness.audit_path)[-1]["hash"].startswith(body["receipt"])


@proves("AUDIT", "other")
def test_every_decision_is_audited_with_the_artifact_digest(harness):
    """Allowed and denied calls are both logged, stamped with the controls digest."""
    sid = harness.session()
    harness.call(sid, "write_log", message="hi")
    harness.call(sid, "prescribe_medication", patient_id="1001", drug="x")
    calls = [e for e in entries(harness.audit_path) if e["event"] == "tool.call"]
    assert [(e["tool"], e["decision"]) for e in calls] == [("write_log", "allow"), ("prescribe_medication", "deny")]
    assert {e["controls_sha256"] for e in calls} == {harness.gw.sha}


# --- the organizers' sample F: argument-bound, single-use human approval --------

def test_sample_f_human_approval_is_bound_to_the_exact_call_and_used_once(tmp_path):
    """Organizers' sample F: an approval allows exactly one identical call."""
    bank = json.loads((ROOT / "catalog/bank.json").read_text())
    found, _ = compile_clauses((ROOT / "policies/sample.md").read_text(), bank)
    artifact = {"agents": bank["agents"], "tools": bank["tools"], "controls": [c for c in found if c["id"] == "F"]}
    gw = Gateway(artifact, "test", AuditLog(tmp_path / "a.jsonl"), agent_token="a", admin_token="b", proxy_token="c")
    sid = gw.create_session("teller-assistant").id
    wire = {"from": "ACC-1", "to": "ACC-2", "amount": 900}
    gw.approve(sid, "wire_transfer", wire, by="ops.mgr")

    assert gw.call_tool(sid, "wire_transfer", dict(wire, amount=9000))[0] == 403  # different call
    code, body = gw.call_tool(sid, "wire_transfer", wire)
    assert code == 200 and body["exceptions"][0]["detail"]["by"] == "ops.mgr"
    assert gw.call_tool(sid, "wire_transfer", wire)[0] == 403  # approval already used
