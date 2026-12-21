"""The audit trail is tamper-evident and readable as clause -> control -> decision."""
from __future__ import annotations

import json

import pytest
from conftest import TUESDAY_MORNING

from policyc.__main__ import main
from policyc.audit import AuditLog, verify

proves = pytest.mark.proves
RX = {"patient_id": "1001", "drug": "x"}


def _fill(harness) -> list[str]:
    sid = harness.session()
    harness.call(sid, "get_patient_record", patient_id="1001", fields=["name"])
    harness.admin(sid, "step-up", role="physician", user="dr.levi", tool="prescribe_medication", args=RX)
    harness.call(sid, "prescribe_medication", **RX)
    return harness.audit_path.read_text().splitlines()


@proves("AUDIT", "other")
def test_chain_verifies(harness):
    """A fresh log verifies end to end."""
    lines = _fill(harness)
    assert verify(harness.audit_path)[:2] == (True, len(lines))


@proves("AUDIT", "other")
@pytest.mark.parametrize("tamper, error", [
    (lambda ls: ls[:1] + ls[2:], "dropped or reordered"),
    (lambda ls: [ls[1], ls[0], *ls[2:]], "dropped or reordered"),
    (lambda ls: [ls[0], ls[1].replace('"deny"', '"allow"'), *ls[2:]], "edited entry"),
])
def test_tampering_is_detected(harness, tamper, error):
    """Dropping, reordering or editing an entry breaks verification, and the PEP refuses to extend it."""
    lines = tamper(_fill(harness))
    harness.audit_path.write_text("\n".join(lines) + "\n")
    ok, _, _, message = verify(harness.audit_path)
    assert not ok and error in message
    with pytest.raises(RuntimeError):
        AuditLog(harness.audit_path)  # the gateway refuses to extend a broken chain


@proves("AUDIT", "other")
def test_show_traces_a_denial_back_to_the_english_clause(harness, tmp_path, capsys):
    """`audit show` prints each denial with the English clause and line it came from."""
    _fill(harness)
    controls = tmp_path / "controls.json"
    controls.write_text(json.dumps(harness.gw.artifact))
    assert main(["audit", "show", str(harness.audit_path), "--controls", str(controls)]) == 0
    out = capsys.readouterr().out
    assert "DENY  get_patient_record" in out and "denied by P1.1" in out
    assert 'clause (policies/hospital.md:17): "Agents must not read patient fields labeled `PII`' in out
    assert "allowed by exception to P2 via step_up" in out
    assert out.rstrip().endswith("chain: OK (4 entries)")


@proves("AUDIT", "other")
def test_show_names_the_call_that_exposed_each_agent(harness, capsys):
    """A denial by P1.2 can be traced back to the read, or the message, that showed the agent PII."""
    harness.clock.now = TUESDAY_MORNING
    sid = harness.session()
    harness.call(sid, "get_patient_record", patient_id="1001", fields=["name"])
    harness.call(sid, "send_message", to="pharmacy", body="Dana Levi: dispense")
    assert main(["audit", "show", str(harness.audit_path)]) == 0
    _, read, message = capsys.readouterr().out.split("ALLOW ")
    assert "clinical-assistant has now seen PII data" in read and "pharmacy has now seen PII data" in message
