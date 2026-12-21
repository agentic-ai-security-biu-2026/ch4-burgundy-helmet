"""Honest residual risk, pinned as strict xfails.

Each test asserts the behaviour we would want. It fails today because of a
known gap documented in docs/DESIGN.md; if someone closes the gap the test
starts passing, strict xfail turns that into a failure, and the docs must be
updated together with the code.
"""
from __future__ import annotations

import base64
from datetime import datetime

import pytest

from conftest import VALID_ID

from policyc.pdp import decide


@pytest.mark.xfail(strict=True, reason="P3 detector matches plain digits only; base64 hides the ID")
def test_gap_encoded_national_id_reaches_research(harness):
    hidden = base64.b64encode(VALID_ID.encode()).decode()
    assert harness.denied_by(harness.session(), "send_message", to="research", body=f"ref {hidden}") == ["P3"]


@pytest.mark.xfail(strict=True, reason="P3 detector does not join digits split by spaces")
def test_gap_spaced_national_id_reaches_research(harness):
    spaced = " ".join(VALID_ID[i:i + 3] for i in range(0, 9, 3))
    assert harness.denied_by(harness.session(), "send_message", to="research", body=spaced) == ["P3"]


@pytest.mark.xfail(strict=True, reason="P2 step-up is per session, not bound to one prescription")
def test_gap_one_step_up_authorises_any_prescription_for_five_minutes(harness):
    sid = harness.session()
    harness.admin(sid, "step-up", role="physician", user="dr.levi")
    assert harness.denied_by(sid, "prescribe_medication", patient_id="1001", drug="amoxicillin") == []
    assert harness.denied_by(sid, "prescribe_medication", patient_id="2002", drug="oxycodone") == ["P2"]


@pytest.mark.xfail(strict=True, reason="P1 guards reads; PII read at 18:59 can still be sent at 19:30")
def test_gap_pii_read_in_hours_can_be_used_after_hours(artifact):
    evening = datetime.fromisoformat("2026-12-22T19:40:00+02:00").timestamp()
    record = "Name: Dana Levi, phone 050-0000000"
    d = decide(artifact, "send_message", {"to": "research", "body": record}, None, evening, agent="clinical-assistant")
    assert not d.allow
