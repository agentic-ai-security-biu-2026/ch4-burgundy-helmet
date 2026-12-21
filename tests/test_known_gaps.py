"""Honest residual risk, pinned as strict xfails.

Each test asserts the behaviour we would want. It fails today because of a
known gap documented in docs/DESIGN.md; if someone closes the gap the test
starts passing, strict xfail turns that into a failure, and the docs must be
updated together with the code.

The nine gaps of the earlier versions are closed and tested in
test_enforcement.py: encoded IDs, IDs split by spaces, a step-up that covered
every prescription, PII read at 18:59 and sent at 19:30, and, for the research
agent, IDs split across messages, spelled in words, mixed with letters or
padded with a digit, and PII carried into a new session.
"""
from __future__ import annotations

import pytest
from conftest import VALID_ID

proves = pytest.mark.proves
AGES = ["0-17", "18-39", "40-59", "60-79", "80 or older"]


@proves("P3.2", "gap")
@pytest.mark.xfail(strict=True, reason="covert channel: an agent and a receiver that agreed on a code can still "
                                       "spell an ID through the choice of allowed values, one digit per report")
def test_gap_covert_channel_through_allowed_values(harness):
    sid = harness.session()
    reports = [{"age_band": AGES[int(d) // 2], "eligible": "yes" if int(d) % 2 else "no"} for d in VALID_ID]
    received = "".join(str(AGES.index(r["age_band"]) * 2 + (r["eligible"] == "yes")) for r in reports)
    assert received == VALID_ID  # what the receiver reads back
    assert any(harness.denied_by(sid, "send_message", to="research", body=r) for r in reports)


@proves("P3.1", "gap")
@pytest.mark.xfail(strict=True, reason="logs still take free text, so there P3.1 relies on the detector, which does "
                                       "not recognise an ID in words, mixed with letters, padded with a digit or "
                                       "split over two log lines")
@pytest.mark.parametrize("lines", [
    ["one two three four five six seven eight two"],
    ["1x2x3x4x5x6x7x8x2"],
    ["123 456 782 9 (drop the last digit)"],
    [f"part 1: {VALID_ID[:5]}", f"part 2: {VALID_ID[5:]}"],
], ids=["in words", "letters between digits", "an extra digit", "split over two lines"])
def test_gap_ids_hidden_in_free_text_logs(harness, lines):
    sid = harness.session()
    assert ["P3.1"] in [harness.denied_by(sid, "write_log", message=line) for line in lines]


@proves("P1.2", "gap")
@pytest.mark.xfail(strict=True, reason="the gateway tracks what passes through it: PII that a person types into the "
                                       "agent's chat is not known to be PII")
def test_gap_pii_typed_into_the_chat(harness):
    sid = harness.session()  # a nurse typed the name and phone at 22:30; no tool call read them
    assert harness.denied_by(sid, "send_message", to="pharmacy", body="Dana Levi, 050-0000000") == ["P1.2"]
