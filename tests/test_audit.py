"""The audit trail is tamper-evident and readable as clause -> control -> decision."""
from __future__ import annotations

import io
import json
import resource

import pytest
from conftest import TUESDAY_MORNING, TUESDAY_NIGHT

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
    # the next three still parse to the same entry, so its hash fits: only the exact bytes give them away
    (lambda ls: [ls[0], ls[1].replace('"decision"', '"decision": "allow", "decision"'), *ls[2:]], "edited entry"),
    (lambda ls: [ls[0], ls[1].replace('"deny"', '"\\u0064eny"'), *ls[2:]], "edited entry"),
    (lambda ls: [ls[0], ls[1] + " ", *ls[2:]], "edited entry"),
], ids=["dropped", "reordered", "edited", "second value for a key", "another spelling", "extra space"])
def test_tampering_is_detected(harness, tamper, error):
    """Dropping, reordering or editing an entry breaks verification, and the PEP refuses to extend it."""
    lines = tamper(_fill(harness))
    harness.audit_path.write_text("\n".join(lines) + "\n")
    ok, _, _, message = verify(harness.audit_path)
    assert not ok and error in message
    with pytest.raises(RuntimeError):
        AuditLog(harness.audit_path)  # the gateway refuses to extend a broken chain


@proves("AUDIT", "other")
@pytest.mark.parametrize("line", ["pep-1  | audit receipt {}\n", "\x1b[37maudit receipt\x1b[0m\x1b[37m {}\x1b[0m\n"],
                         ids=["Docker Compose", "podman-compose, which adds colours"])
def test_a_shortened_log_fails_against_its_receipts(harness, monkeypatch, capsys, line):
    """A log cut off at the end is still a valid chain; the receipts the gateway printed say what is missing."""
    printed: list[str] = []
    harness.gw.audit.receipt = lambda head: printed.append(line.format(head))
    lines = _fill(harness)

    def check() -> tuple[int, str]:
        monkeypatch.setattr("sys.stdin", io.StringIO("".join(printed)))
        return main(["audit", "verify", str(harness.audit_path), "--receipts"]), capsys.readouterr().out

    code, out = check()
    assert code == 0 and "OK: 4 entries verified, 4 receipts checked" in out
    harness.audit_path.write_text("\n".join(lines[:-1]) + "\n")
    assert verify(harness.audit_path)[0]  # the chain alone cannot tell
    code, out = check()
    assert code == 2 and "BROKEN" in out and "1 of the 4 entries the gateway wrote are gone" in out


@proves("AUDIT", "other")
def test_a_log_that_is_gone_is_not_an_empty_log(harness, capsys):
    """The gateway makes the log when it starts. Nothing happened yet is fine; no log at all is not."""
    show = ["audit", "show", str(harness.audit_path)]
    assert main(show) == 0 and "chain: OK (0 entries)" in capsys.readouterr().out
    harness.audit_path.unlink()
    assert main(show) == 2 and "is gone" in capsys.readouterr().out


@proves("AUDIT", "other")
def test_an_entry_is_written_whole_or_nothing_happens(harness):
    """On a full disk break-glass does not open, and no half entry breaks the chain once there is space again."""
    sid = harness.session()
    limits = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (harness.audit_path.stat().st_size + 40, limits[1]))
    try:
        with pytest.raises(OSError):
            harness.gw.set_flag(sid, "break_glass", "dr.levi", "ER", 600)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, limits)
    assert verify(harness.audit_path)[:2] == (True, 1)
    harness.clock.now = TUESDAY_NIGHT
    assert harness.denied_by(sid, "get_patient_record", patient_id="1001", fields=["name"]) == ["P1.1"]
    assert verify(harness.audit_path)[:2] == (True, 2)


@proves("AUDIT", "other")
def test_a_restarted_gateway_vouches_for_the_earlier_entries(harness):
    """Its first receipt is for the last entry it found, so a new container's output covers the whole log."""
    _fill(harness)
    receipts: list[str] = []
    AuditLog(harness.audit_path, receipt=receipts.append)
    assert receipts == [verify(harness.audit_path)[2][:16]]


@proves("AUDIT", "other")
def test_no_text_can_break_the_log(harness):
    """Characters that some readers take for a line end stay inside their entry, and the gateway can start again."""
    sid = harness.session()
    assert harness.denied_by(sid, "write_log", message="1\u20282\u20293\x854\x1c5\x0b6\r\n7") == []
    assert verify(harness.audit_path)[:2] == (True, 2)
    AuditLog(harness.audit_path)


@proves("AUDIT", "other")
def test_show_escapes_the_names_an_agent_chose(harness, capsys):
    """A tool name with a line break and terminal codes cannot draw a line of its own into the report."""
    forged = "x\n#9   2026-12-22 08:00:00Z  ALLOW prescribe_medication\x1b[1A"
    assert harness.denied_by(harness.session(), forged) == ["DEFAULT"]
    assert main(["audit", "show", str(harness.audit_path)]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and [line[:2] for line in out.splitlines() if line.startswith("#")] == ["#1", "#2"]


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
