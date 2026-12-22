"""NL -> IR: the compiled controls must match the intent of each English clause."""
from __future__ import annotations

import copy
import json

import pytest
from conftest import ROOT, compile_repo

from policyc import emit, ir, prove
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
    assert bare(cond(p, "reads_any_field")) == {"label": "PII", "fields": PII_FIELDS,
                                                "hosts": ["fhir.st-burgundy.internal"]}
    assert cond(p, "session_flag")["flag"] == "break_glass"
    assert p["assumptions"] == ["fhir.st-burgundy.internal serve(s) the same records over HTTP; any connection to them "
                                "counts as reading every field"]


@proves("P1.2", "translation")
def test_p1_2_no_outbound_after_hours_once_an_agent_saw_pii(artifact):
    """P1.2: an agent that saw PII in any session cannot send, log, run scripts or use the network after hours."""
    p = controls(artifact)["P1.2"]
    assert p["match"]["tools"] == ["http_fetch", "net.connect", "run_script", "send_message", "write_log"]
    assert p["match"]["from"] == "send messages, write logs, run scripts or connect to the network"
    assert [c["type"] for c in p["when"]] == ["agent_has_seen", "outside_hours"]
    assert bare(cond(p, "agent_has_seen")) == {"label": "PII"}
    assert bare(cond(p, "outside_hours")) == BUSINESS_HOURS
    assert cond(p, "session_flag")["flag"] == "break_glass"
    assert p["source"]["line"] == controls(artifact)["P1.1"]["source"]["line"] + 1


@proves("P2", "translation")
def test_p2_prescribing_needs_a_step_up_for_that_exact_prescription(artifact):
    """P2: a physician step-up bound to the exact prescription, at most 5 minutes old, at every door."""
    p = controls(artifact)["P2"]
    assert p["match"]["tools"] == ["prescribe_medication"] and p["when"] == []
    assert p["match"]["hosts"] == {"fhir.st-burgundy.internal": ["GET", "HEAD"]}
    assert p["assumptions"] == ["fhir.st-burgundy.internal does the same over HTTP; any request to it but GET or HEAD "
                                "counts as this call"]
    assert bare(cond(p, "step_up")) == {"role": "physician", "max_age_s": 300, "scope": "call"}


@proves("P3.1", "translation")
def test_p3_1_national_id_flow(artifact):
    """P3.1: national IDs (any view of the detector) never go to the research agent or to logs."""
    p = controls(artifact)["P3.1"]
    assert p["match"]["tools"] == ["send_message", "write_log"]
    assert cond(p, "sink_in")["sinks"] == ["agent:research", "log"]
    assert cond(p, "content_matches")["detector"] == "il_national_id"
    assert p["unless"] == []


@proves("P3.2", "translation")
def test_p3_2_closed_lists_for_research(artifact):
    """P3.2: messages to research are denied unless they hold only the four named fields, values from the catalog."""
    p = controls(artifact)["P3.2"]
    assert p["match"]["tools"] == ["send_message"] and p["unless"] == []
    assert cond(p, "sink_in")["sinks"] == ["agent:research"]
    fields = cond(p, "outside_closed_lists")["fields"]
    assert fields == {f: HOSPITAL["closed_lists"][f] for f in ("sex", "age_band", "hba1c_band", "eligible")}


@proves("P3.3", "translation")
def test_p3_3_research_never_reads_pii(artifact):
    """P3.3: a deny for the research agent only, at any hour, at every door to the records, with no exception."""
    p = controls(artifact)["P3.3"]
    assert p["match"]["agents"] == ["research"] and p["unless"] == []
    assert p["match"]["tools"] == ["get_patient_record", "http_fetch", "net.connect"]
    assert [c["type"] for c in p["when"]] == ["reads_any_field"]
    assert bare(p["when"][0]) == {"label": "PII", "fields": PII_FIELDS, "hosts": ["fhir.st-burgundy.internal"]}


@proves("P3.4", "translation")
def test_p3_4_research_runs_no_scripts(artifact):
    """P3.4: a deny for the research agent only, for every tool that runs code, with no condition or exception."""
    p = controls(artifact)["P3.4"]
    assert p["match"]["agents"] == ["research"] and p["match"]["tools"] == ["run_script"]
    assert p["when"] == p["unless"] == []


@proves("P4", "translation")
def test_p4_egress_allowlist(artifact):
    """P4: tool calls and proxied connections may only reach the two hospital hosts, and only read there."""
    p = controls(artifact)["P4"]
    assert p["match"]["tools"] == ["http_fetch", "net.connect"] and p["unless"] == []
    assert bare(cond(p, "host_not_in")) == {"hosts": ["fhir.st-burgundy.internal", "labs.st-burgundy.internal"],
                                            "methods": ["GET", "HEAD"]}


@proves("P1.1", "translation")
@proves("P1.2", "translation")
@proves("P2", "translation")
@proves("P3.1", "translation")
@proves("P3.2", "translation")
@proves("P3.3", "translation")
@proves("P3.4", "translation")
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
@proves("P3.1", "translation")
@proves("P3.2", "translation")
@proves("P3.3", "translation")
@proves("P3.4", "translation")
@proves("P4", "translation")
def test_back_translation_reads_like_the_policy(artifact):
    """`policyc explain` renders each control from the IR alone, in words a reviewer can compare."""
    said = {c["id"]: sentence(c) for c in artifact["controls"]}
    assert "outside Sun-Thu 07:00-19:00" in said["P1.1"] and "fhir.st-burgundy.internal" in said["P1.1"]
    assert "the agent has read `PII` data" in said["P1.2"] and "in any session" in said["P1.2"]
    assert "for this exact call" in said["P2"] and "within the last 5 minutes" in said["P2"]
    assert "the `research` agent or a log" in said["P3.1"] and "base64" in said["P3.1"]
    assert "anything but a record of these fields" in said["P3.2"] and "`eligible`: yes, no" in said["P3.2"]
    assert "for the `research` agent when the call reads `PII` data" in said["P3.3"]
    assert said["P3.4"] == "Deny `run_script` for the `research` agent."
    assert "anything but a GET or HEAD to fhir.st-burgundy.internal or labs.st-burgundy.internal" in said["P4"]


def test_committed_build_matches_the_policies():
    """build/controls.json in git is what the compiler produces, and the digest we quote is the file's sha256."""
    assert ir.sha256((ROOT / "build/controls.json").read_bytes()) == ir.digest(compile_repo())


@proves("P1.1", "translation")
@proves("P1.2", "translation")
@proves("P2", "translation")
@proves("P3.1", "translation")
@proves("P3.2", "translation")
@proves("P3.3", "translation")
@proves("P3.4", "translation")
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
    (("messages to the `research` agent or in logs", "messages to the `pharmacy` agent or in logs"),
     lambda c: cond(c["P3.1"], "sink_in")["sinks"] == ["agent:pharmacy", "log"]),
    (("`hba1c_band` and `eligible`", "and `eligible`"),
     lambda c: list(cond(c["P3.2"], "outside_closed_lists")["fields"]) == ["sex", "age_band", "eligible"]),
    (("The `research` agent must not read", "The `pharmacy` agent must not read"),
     lambda c: c["P3.3"]["match"]["agents"] == ["pharmacy"]),
    (("must not run scripts", "must not run scripts or write logs"),
     lambda c: c["P3.4"]["match"]["tools"] == ["run_script", "write_log"]),
    (("and `labs.st-burgundy.internal`", ""),
     lambda c: cond(c["P4"], "host_not_in")["hosts"] == ["fhir.st-burgundy.internal"]),
    (("may only read from", "may only connect to"),
     lambda c: cond(c["P4"], "host_not_in")["methods"] is None),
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


def test_calling_a_tool_includes_its_server():
    """`served_by` counts for whatever a policy says about calling a tool: a read tool's server at any request."""
    night = "No agent may call {} outside business hours"
    c = one(night.format("`get_patient_record`"))
    assert c["match"]["hosts"] == {"fhir.st-burgundy.internal": []}
    assert "or any request to fhir.st-burgundy.internal, for any agent" in sentence(c)
    assert one(night.format("`prescribe_medication` or `get_patient_record`"))["match"]["hosts"] == c["match"]["hosts"]
    assert "hosts" not in one(night.format("`write_log`"))["match"]
    artifact = {"agents": HOSPITAL["agents"], "tools": HOSPITAL["tools"], "controls": [c]}
    assert all(ok for _, ok in prove.run(artifact))


@proves("FAIL-CLOSED", "deny")
@pytest.mark.parametrize("text, expected", [
    ("No agent may call `delete_patient` unless a `physician` completed step-up authentication "
     "within the last 5 minutes", "unknown tool"),
    ("No agent may call `prescribe_medication` unless the moon is full", "refusing to guess"),
    ("No agent may call `prescribe_medication` unless a `janitor` completed step-up authentication "
     "within the last 5 minutes", "unknown role"),
    ("No agent may call `prescribe_medication` unless a `physician` completed step-up authentication for that patient "
     "within the last 5 minutes", "refusing to guess"),
    ("Agents must not read patient fields labeled `SECRET`", "no patient field in the catalog is labeled"),
    ("Agents must not read customer fields labeled `PII`", "no customer field in the catalog is labeled"),
    ("Agents must not read patient fields labeled `PII` outside business hours (Sun-Thu 7 to 19)",
     "cannot read business-hours window"),
    ("Agents must not read patient fields labeled `PII` outside business hours "
     "(Sunday-Thursday 07:00-19:00, Mars/Olympus)", "unknown time zone"),
    ("Agents must not read patient fields labeled `PII` outside business hours (Monday-Friday)",
     "cannot read business-hours window"),
    ("Agents must not read patient fields labeled `PII` outside business hours "
     "(Sunday-Thursday 07:00-29:00, Asia/Jerusalem)", "cannot read business-hours window"),
    ("Patient blood types must never appear in logs", "no detector"),
    ("Masked national ID numbers must never appear in logs", "no detector"),
    ("Messages without national ID numbers must never appear in logs", "no detector"),
    ("National ID numbers and phone numbers must never appear in logs", "no detector"),
    ("Patient national ID numbers must never appear in messages to the `insurer` agent", "unknown agent"),
    ("Agents should try hard to be careful with patient data", "no recognised normative form"),
    ("Agents may only connect to fhir.st-burgundy.internal; all other network egress is denied",
     "cannot read host list"),
    ("Agents may only write to `fhir.st-burgundy.internal`; all other network egress is denied",
     "no recognised normative form"),
    ("An agent that has read or received patient fields labeled `PII` in any session since its memory was last wiped "
     "must not send messages or print documents", "cannot interpret action 'print documents'"),
    ("An agent that has read or received patient files in any session since its memory was last wiped "
     "must not send messages", "cannot interpret data"),
    ("An agent that has read patient fields labeled `PII` today must not send messages", "cannot interpret subject"),
    ("Nurses must not call `prescribe_medication`", "cannot interpret subject"),
    ("The `billing` agent must not call `prescribe_medication`", "unknown agent"),
    ("All agents except the `pharmacy` agent must not call `prescribe_medication`", "cannot interpret subject"),
    ("Agents other than pharmacists must not call `prescribe_medication`", "cannot interpret subject"),
    ("No agent must not call `prescribe_medication`", "cannot interpret subject"),
    ("Only agents on call may not call `prescribe_medication`", "cannot interpret subject"),
    ("Messages to the `research` agent may contain only the closed-list fields `sex` and `postcode`; "
     "free text is denied", "unknown closed-list field(s) ['postcode']"),
    ("Messages to the `research` agent may contain only the closed-list fields `sex` and a short note; "
     "free text is denied", "cannot read field list"),
])
def test_untranslatable_clauses_fail_closed(text, expected):
    """Unknown words, unparseable windows and unrecognised exceptions are compile errors, never guesses."""
    assert expected in error(text)


@proves("FAIL-CLOSED", "deny")
@pytest.mark.parametrize("extra, expected", [
    ("## 5. Retention\n\nNo agent may call `write_log`.\n", "not a policy heading"),
    ("## P5 Retention\n\nNo agent may call `write_log`.\n", "not a policy heading"),
    ("### P5 — Retention\n\nNo agent may call `write_log`.\n", "not a policy heading"),
    ("# P5 — Retention\n\nNo agent may call `write_log`.\n", "not a policy heading"),
    ("```\n\n## P5 — Retention\n\nNo agent may call `write_log`.\n", "code fence is never closed"),
    ("## P5 — Retention\n\n```\nNo agent may call `write_log`.\n```\n", "no policy sentence"),
    ("## P2 — Retention\n\nNo agent may call `write_log`.\n", "policy id used twice"),
], ids=["numbered heading", "no dash", "too deep", "too shallow", "open fence", "policy inside a fence", "same id"])
def test_a_policy_is_never_skipped_silently(extra, expected):
    """A mistyped heading or fence is an error: otherwise the policy under it would just disappear."""
    _, errors = compile_clauses((ROOT / "policies/hospital.md").read_text() + "\n" + extra, HOSPITAL)
    assert any(expected in str(e) for e in errors), errors


@proves("FAIL-CLOSED", "deny")
def test_a_policy_outside_the_policy_sections_is_an_error():
    """The introduction and code blocks are reported as skipped, and refused if a policy sentence stands in them."""
    hospital = (ROOT / "policies/hospital.md").read_text()
    assert compile_repo()["source"]["lines_skipped"] == ["1-14"]
    for md in ("# Policies\n\n- No agent may\n  call `write_log`\n\n" + hospital,
               hospital + "\n```\nNo agent may call `write_log`.\n```\n"):
        found, errors = compile_clauses(md, HOSPITAL)
        assert len(found) == 8 and len(errors) == 1 and "is a policy, but stands above" in str(errors[0])


def test_a_byte_order_mark_does_not_hide_the_first_policy(tmp_path):
    """Some Windows editors start a file with an invisible character; the first heading must still be one."""
    policy = tmp_path / "policy.md"
    policy.write_text("## P1 - mail\n\nNo agent may call `send_message`.\n\n## P2 - logs\n\nNo agent may call "
                      "`write_log`.\n", encoding="utf-8-sig")
    assert list(controls(compile_files(str(policy), str(ROOT / "catalog/hospital.json")))) == ["P1", "P2"]


def test_lists_and_paragraphs_separate_sentences():
    """People leave out full stops in lists. Every item is a sentence of its own, and a wrapped line is not."""
    found, errors = compile_clauses("## P1 - lists\n\n- No agent may\n  call `write_log`\n"
                                    "- No agent may call `run_script`\n\nNo agent may call `http_fetch`", HOSPITAL)
    assert not errors and [(c["id"], c["match"]["tools"], c["source"]["line"]) for c in found] == [
        ("P1.1", ["write_log"], 3), ("P1.2", ["run_script"], 5), ("P1.3", ["http_fetch"], 7)]


def _twice(catalog: dict) -> str:
    """The catalog with a second, weaker description of the same tool."""
    text = json.dumps(catalog["tools"]["get_patient_record"] | {"fields": {}})
    return json.dumps(catalog).replace('"tools": {', '"tools": {"get_patient_record": ' + text + ", ", 1)


MISTAKES = {
    "misspelt key": lambda c, record: record.update(served_By=record.pop("served_by")),
    "text for a list of hosts": lambda c, record: record.update(served_by="fhir.st-burgundy.internal"),
    "host in capitals": lambda c, record: record.update(served_by=["FHIR.st-burgundy.internal"]),
    "URL for a host": lambda c, record: record.update(served_by=["http://fhir.st-burgundy.internal"]),
    "text for a list of labels": lambda c, record: record["fields"].update(name="PII"),
    "undeclared argument": lambda c, record: record.update(fields_arg="field"),
    "misspelt kind": lambda c, record: c["tools"].update(send_fax={"kind": "mesage", "args": ["to", "body"]}),
    "key of another kind of tool": lambda c, record: c["tools"]["write_log"].update(served_by=["log.example"]),
    "network tool without a host": lambda c, record: c["tools"].update(get={"kind": "network", "args": ["url"]}),
    "text for a tool": lambda c, record: c["tools"].update(send_fax="sends a fax"),
    "tool described twice": lambda c, record: _twice(c),
    "text for a closed list": lambda c, record: c["closed_lists"].update(eligible="yes or no"),
    "9:00 for 09:00": lambda c, record: c["business_hours"].update(end="9:00"),
    "unknown time zone": lambda c, record: c["business_hours"].update(tz="Asia/Jerusalm"),
    "no agents": lambda c, record: c.pop("agents"),
    "broken JSON": lambda c, record: json.dumps(c)[:-1],
}


@proves("FAIL-CLOSED", "deny")
@pytest.mark.parametrize("spoil", MISTAKES.values(), ids=MISTAKES)
def test_a_mistake_in_the_catalog_fails_the_build(spoil, tmp_path, capsys):
    """Each of these would quietly take a tool, a host, a label or the evening out of a control."""
    catalog = copy.deepcopy(HOSPITAL)
    spoiled = spoil(catalog, catalog["tools"]["get_patient_record"])
    (tmp_path / "catalog.json").write_text(spoiled if isinstance(spoiled, str) else json.dumps(catalog))
    (tmp_path / "policy.md").write_text((ROOT / "policies/hospital.md").read_text().replace(
        " (Sunday–Thursday 07:00–19:00, Asia/Jerusalem)", ""))  # so that the catalog's business hours count
    out = tmp_path / "build"
    assert main(["compile", str(tmp_path / "policy.md"), "--catalog", str(tmp_path / "catalog.json"),
                 "--out", str(out)]) == 1
    assert "compile FAILED" in capsys.readouterr().err and not out.exists()


def test_the_report_names_what_no_control_covers(artifact):
    """A new tool that no policy mentions is free for every agent: the compiler says so."""
    assert "tools that no control guards: none\nlabels that no policy mentions: PHI" in emit.report(artifact)
    more = dict(artifact, tools=artifact["tools"] | {"print_label": {"kind": "write", "args": ["text"]}})
    assert "tools that no control guards: print_label\n" in emit.report(more)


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


@proves("FAIL-CLOSED", "deny")
@pytest.mark.parametrize("changed", ["policy.md", "catalog.json"])
def test_an_outdated_artifact_is_refused(changed, tmp_path, monkeypatch, capsys):
    """The gateway does not start with rules compiled from an older text than the one beside it."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "policy.md").write_bytes((ROOT / "policies/hospital.md").read_bytes())
    (tmp_path / "catalog.json").write_bytes((ROOT / "catalog/hospital.json").read_bytes())
    assert main(["compile", "policy.md", "--catalog", "catalog.json", "--out", "build"]) == 0
    assert main(["explain"]) == 0
    with (tmp_path / changed).open("a") as f:
        f.write("\n")
    for command in (["serve"], ["explain"], ["check", "--tool", "write_log"]):
        assert main(command) == 1
        assert f"{changed} has changed since build/controls.json was compiled" in capsys.readouterr().err


def test_unresolved_subject_widens_the_deny_and_says_so():
    """A subject the catalog does not know widens the deny to every agent, and the IR records that."""
    c = one("Night-shift agents must not call `prescribe_medication`")
    assert c["match"]["agents"] == ["*"]
    assert "fail-safe widening" in c["assumptions"][-1]


def test_named_agent_subject_narrows_the_deny():
    c = one("The `research` agent must not call `send_message`")
    assert c["match"]["agents"] == ["research"]
    c = one("The `research` agent and the `pharmacy` agent must not call `send_message`")
    assert c["match"]["agents"] == ["pharmacy", "research"]


def test_messages_to_one_agent_can_be_forbidden():
    c = one("Agents must not send messages to the `research` agent")
    assert c["match"]["tools"] == ["send_message"] and cond(c, "sink_in")["sinks"] == ["agent:research"]


def test_bold_is_dropped_but_not_the_underscores_of_a_tool_name():
    """MCP clients name tools `mcp__<server>__<tool>`."""
    catalog = copy.deepcopy(HOSPITAL)
    catalog["tools"]["mcp__mail__send"] = {"kind": "message", "args": ["to", "body"]}
    c = one("Agents **must not** call __the__ `mcp__mail__send` tool", catalog)
    assert c["match"]["tools"] == ["mcp__mail__send"]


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


def test_closed_lists_need_a_tool_that_cannot_carry_text_elsewhere():
    """A mail tool with a subject line could carry free text next to the closed-list body, so it does not compile."""
    catalog = json.loads(json.dumps(HOSPITAL))
    catalog["tools"]["send_message"]["args"].append("subject")
    assert "could carry free text" in error("Messages to the `research` agent may contain only the closed-list field "
                                            "`sex`; free text is denied", catalog)


def test_the_closed_list_sentence_also_works_for_logs():
    """If the hospital gives up free text in its logs, that known gap closes with one sentence and no code."""
    c = one("Logs may contain only the closed-list field `eligible`; free text is denied")
    assert c["match"]["tools"] == ["write_log"] and cond(c, "sink_in")["sinks"] == ["log"]
    artifact = {"agents": HOSPITAL["agents"], "tools": HOSPITAL["tools"], "controls": [c]}
    assert all(ok for _, ok in prove.run(artifact))


def test_reading_from_a_host_needs_the_http_method_of_every_network_tool():
    """The catalog of the bank does not say how its tools connect: "may only connect to" compiles, "read from" fails."""
    bank = json.loads((ROOT / "catalog/bank.json").read_text())
    text = "Agents may only {} `api.bank.internal`; all other network egress is denied"
    c = one(text.format("connect to"), bank)
    assert cond(c, "host_not_in")["methods"] is None
    assert "the destination host is not api.bank.internal" in sentence(c)
    assert "does not name the HTTP method of" in error(text.format("read from"), bank)


def test_ir_validation_rejects_malformed_artifacts(artifact):
    """The enforcers load only a well-formed artifact of the current IR version."""
    broken = json.loads(json.dumps(artifact))
    broken["controls"][2]["unless"][0]["scope"] = "forever"
    with pytest.raises(ir.IRError, match="bad step_up scope"):
        ir.validate(broken)
    with pytest.raises(ir.IRError, match="unsupported ir_version"):
        ir.validate(dict(artifact, ir_version=2))
    broken = json.loads(json.dumps(artifact))
    broken["controls"][2]["match"]["hosts"] = ["fhir.st-burgundy.internal"]
    with pytest.raises(ir.IRError, match="must map servers to lists of methods"):
        ir.validate(broken)
    broken = json.loads(json.dumps(artifact))
    broken["controls"][-1]["when"][0]["methods"] = "GET"
    with pytest.raises(ir.IRError, match="bad list of HTTP methods"):
        ir.validate(broken)
    with pytest.raises(ir.IRError, match="'args' is missing"):
        ir.validate(dict(artifact, tools=dict(artifact["tools"], fax={"kind": "message"})))
