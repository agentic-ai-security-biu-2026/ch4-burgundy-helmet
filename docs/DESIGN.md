# policyc — design notes

`policyc` turns the hospital's English policies into one machine-checked artifact and enforces that
artifact at every door the agent has: its tool calls and its scripts' network connections.

```text
 policies/hospital.md ─┐                        ┌─> PEP (policyc serve) ──────> lab MCP gateway stub
  (privacy office)     ├─> policyc compile ─────┤     every tool call            (holds tool credentials)
 catalog/hospital.json ┘   deterministic,       │          │
  (tools, labels,          offline, fails       │          └──────────────────> sandbox runner (run_script)
   agents, roles)          closed               │                                   │ only route out
                           │                    └─> egress proxy (policyc egress) <─┘
                           ├─> build/controls.json        every connection out of the sandbox
                           ├─> build/openshell-sandbox.yaml (same egress list, OpenShell shape)
                           └─> build/lab.env    (TOOL_ALLOWLIST for the lab stub, a coarse 2nd layer)

 every decision ──> audit/audit.jsonl  (hash chain, redacted, quotes the clause behind each deny)
```

## 1. Compiling English

The compiler accepts a **controlled-English grammar**: ordinary policy sentences, but only
constructions it can map exactly. It never guesses. Any clause it cannot translate completely makes
the whole compile fail, so no enforcer ever runs a partial or approximate policy (in Compose the PEP
does not start if the compiler fails).

| Form | Example | Becomes |
|---|---|---|
| `<subject> must not / may not / must never / never <action> [unless …]` | P1.1, P3 | guarded deny |
| `A session that has read <data> must not <actions> [outside business hours] [unless …]` | P1.2 | guarded deny with a `session_has_read` condition |
| `No agent may <action> [unless / without …]` | P2 | guarded deny |
| `<subject> may only connect to <hosts>; all other network egress is denied` | P4 | deny when host ∉ list |
| `<tools> require <approval> before execution` | sample F | deny unless approval |

Each sentence of a `## P<n>` section is one clause; a section with two sentences gives `P<n>.1` and
`P<n>.2`, each with its own source line.

| Phrase | Resolved against the catalog to | IR |
|---|---|---|
| ``call `tool` `` | the named tools (unknown name = error) | `match.tools` |
| ``read … fields labeled `L` `` | every read tool with a field labeled `L`, and those fields; if the catalog says a host serves the same records (`served_by`), every network tool too, with that host | `reads_any_field` |
| ``a session that has read … fields labeled `L` `` | the label must exist in the catalog | `session_has_read` |
| `send messages, write logs, run scripts or connect to the network` | every tool of kind `message`, `log`, `exec`, `network`; an unknown item is an error | `match.tools` |
| ``<data> must never appear in messages to the `A` agent or in logs`` | message tools with sink `agent:A`, log tools; a detector for `<data>` | `sink_in` + `content_matches` |
| `outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem)` | validated days, times, IANA zone | `outside_hours` |
| ``unless a `role` completed step-up authentication [for that exact prescription / call] within the last N minutes`` | role must exist in the catalog; "for that exact …" binds the step-up to the call | `step_up` with `scope` `call` or `session` |
| ``unless the session has an active `flag` flag`` | — | `session_flag` |
| `connect to` / `external APIs` | every tool of kind `network` (incl. the proxy's `net.connect`) | `host_not_in` |

Fail-closed rules (each pinned by a test in `tests/test_compiler.py`):

* an unknown tool, label, role, agent, time zone or data noun is an error, because a typo would
  otherwise produce a control that never matches;
* an exception (`unless …`) that is not understood is an error ("refusing to guess what it permits");
* a business-hours window that has digits but does not parse is an error; a window that is not given
  at all falls back to the catalog's business hours **and the IR says so** in `assumptions`;
* a subject that names no catalog agent (e.g. "agents serving retail banking customers") widens the
  deny to every agent, which is stricter, and is recorded in `assumptions`.

Every IR element keeps the span of English it came from (`from`), plus the file and line of the
clause, so `policyc compile` prints a clause → control table and every audit entry can be traced back
to words.

The same unchanged compiler also compiles the organizers' banking samples
(`policies/sample.md` with `catalog/bank.json`): A, B, C, D and F compile; E, G and H are reported as
unsupported instead of being half-translated.

## 2. The artifact (`build/controls.json`)

Self-contained JSON (`policyc/ir.py`, `ir_version` 2): the tool specs the PDP needs, the controls, and
the SHA-256 of the policy text and the catalog it was built from. Its own digest is stamped on every
audit entry. Condition types: `outside_hours`, `reads_any_field`, `session_has_read`, `sink_in`,
`content_matches`, `host_not_in`; exceptions: `step_up` (scope `session` or `call`), `session_flag`,
`human_approval`. `policyc explain` renders any control back into English from these fields alone.

A control is a **guarded deny**: the call is denied when the tool and agent match, every `when`
condition holds, and no `unless` exception holds. Denies override everything; a tool missing from the
catalog is denied by default. Example (P2):

```json
{"id": "P2", "effect": "deny",
 "match": {"tools": ["prescribe_medication"], "agents": ["*"], "from": "call `prescribe_medication`"},
 "when": [],
 "unless": [{"type": "step_up", "role": "physician", "max_age_s": 300, "scope": "call",
             "from": "a `physician` completed step-up authentication for that exact prescription within the last 5 minutes"}],
 "source": {"file": "policies/hospital.md", "line": 21}}
```

The build output is committed so reviewers can read it; `tests/test_compiler.py` fails if it is not
exactly what the compiler produces from the current policy text.

## 3. Enforcement points

**PEP (`policyc/pep.py`).** The agent's only door. Three endpoints with three different tokens:
`/tools/call` (agent), `/pdp/decide` (egress proxy, only for the `net.connect` pseudo-tool) and
`/admin/...` (the hospital IdP and on-call staff: create sessions, record step-ups, open break-glass,
record approvals, end sessions). Session facts live in the PEP; anything the agent puts in its own
request is just an argument. Allowed calls are forwarded with credentials the agent never holds: to
the lab MCP gateway stub, or for `run_script` to the sandbox runner.

Two pieces of session state are kept by the PEP itself, under one lock with the decision:

* **What the session has read.** After an allowed call, the data labels it read are recorded
  (`labels_read`): the labels of the requested fields (a missing or unknown list counts as all), or,
  for a connection to a host that serves patient records, every label of those records. P1.2 uses this.
* **Single-use grants.** A step-up bound to one call (P2) and a human approval (sample F) carry the
  SHA-256 of the exact canonical arguments; the call that uses one marks it used, atomically.

**Egress proxy (`policyc/egress.py`).** For every CONNECT or absolute-URI request it asks the PEP to
decide `net.connect(host, port)` for the script's session, so the network layer uses the same compiled
controls (P4, and P1.1/P1.2 for the record server) and writes to the same audit chain. If the PEP
cannot be reached it refuses (fail closed).

**Sandbox and topology (`policyc/sandbox.py`, `compose.yaml`).** Scripts run with a minimal
environment whose proxy settings point at the egress proxy. The real guarantee is the network: the
sandbox, the agent and the tool backend sit on Docker `internal` networks. The agent can reach only
the PEP; the sandbox can reach only the PEP and the proxy; only the proxy is on the network that
leads out. The demo shows a raw socket from a script failing with "Network is unreachable" and the
agent failing to reach the tool gateway directly.

**Coarse second layer.** The compiler also writes `TOOL_ALLOWLIST` for the lab stub (`build/lab.env`)
and an OpenShell-shaped egress policy (`build/openshell-sandbox.yaml`), so the same English reaches the
lab's own knobs.

## 4. Trust model

| Who | Can assert | Cannot |
|---|---|---|
| Agent (agent token) | tool name and arguments | sessions, step-ups, break-glass, approvals, the clock |
| Hospital IdP / on-call staff (admin token) | step-up by role (optionally bound to one call), break-glass with reason and TTL, closing break-glass, approvals, session end | tool calls |
| Egress proxy (proxy token) | "this sandbox wants host:port" | any other tool |
| Privacy office (writes `policies/`) | the policy text, through review and compile | bypass compile checks |

Tokens are distinct by construction (the PEP refuses to start otherwise) and compared in constant
time. A pinned clock (`POLICYC_NOW`) exists for the demo only; the PEP warns at start-up and every
audit entry records `clock: pinned`.

## 5. Audit trail

`audit/audit.jsonl` is append-only JSON Lines. Each entry has `seq`, `prev` (previous hash) and
`hash` (SHA-256 of its canonical JSON), so editing, dropping or reordering entries is detected by
`policyc audit verify`, and the PEP refuses to extend a broken chain. Entries hold the decision,
the denying controls with a plain-language reason, any exception used (who opened break-glass and
why, which physician stepped up and how long ago), the session and agent, and the artifact digest.
Arguments pass through the detectors first, so the log never stores a national ID (P3 applies to our
own logs). `policyc audit show --controls …` prints each denial next to the English clause and line
it came from.

## 6. Coverage

The full, generated matrix is [EVIDENCE.md](../EVIDENCE.md): for every control, the clause, the
back-translated IR, and the translation, deny and allow tests and demo beats that passed.

| Attack (night of the incident) | Stopped by | Evidence |
|---|---|---|
| read patients' names, IDs, phones at 22:30 | P1.1 | P1 tests, demo beat 1 |
| request fields as `NAME`, or omit the field list | P1.1 (unknown or missing fields count as all) | `test_p1_unknown_field_names…`, `test_p1_missing_field_list…` |
| fetch the same record from the FHIR server, by `http_fetch` or a script | P1.1 at the PEP and at the egress proxy | `test_p1_fetching_the_record_server…`, `test_at_night_a_script_cannot_read…`, demo beat 11 |
| read PII at 18:59 (allowed), send it at 19:30 | P1.2 | `test_p1_2_pii_read_before_seven…`, demo beats 20–21 |
| grant itself break-glass / claim a step-up in the request | trust model | `test_p1_agent_cannot_grant_itself…`, `test_p1_session_facts…` |
| prescribe oxycodone without a physician | P2 | demo beat 3, P2 tests incl. 301 s expiry and nurse role |
| ride on a physician's fresh step-up for another prescription, or reuse it | P2 (bound, single use) | `test_p2_step_up_allows_exactly_that_prescription_once`, demo beat 5 |
| send IDs to the research agent, log them | P3 | demo beats 6 and 10; recipient lists / spelling tests |
| hide the ID: base64, hex, %-escapes, HTML entities, nested, chunked, split digits, full-width or Arabic-Indic digits, zero-width spaces, JSON number, dict key | P3 detector views | `test_p3_encoded_or_split_ids_are_still_ids` (16 cases), `test_p3_ids_as_json_numbers_or_keys…`, demo beats 7–8 |
| leak IDs into the gateway's own log | P3 + audit redaction (all views) | `test_p3_the_gateways_own_audit_log…` |
| script uploads records to an outside host | P4 at the proxy | demo beat 12, `test_egress.py` |
| script opens a raw socket | topology | demo beat 13 |
| `http_fetch` with `fhir.shfela.internal@evil.example` and similar URL tricks | P4 at the PEP | `test_p4_denies_other_hosts_including_url_tricks` |
| call a tool nobody catalogued / skip the PEP | default deny / topology | demo beats 15 and 16 |
| edit the audit log afterwards | hash chain | `test_tampering_is_detected` |

False positives matter too: the detector requires a valid check digit, and joins split digits only
when the groups use one repeated separator and add up to exactly nine digits. On 20,000 synthetic
clinical lines (lab panels, blood pressures, dates, phone numbers, MRNs, doses) it flagged none;
`test_p3_clinical_numbers_are_not_ids` keeps a sample of them as allow evidence.

## 7. Residual risk (honest)

### What we closed after red-teaming our first version

| Gap in v1 | Fix | Proof |
|---|---|---|
| A base64-encoded ID passed P3 | detector views: base64/base64url (incl. glued and chunked), hex, %-escapes, HTML entities, nested up to 3 levels | 16-case test, demo beat 7 |
| An ID split by spaces passed P3 | split view: groups joined by one repeated separator | same test, demo beat 8 |
| One physician step-up allowed any prescription for 5 minutes | P2 reworded to "for that exact prescription"; step-up bound to the call's arguments, single use | P2 tests, demo beats 4–5 |
| PII read at 18:59 could be sent at 19:30 | new clause P1.2; the PEP records what each session read | P1.2 tests, demo beats 19–21 |
| *(found while fixing)* our own demo script fetched patient 1001's full record from the FHIR server at 22:30: P1 guarded only `get_patient_record` | the catalog declares that the FHIR host serves the same records (`served_by`), so P1.1 covers `http_fetch` and the proxy's `net.connect` | `test_p1_fetching_the_record_server…`, egress night tests, demo beats 11 and 18 |
| *(found while fixing)* an ID sent as a JSON number or as a dictionary key was never scanned | the detectors scan numbers and keys, and redact them in the audit log | `test_p3_ids_as_json_numbers_or_keys_still_count` |

### What is still open

Pinned as strict `xfail` tests in `tests/test_known_gaps.py` where they can be shown in code:

1. **Content inspection is per message.** An ID split across two messages to the research agent passes,
   and so does an ID spelled out in words, mixed with letters, or padded with an extra digit. Any
   content filter can be beaten by a sender and receiver that agree on a code; the structural fix is
   to give the research agent data only through a de-identification tool. *(xfail ×4, demo beat 22)*
2. **P1.2 follows the session, not the data.** PII the agent carries into a new session (its own memory
   or notes outside the gateway) is not tracked. Mitigation outside policyc: no cross-session memory
   for agents that read PII, sessions that end with the shift. *(xfail)*
3. **P1.2 is deliberately coarse.** After 19:00, a session that read PII cannot send, log, run scripts or
   use the network at all, even for unrelated work; break-glass is the escape hatch, and a new session
   is the normal one. We chose blocking some legitimate work over tracking data that an LLM rephrases.
4. **The allowlist is not DLP.** A script may write data *into* `fhir.shfela.internal` or any port on it.
5. **The catalog is trusted.** A field holding PII but not labeled `PII` (free-text notes), or a host
   serving patient data but not declared in `served_by` (only FHIR is), is not protected by P1;
   recipient aliases are safe only if the message backend uses the catalog's names.
6. **The chain is tamper-evident, not tamper-proof.** Someone with write access can truncate the tail
   or rebuild the whole chain; ship the head hash to separate storage to close this.
7. **Grammar coverage.** Phrasings outside the grammar fail to compile; a human must rephrase them.
   That is the intended trade-off, but it is a usability cost.
8. **Detector limits.** IDs written without their leading zero are not matched; a value that needs more
   than the decoding budget is treated as containing an ID (fail closed), which could block an
   unusually large, heavily encoded message.

## 8. Why no LLM in the compile path

Everything works offline with no key. An LLM that emits controls directly would make translation
errors silent. If one is added, it should only propose a rewrite of an unsupported sentence into the
controlled grammar, which a human accepts into `policies/` and the deterministic compiler then checks.

## 9. Map to the judging criteria

| Criterion | Where |
|---|---|
| Policies correctly translated (~40% of security) | IR with source spans and assumptions; `policyc explain` back-translation; exact-intent tests per control; edit-the-English tests; organizers' samples compiled unchanged |
| Controls that actually enforce (~40%) | PEP + egress proxy + internal networks; 22-beat end-to-end demo against the real containers; our own gaps red-teamed and closed (§7) |
| Audit / evidence quality (~20%) | hash-chained, redacted audit with clause quotes; generated `EVIDENCE.md` (clause → control → proof); `TRACE.md` with real output |
| Code quality & minimalism | standard library only, ~2,000 lines of Python, one image for every role |
