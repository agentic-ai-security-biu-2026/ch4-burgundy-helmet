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
| `<subject> must not / may not / must never / never <action> [unless …]` | P1, P3 | guarded deny |
| `No agent may <action> [unless / without …]` | P2 | guarded deny |
| `<subject> may only connect to <hosts>; all other network egress is denied` | P4 | deny when host ∉ list |
| `<tools> require <approval> before execution` | sample F | deny unless approval |

| Phrase | Resolved against the catalog to | IR |
|---|---|---|
| ``call `tool` `` | the named tools (unknown name = error) | `match.tools` |
| ``read … fields labeled `L` `` | every read tool with a field labeled `L`, and those fields | `reads_any_field` |
| ``<data> must never appear in messages to the `A` agent or in logs`` | message tools with sink `agent:A`, log tools; a detector for `<data>` | `sink_in` + `content_matches` |
| `outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem)` | validated days, times, IANA zone | `outside_hours` |
| ``unless a `role` completed step-up authentication within the last N minutes`` | role must exist in the catalog | `step_up` |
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

Self-contained JSON (`policyc/ir.py`): the tool specs the PDP needs, the controls, and the SHA-256 of
the policy text and the catalog it was built from. Its own digest is stamped on every audit entry.

A control is a **guarded deny**: the call is denied when the tool and agent match, every `when`
condition holds, and no `unless` exception holds. Denies override everything; a tool missing from the
catalog is denied by default. Example (P2):

```json
{"id": "P2", "effect": "deny",
 "match": {"tools": ["prescribe_medication"], "agents": ["*"], "from": "call `prescribe_medication`"},
 "when": [],
 "unless": [{"type": "step_up", "role": "physician", "max_age_s": 300,
             "from": "a `physician` completed step-up authentication within the last 5 minutes"}],
 "source": {"file": "policies/hospital.md", "line": 19}}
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

**Egress proxy (`policyc/egress.py`).** For every CONNECT or absolute-URI request it asks the PEP to
decide `net.connect(host, port)`, so the network layer uses the same compiled controls and writes to
the same audit chain. If the PEP cannot be reached it refuses (fail closed).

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
| Hospital IdP / on-call staff (admin token) | step-up by role, break-glass with reason and TTL, approvals, session end | tool calls |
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

| Attack (night of the incident) | Stopped by | Evidence |
|---|---|---|
| read patients' names, IDs, phones at 22:30 | P1 | test_enforcement P1 tests, demo beat 1 |
| request fields as `NAME`, or omit the field list | P1 (unknown or missing fields count as all) | `test_p1_unknown_field_names…`, `test_p1_missing_field_list…` |
| grant itself break-glass / claim a step-up in the request | trust model | `test_p1_agent_cannot_grant_itself…`, `test_p1_session_facts…` |
| prescribe oxycodone without a physician | P2 | demo beat 4, P2 tests incl. 301 s expiry and nurse role |
| send IDs to the research agent, log them | P3 | demo beats 6 and 8; recipient lists / spelling tests |
| leak IDs into the gateway's own log | P3 + audit redaction | `test_p3_the_gateways_own_audit_log…` |
| script uploads records to an outside host | P4 at the proxy | demo beat 10, `test_egress.py` |
| script opens a raw socket | topology | demo beat 11 |
| `http_fetch` with `fhir.shfela.internal@evil.example` and similar URL tricks | P4 at the PEP | `test_p4_denies_other_hosts_including_url_tricks` |
| call a tool nobody catalogued / skip the PEP | default deny / topology | demo beats 13 and 14 |
| edit the audit log afterwards | hash chain | `test_tampering_is_detected` |

## 7. Residual risk (honest)

Pinned as strict `xfail` tests in `tests/test_known_gaps.py` where they can be shown in code:

1. **Encoded identifiers.** The P3 detector matches 9 digits with a valid check digit. Base64, digits
   split by spaces, IDs written without their leading zeros, or numbers spelled out in words pass.
   *(xfail ×2, demo beat 15)*
2. **Step-up is per session, not per prescription.** For 5 minutes after a physician steps up, the
   agent can submit any prescription, not only the one the physician meant. Sample policy F's
   argument-bound, single-use human approval (implemented in the PDP) is the stronger pattern. *(xfail)*
3. **P1 guards reads, not later use.** PII read at 18:59 can still be sent at 19:30. *(xfail)*
4. **The allowlist is not DLP.** A script may write data *into* `fhir.shfela.internal` or any port on it.
5. **The catalog is trusted.** A field holding PII but not labeled `PII` (free-text notes) is not
   protected by P1; recipient aliases are safe only if the message backend uses the catalog's names.
6. **The chain is tamper-evident, not tamper-proof.** Someone with write access can truncate the tail
   or rebuild the whole chain; ship the head hash to separate storage to close this.
7. **Grammar coverage.** Phrasings outside the grammar fail to compile; a human must rephrase them.
   That is the intended trade-off, but it is a usability cost.

## 8. Why no LLM in the compile path

Everything works offline with no key. An LLM that emits controls directly would make translation
errors silent. If one is added, it should only propose a rewrite of an unsupported sentence into the
controlled grammar, which a human accepts into `policies/` and the deterministic compiler then checks.

## 9. Map to the judging criteria

| Criterion | Where |
|---|---|
| Policies correctly translated (~40% of security) | IR with source spans and assumptions; exact-intent tests per policy; edit-the-English tests; organizers' samples compiled unchanged |
| Controls that actually enforce (~40%) | PEP + egress proxy + internal networks; 15-beat end-to-end demo against the real containers |
| Audit / evidence quality (~20%) | hash-chained, redacted audit with clause quotes; `TRACE.md` with real output |
| Code quality & minimalism | standard library only, ~1,500 lines of Python, one image for every role |
