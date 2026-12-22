# policyc — design notes

`policyc` turns the hospital's English policies into one machine-checked artifact and enforces that
artifact at every door the agents have: their tool calls and their scripts' network connections.

```text
 policies/hospital.md ─┐                        ┌─> PEP (policyc serve) ──────> lab MCP gateway stub
  (privacy office)     ├─> policyc compile ─────┤     every tool call            (holds tool credentials)
 catalog/hospital.json ┘   deterministic,       │          │
  (tools, labels, lists,   offline, fails       │          └──────────────────> sandbox runner (run_script)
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
the whole compile fail, so no enforcer ever runs a partial or approximate policy (`make up` stops there).
Nor an old one: the PEP refuses an artifact if the policy or the catalog beside it has changed since.

| Form | Example | Becomes |
|---|---|---|
| `<subject> must not / may not / must never / never <action> [unless …]` | P1.1, P3.1, P3.3, P3.4 | guarded deny |
| `An agent that has read or received <data> in any session since its memory was last wiped must not <actions> …` | P1.2 | guarded deny with an `agent_has_seen` condition |
| `No agent may <action> [unless / without …]` | P2 | guarded deny |
| `<destination> may contain only the closed-list fields <fields>; free text is denied` | P3.2 | deny whatever is not a record of listed values |
| `<subject> may only connect to / read from <hosts>; all other network egress is denied` | P4 | deny when host ∉ list, or the request is not a read |
| `<tools> require <approval> before execution` | sample F | deny unless approval |

Each sentence of a `## P<n>` section is one clause; a section with two sentences gives `P<n>.1` and
`P<n>.2`, each with its own source line. A blank line or a new list item ends a sentence, too.

| Phrase | Resolved against the catalog to | IR |
|---|---|---|
| ``call `tool` `` | the named tools (unknown name = error); if the catalog says a host does the same over HTTP (`served_by`), requests to that host too: every one for a read tool, all but `GET` and `HEAD` for any other | `match.tools`, `match.hosts` |
| ``read … fields labeled `L` `` | every read tool with a field labeled `L`, and those fields; if the catalog says a host serves the same records (`served_by`), every network tool too, with that host | `reads_any_field` |
| ``An agent that has read or received … fields labeled `L` … `` | the label must exist in the catalog | `agent_has_seen` |
| `send messages, write logs, run scripts or connect to the network` | every tool of kind `message`, `log`, `exec`, `network`; an unknown item is an error | `match.tools` |
| ``[send] messages to the `A` agent`` / `logs` | message tools with sink `agent:A`, log tools | `sink_in` |
| ``<data> must never appear in …`` | a detector for exactly that data; "masked national ID numbers" is an error, not a near match | `content_matches` |
| ``only the closed-list fields `f`, `g` …`` | each field's list of values in the catalog; the tool must have no other argument that could carry text | `outside_closed_lists` |
| `outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem)` | validated days, times, IANA zone | `outside_hours` |
| ``unless a `role` completed step-up authentication [for that exact prescription / call] within the last N minutes`` | role must exist in the catalog; "for that exact …" binds the step-up to the call | `step_up` with `scope` `call` or `session` |
| ``unless the session has an active `flag` flag`` | — | `session_flag` |
| `connect to` / `external APIs` | every tool of kind `network` (incl. the proxy's `net.connect`) | `host_not_in` |
| `read from` | the same tools, whose HTTP method the catalog must name; only `GET` and `HEAD` count as reading | `host_not_in` with `methods` |

Fail-closed rules (each pinned by a test in `tests/test_compiler.py`):

* an unknown tool, label, role, agent, list, time zone or data noun is an error, because a typo would
  otherwise produce a control that never matches;
* an exception (`unless …`) that is not understood is an error ("refusing to guess what it permits");
* nothing in the document is skipped silently: after the first policy, a heading that is not a policy
  heading, a policy without a sentence, a repeated id and a code fence that is never closed are errors,
  and so is a policy sentence above the first heading or in a code block. The compiler lists the lines it
  did not use, the tools that no control guards and the labels that no policy mentions;
* a business-hours window must name days, two real times and a time zone; anything else in the
  parentheses is an error. A window that is not given at all falls back to the catalog's business hours
  **and the IR says so** in `assumptions`;
* a subject that only describes agents (e.g. "agents serving retail banking customers") widens the deny
  to every agent, which is stricter, and is recorded in `assumptions`. One that exempts somebody or turns
  the sentence round ("all agents except …", "only …", "no agent must not …") is an error;
* the catalog is read as strictly as the policy: a misspelt key, a key that this kind of tool does not use,
  a text where a list belongs, a server name in capitals or with a port, a tool described twice or a closing
  time of "9:00" is an error, because each of them would take something out of a control without a word.

Every IR element keeps the span of English it came from (`from`), plus the file and line of the
clause, so `policyc compile` prints a clause → control table and every audit entry can be traced back
to words.

The same unchanged compiler also compiles the organizers' banking samples
(`policies/sample.md` with `catalog/bank.json`): A, B, C, D and F compile; E, G and H are reported as
unsupported instead of being half-translated.

### How we check the translation

1. **Exact-intent tests** compare each compiled control with what its sentence means, and "edit the
   English" tests change one word and expect exactly one part of the IR to change.
2. **`policyc explain`** goes the other way, IR → English, so a person can read the two side by side.
3. **`policyc prove`** generates tests from the IR: for every control and tool, a call that meets every
   condition (must be denied), then each condition switched off and each exception granted (must
   pass) or nearly granted (301 seconds, the wrong role, another call, a break-glass that has just
   ended: must be denied). The 181 generated calls run offline and again through the live gateway. A
   mutation check removes each condition in turn and changes single values (19:00 → 19:01,
   300 s → 301 s); the generated tests notice all 34 changes.

The first two tie the IR to the English, the third ties the enforcer to the IR.

## 2. The artifact (`build/controls.json`)

Self-contained JSON (`policyc/ir.py`, `ir_version` 5): the agents and tool specs the PDP needs, the
controls, and the SHA-256 of the policy text and the catalog it was built from. Its own digest, the one
that `sha256sum build/controls.json` prints, is stamped on every audit entry.

A control is a **guarded deny**: the call is denied when the tool (or a request to a server that does the
same) and the agent match, every `when` condition holds, and no `unless` exception holds. Denies override
everything. What no control denies is allowed only if the catalog describes it: an unknown agent or tool, an
undeclared argument (`cc`, `include`), a recipient that is not a catalog agent, or a URL that two parsers
could read differently is denied by default, because no policy could have reasoned about it. Example (P2):

```json
{"id": "P2", "effect": "deny",
 "match": {"tools": ["prescribe_medication"], "hosts": {"fhir.st-burgundy.internal": ["GET", "HEAD"]},
           "agents": ["*"], "from": "call `prescribe_medication`"},
 "when": [],
 "unless": [{"type": "step_up", "role": "physician", "max_age_s": 300, "scope": "call",
             "from": "a `physician` completed step-up authentication for that exact prescription within the last 5 minutes"}],
 "source": {"file": "policies/hospital.md", "line": 22}}
```

The build output is committed so reviewers can read it; `tests/test_compiler.py` fails if it is not
exactly what the compiler produces from the current policy text.

## 3. Enforcement points

**PEP (`policyc/pep.py`).** The agents' only door. Three kinds of endpoint with three different tokens:
`/tools/call` (agent), `/pdp/decide` (egress proxy, only for the `net.connect` pseudo-tool) and
`/admin/...` (the hospital IdP and on-call staff: create sessions, record step-ups, open and close
break-glass, record approvals and memory wipes, end sessions). Anything the agent puts in its own
request is just an argument. Allowed calls are forwarded with credentials the agent never holds: to
the lab MCP gateway stub, or for `run_script` to the sandbox runner. Scripts share a network with the
PEP, because the PEP has to reach them, so a request that comes *from* the sandbox's address, which the PEP
looks up before it starts a script, gets 401 whatever token it carries. An answer that arrives after its
session ended is withheld.

Staff must always get through. A long message is scanned for hidden IDs before the lock is taken, one at a
time per session, and one address may hold 64 connections, so an agent that floods the gateway slows
itself down and not the physician who needs break-glass (0.1 s under a flood from 32 connections). The PEP
keeps three facts itself, under one lock with the decision:

* **What each agent has seen (P1.2).** An allowed read exposes the caller to the data labels it asked
  for (a missing or unknown field list counts as all; a connection to a host that serves patient
  records counts as every label of those records). A message from an exposed agent exposes every
  recipient, unless it holds closed-list fields only. The state belongs to the *agent*, so a new
  session does not clear it, and it is rebuilt from the audit log after a restart. Only a memory wipe
  that staff record clears it, and that also ends the agent's sessions, whose context is memory too.
* **Single-use grants.** A step-up bound to one call (P2) and a human approval (sample F) carry the
  SHA-256 of the exact canonical arguments; the call that uses one marks it used, atomically.
* **Whose script is running.** Scripts run one at a time, and the PEP makes a new key for each run: the
  password in the script's proxy settings. A connection with that key is charged to the session whose
  script is running; any other is refused, whether the key is missing, forged, or from an earlier script
  that left the connection in a queue. One script per session waits in line, and it is decided when its
  turn comes, because break-glass may have been closed by then.

**Egress proxy (`policyc/egress.py`).** For every CONNECT or absolute-URI request it asks the PEP to
decide `net.connect(host, port, method, path)`, so the network layer uses the same compiled controls (P4,
and P1, P2 and P3.3 for the record server) and writes to the same audit chain. Scripts may only read (P4), so
the only way to write to the record server is the agent's tool, with a physician's approval; P2 says so on its
own, in case the DevOps team ever relaxes P4. The proxy parses requests strictly, rewrites `Host` to the host
that was decided on, and drops headers that could make another request of it (`Upgrade`,
`X-HTTP-Method-Override`). After a `GET` it passes nothing more on, so no second request can hide behind a read.
In a tunnel nobody sees the method, so `CONNECT` is refused, too. If the PEP cannot be reached the proxy refuses.

**Sandbox (`policyc/sandbox.py`).** Each script gets a fresh directory, a minimal environment, 10 seconds,
64 processes, 256 MB of memory and 64 MB of files. Before the next script, which may belong to another
agent, the runner (PID 1 of a read-only container) kills every remaining process and empties everything a
script can write to: message queues, System V IPC and every folder that it finds writable (engines differ:
Podman adds `/var/tmp` and `/run/lock` to Docker's `/tmp` and `/dev/shm`). If it cannot, it exits and Compose
starts a clean container. No wipe reaches what the kernel remembers for a while, such as the ports of
connections that have just closed; the research agent therefore runs no scripts (P3.4). While a script runs
the runner accepts nothing else, so a script cannot queue another one. A script can still take the container
down, by using up its memory for example. Its session then runs no more scripts, because every restart takes
longer and the other agents wait for it.

**Topology (`compose.yaml`).** The real guarantee is the network: the sandbox, the agent and the tool
backend sit on `internal` networks. The agent can reach only the PEP; the sandbox can reach only the
PEP and the proxy; only the proxy is on the network that leads out.

**Coarse second layer.** The compiler also writes `TOOL_ALLOWLIST` for the lab stub (`build/lab.env`)
and an OpenShell-shaped egress policy (`build/openshell-sandbox.yaml`), so the same English reaches the
lab's own knobs.

## 4. Trust model

| Who | Can assert | Cannot |
|---|---|---|
| Agent (agent token) | tool name and arguments | sessions, step-ups, break-glass, approvals, memory wipes, whose script is running, the clock |
| A script an agent runs | connections, through the egress proxy | anything at the PEP, even with a valid token |
| Hospital IdP / on-call staff (admin token) | step-up by role (optionally bound to one call), break-glass with a reason and an end (12 hours at most), closing break-glass, approvals, memory wipes, session end | tool calls |
| Egress proxy (proxy token) | "the running script wants to send this request to host:port" | any other tool |
| Privacy office (writes `policies/`) | the policy text, through review and compile | bypass compile checks |

Tokens are distinct by construction (the PEP refuses to start otherwise) and compared in constant
time. `make up` writes random ones to `.env` once. A plain `docker compose up` falls back to the demo
tokens printed in `compose.yaml`, and the PEP then warns at start-up. A pinned clock (`POLICYC_NOW`)
exists for the demo only; the PEP warns about that too, and every audit entry records `clock: pinned`.

## 5. Audit trail

`audit/audit.jsonl` is append-only JSON Lines. Each entry has `seq`, `prev` (previous hash) and
`hash` (SHA-256 of its canonical JSON), so editing, dropping or reordering entries is detected by
`policyc audit verify`, and the PEP refuses to extend a broken chain. Verification also compares every
line with the exact bytes the gateway writes, so nothing can be added that a JSON parser would ignore.

A chain that was cut off at the end, or rebuilt from the start, is still a valid chain. So the gateway
also prints a **receipt** for each entry, the first 16 digits of its hash, to its own output, which
Docker keeps outside the audit volume (a log collector would keep it on another machine). `make audit`
hands those receipts to `policyc audit show --receipts`, which reports every entry that is gone. The
answer to a call carries the same receipt, so an agent can point at its own entry.

Entries hold the decision, the denying controls with a plain-language reason, any exception used (who opened
break-glass and why, which physician stepped up and how long ago), which agents the call exposed to which
data, the session and agent, and the artifact digest; for a script's connection also the method and the path
it asked for. What agents and staff do is logged before it takes effect, and an entry is written whole or
not at all: on a full disk nothing is allowed any more, and the chain stays valid. A request the log could
not hold (broken Unicode, NaN, runaway nesting, more than 64 KB) is refused, and the refusal is logged; so
is an error inside the gateway itself. Arguments pass through the detectors first, so the log does not store
a national ID it recognises (P3.1 applies to our own logs). `policyc audit show --controls …` prints each
denial next to the English clause and line it came from.

## 6. Coverage

The full, generated matrix is [EVIDENCE.md](../EVIDENCE.md): for every control, the clause, the
back-translated IR, and the translation, deny, allow and generated tests and demo beats that passed.

| Attack (night of the incident) | Stopped by | Evidence |
|---|---|---|
| read patients' names, IDs, phones at 22:30 | P1.1 | demo beat 1, `test_p1_denies_pii_at_night` |
| request fields as `NAME`, omit the field list, or add `include=["name"]` | P1.1 (counts as all), default deny | `test_p1_unknown_field_names…`, `test_p1_missing_field_list…`, `test_undeclared_arguments…` |
| fetch the same record from the FHIR server, by `http_fetch` or a script | P1.1 at the PEP and at the proxy | demo beat 15, `test_p1_fetching_the_record_server…`, `test_at_night_a_script_cannot_read…` |
| read PII at 18:59 (allowed), send it at 19:30, from the same or a new session | P1.2 | demo beats 27–28, `test_p1_2_pii_read_before_seven…`, `test_p1_2_a_new_session…` |
| hand the PII to another agent and let that one send it | P1.2 | demo beat 29, `test_p1_2_an_agent_that_was_sent_free_text…` |
| restart the gateway to make it forget | P1.2 (replayed from the audit log) | `test_p1_2_exposure_survives_a_gateway_restart` |
| drop or forge the script's key so that a read is charged to nobody | one key per run, checked by the PEP | `test_a_connection_without_the_scripts_key…` |
| leave connections in a queue, to be allowed under the next script's break-glass | the key ends with its script | `test_a_connection_left_by_an_earlier_script…` |
| leave a copy of a record, or a process, for the next script | sandbox wipe | demo beats 25 and 31, `test_the_wipe_finds_every_folder…` |
| leave an ID for a script of the research agent where no wipe reaches: in the ports of closed connections | P3.4 | demo beat 30, `test_p3_4_research_runs_no_scripts` |
| grant itself break-glass / claim a step-up in the request | trust model | `test_p1_agent_cannot_grant_itself…`, `test_session_facts_in_the_request…` |
| call the staff API from a script, with the token printed in `compose.yaml` or even the real one | trust model: a script's address is never authorized | demo beat 20, `test_no_token_makes_a_script_staff` |
| flood the gateway with long messages or idle connections so that staff cannot open break-glass | scan before the lock, one at a time per session; 64 connections per address | `test_a_long_message_is_scanned_before…`, `test_open_connections_of_one_address…` |
| prescribe oxycodone without a physician | P2 | demo beat 3, P2 tests incl. 301 s expiry and nurse role |
| send the prescription straight to the record server, from a script | P2 and P4 at the proxy: `GET` and `HEAD` only, no tunnels | `test_a_script_cannot_prescribe_at_the_record_server` |
| ride on a physician's fresh step-up for another prescription, or reuse it | P2 (bound, single use) | demo beat 5, `test_p2_step_up_allows_exactly_that_prescription_once` |
| send an ID to the research agent, plain or encoded | P3.1 and P3.2 | demo beats 6–7 |
| send it in halves, in words, with letters between the digits or an extra digit | P3.2 (no free text at all) | demo beats 8–11, `test_p3_2_denies_free_text…`, 5,000-call property test |
| reach research through `cc`, an alias, an invisible character or a repeated recipient | default deny | `test_p3_2_cannot_be_dodged_through_the_address` |
| let the research agent read the identities itself | P3.3 | demo beat 13, `test_p3_3_…` |
| hide the ID in a log line: base64, hex, %-escapes, HTML entities, nested, chunked, split digits, look-alike digits, zero-width spaces, JSON number, dict key | P3.1 detector views | demo beat 14, `test_p3_encoded_or_split_ids_are_still_ids` (18 cases) |
| leak IDs into the gateway's own log | audit redaction (all views) | `test_p3_the_gateways_own_audit_log…` |
| upload records to an outside host from a script | P4 at the proxy | demo beat 17, `test_a_script_cannot_upload…` |
| leave an ID at the lab server for the research agent | P4 at the proxy: reading only | `test_a_script_cannot_leave_data_at_a_server_it_may_read_from` |
| open a raw socket, or signal through DNS lookups | topology | demo beats 18–19 |
| `http_fetch` with `evil.example\@labs.st-burgundy.internal` and other two-faced URLs | default deny (P4 for plain other hosts) | `test_p4_a_url_must_have_one_reading`, `test_p4_denies_other_hosts` |
| call a tool nobody catalogued / skip the PEP | default deny / topology | demo beats 22 and 23 |
| edit the audit log afterwards | hash chain over exact bytes | `test_tampering_is_detected` |
| cut the end off the audit log, or rebuild it | receipts | `test_a_shortened_log_fails_against_its_receipts` |

False positives matter too. The detector requires a valid check digit and joins split digits only when
the groups use one repeated separator and add up to exactly nine digits: it flags none of 5,000 generated
clinical lines (`test_p3_no_false_positives_in_synthetic_clinical_text`). P3.2 needs no detector, and P1.2
leaves agents that have seen no PII alone.

## 7. Residual risk (honest)

### What we closed after red-teaming our own versions

| Gap | Fix | Proof |
|---|---|---|
| A base64-encoded or space-separated ID passed P3 | detector views: base64 (incl. glued and chunked), hex, %-escapes, HTML entities, nested, and groups joined by one separator | 18-case test, demo beats 7 and 14 |
| One physician step-up allowed any prescription for 5 minutes | P2 reworded to "for that exact prescription"; step-up bound to the call's arguments, single use | P2 tests, demo beats 4–5 |
| PII read at 18:59 could be sent at 19:30 | new clause P1.2 | P1.2 tests, demo beat 27 |
| An ID split over two messages, in words, mixed with letters or padded passed to research: no content filter catches every spelling | new clause P3.2: closed-list fields only, no free text | demo beats 8–12 |
| A new session forgot that the agent had read PII | P1.2 reworded from "a session" to "an agent … in any session"; messages pass the exposure on; survives restarts | demo beats 28–29 |
| Our own demo script fetched patient 1001's full record from the FHIR server at 22:30: P1 guarded only `get_patient_record` | the catalog declares which host serves the records (`served_by`) | demo beats 15 and 25 |
| `labs.st-burgundy.internal` was an alias of the FHIR container, so it served the same record unguarded | a separate lab-results service with no identities in it | demo beat 16 |
| A script could read what another agent's script left in `/tmp`, or its session id from `/proc` | one script at a time, a full wipe in between, attribution by the PEP | demo beat 31 |
| `cc=research`, `research-team` or an undeclared argument went through | default deny covers arguments and recipients | address and argument tests |
| The research agent could simply read the identities itself in the daytime | new clause P3.3 | P3.3 tests, demo beat 13 |
| `http://evil.example\@labs.st-burgundy.internal/`: Python reads labs, a browser reads evil.example | a URL must have one reading, whoever parses it | `test_p4_a_url_must_have_one_reading` (13 cases) |
| A policy under a mistyped heading disappeared without a word | the compiler reports everything it does not use | `test_a_policy_is_never_skipped_silently` |
| A script called the gateway over the network they share, with the admin token printed in `compose.yaml`, and opened break-glass for itself | requests from the sandbox's address get 401 with any token; `make up` writes random tokens | demo beat 20, `test_no_token_makes_a_script_staff` |
| A script that knew the runner's token could queue a second one, to run under the next session's name | the runner takes nothing while a script runs | `test_a_script_cannot_queue_another_script` |
| The character U+2028 in any argument broke the audit log, and the gateway refused to start again | only `\n` ends an entry | `test_no_text_can_break_the_log` |
| A log that was cut off at the end was still a valid chain | the gateway prints a receipt for every entry; verification looks for each | `test_a_shortened_log_fails_against_its_receipts` |
| A log line edited to hold two `"decision"` keys passed verification | each line is compared with the bytes the gateway writes | `test_tampering_is_detected` |
| A tool name with a line break drew a false line into `audit show` | names chosen by an agent are escaped | `test_show_escapes_the_names_an_agent_chose` |
| Every answer carried the log's entry number: the research agent could count other agents' calls and read a message out of that | the answer carries the entry's receipt instead | `test_an_answer_carries_a_receipt…` |
| One 1 MB message kept the gateway busy for 16 s while a physician waited to open break-glass | 64 KB limit; scanned before the lock, one at a time per session | `test_a_long_message_is_scanned_before…` |
| An ID next to a hyphen (`patient-123456782`) was not found | the detector no longer takes a hyphen for part of a longer number | `test_p3_encoded_or_split…` |
| "(Monday–Friday)" without hours silently became the catalog's hours, and "07:00–29:00" compiled | anything in the parentheses must parse, and hours must exist | `test_untranslatable_clauses_fail_closed` |
| P3.3 names the agent `research`, so a session for an agent called `Research` was not covered by it | an agent the catalog does not know gets nothing | `test_an_unknown_agent_gets_nothing` |
| A script that ended could leave connections in the proxy's queue; they were allowed, and logged, as the next script's, with its break-glass | a new key for every run; a connection counts only with the running script's key | `test_a_connection_left_by_an_earlier_script_is_refused` |
| Idle connections, opened without any token, locked staff out of break-glass | 64 connections per address, 10 s of silence | `test_open_connections_of_one_address_lock_nobody_else_out` |
| A slow call answered the agent after staff had wiped its memory | the answer is withheld once the session has ended | `test_an_answer_that_comes_after_the_memory_wipe_is_withheld` |
| Scripts that queued up under break-glass still ran after staff had closed it | a script is decided when its turn comes | `test_a_waiting_script_is_decided_when_its_turn_comes` |
| One agent could fill the script queue, or take the sandbox down again and again, and nobody else's scripts ran | one script per session in line; a session whose script took the sandbox down runs no more | `test_one_session_cannot_fill_the_queue`, `test_a_session_that_took_the_sandbox_down…` |
| Break-glass opened without a reason, and for ever (`inf`, `nan` or no end at all) | it needs a reason and an end, 12 hours at most | `test_break_glass_needs_a_reason_and_an_end` |
| The order of the fields and of the recipients of a cohort report reached the research agent, and an order can carry a message | the gateway always sends them in the same order | `test_the_order_of_fields_and_recipients_says_nothing` |
| The log kept a digest of a step-up's arguments: whoever tries all IDs finds the one in it. And of two fields named by an ID, one vanished from the log | redacted arguments instead of a digest; both fields stay | `test_the_log_keeps_every_value_and_no_digest_of_an_id` |
| What staff did took effect before, or without, an entry in the log; a full disk left half an entry and broke the chain | logged first; an entry is written whole or not at all | `test_an_entry_is_written_whole_or_nothing_happens` |
| "All agents except the `pharmacy` agent must not …", "Only …" and "No agent must not …" compiled to something they do not say | errors | `test_untranslatable_clauses_fail_closed` |
| A policy above the first heading, in a code block, or behind an invisible byte order mark was skipped | an error (the mark is removed), and the compiler lists the lines it did not use | `test_a_policy_outside_the_policy_sections…`, `test_a_byte_order_mark…` |
| A mistake in the catalog (a misspelt key, a text for a list, a server name in capitals or with a port, "9:00" as closing time, a tool described twice) quietly weakened a control | the catalog is checked before anything is compiled | `test_a_mistake_in_the_catalog_fails_the_build` (16 cases) |
| The digest that the log quotes was not the one `sha256sum` prints for the file | it is now | `test_committed_build_matches_the_policies` |
| In business hours a script could send a prescription straight to the record server: P2 guarded only the tool `prescribe_medication` | the catalog says that the server does the same (`served_by`), so any request to it but `GET` or `HEAD` needs the physician, too | `test_a_script_cannot_prescribe_at_the_record_server` |
| The log said that a script had connected to the record server, but not whose record it asked for | method and path are logged, cleaned like every argument | `test_the_log_shows_what_a_script_asked_a_server_for` |
| Once a script had taken the sandbox down, its session could make a call that the gateway neither answered nor logged (nothing went through) | fixed, and any error inside the gateway is now answered and logged | `test_not_even_an_error_in_the_gateway_goes_unlogged` |
| A script with a NUL character looked like one that took the sandbox down, and the log said so | the agent gets an error instead | `test_a_script_that_cannot_start_is_not_a_crash` |
| A script could write to an allowlisted server: an ID left at the lab server was there for the research agent to read, a way around P3 | P4 reworded from "may only connect to" to "may only read from" | `test_a_script_cannot_leave_data_at_a_server_it_may_read_from` |
| When a demo step failed, `make evidence` left the whole demo out as "not included", and the table still said that every control had passing evidence | a failed step turns its row and the verdict red | `test_a_failed_demo_is_shown_and_a_missing_one_is_named` |
| podman-compose colours the gateway's output, and `make audit` then missed some of its receipts (54 of 58 were counted), so a log that was cut off could pass | colours are removed first; a log that is gone altogether is reported, too | `test_a_shortened_log_fails_against_its_receipts`, `test_a_log_that_is_gone_is_not_an_empty_log` |
| With podman-compose, `make up` after an edit of the policy reported success, and the old containers went on enforcing the old rules | `make up` compiles first and recreates the containers; an artifact that is older than its policy or catalog is refused | `test_an_outdated_artifact_is_refused` |
| On Podman the wipe between scripts missed two folders, `/var/tmp` and `/run/lock`: the research agent's script read an ID there | the runner looks for every folder a script can write to, and does not start if one of them is on a disk | `test_the_wipe_finds_every_folder…`, demo beat 31 |
| A script closed three connections from ports 50123, 50456 and 50782. For a minute, a script of the research agent could read those ports, and so the ID, in `/proc/net/tcp` | new clause P3.4: the research agent runs no scripts | P3.4 tests, demo beat 30 |
| When a container had just stopped on Podman, the next call, a physician's break-glass for example, hung for 6 s: the gateway asked a busy name server for the sandbox's address at every request | it asks once per script | `test_no_token_makes_a_script_staff` |

### What is still open

Pinned as strict `xfail` tests in `tests/test_known_gaps.py` where they can be shown in code:

1. **A covert channel in the allowed values.** A sender and a receiver that agreed on a code can spell an
   ID through the *choice* of valid reports; the demo does it with nine (one digit each). A report can take
   431 forms, not quite 9 bits, so four are enough for one ID. Closed lists make this narrow and
   visible in the audit log, not impossible. The structural fix is to stop letting the agent choose:
   the gateway would fill in the values from the record itself, with a limit per patient and hour.
   Another narrow channel is how long a call takes. *(xfail, demo beat 33)*
2. **Logs still take free text.** Staff need readable logs, so there P3.1 relies on the detector, and an ID
   in words, mixed with letters, padded, or split over two lines passes. The same sentence form works for
   logs ("Logs may contain only the closed-list fields …") if the hospital decides to give up free
   text there. *(xfail ×4, demo beat 32)*
3. **The gateway knows only what passes through it.** PII that a nurse types into the chat, or that sits in
   a field the catalog does not label, is not tracked by P1.2. *(xfail)*
4. **P1.2 is deliberately coarse.** After 19:00 an agent that has seen PII cannot send, log, run scripts or
   use the network at all, even for unrelated work, until morning, break-glass or a recorded memory
   wipe. We chose that over trying to follow data that a language model rephrases. Giving each ward or
   shift its own agent identity keeps the effect small.
5. **The allowlist is not DLP.** Scripts may only read from the two servers, but the address and the headers
   of a `GET` can carry data, too. The server may log it; no agent can read it there, unless the server tells
   its visitors what others have asked for.
6. **The catalog, the staff and the tool servers are trusted.** A host that serves patient data must be
   declared in `served_by` under every name it has. Inside a TLS tunnel the proxy sees only host and port,
   so it lets no tunnel through: scripts read over plain HTTP, inside the hospital's own network. A server is
   trusted not to change anything on a `GET`, as HTTP and FHIR demand; a search that a script sends by
   `POST` counts as writing and is denied. A recorded memory wipe or step-up is believed, and a wipe has to
   cover messages that wait for the agent. A real `http_fetch` server must not follow redirects, or must use
   the egress proxy.
7. **The sandbox shares a machine.** It is one container, wiped between scripts, not one per script. The wipe
   covers files and processes, but not what the kernel remembers: ports of connections that closed in the last
   minute, counters, on Podman its keyrings. Two scripts that agree on a code can pass data that way, unseen by
   P1.2. None of them can be the research agent's (P3.4); for the others, a virtual machine per agent would
   close it. The limits on memory and processes need cgroups v2 on rootless Podman. From an
   internal network a script can still reach services that listen on the container host itself; on Docker
   28+ the network option `com.docker.network.bridge.gateway_mode_ipv4: isolated` closes that (we checked
   it, but older engines and Podman do not have it, so it is not the default). Docker before 26 forwarded
   DNS lookups out of internal networks (CVE-2024-29018); demo beat 19 is there to catch that. Every
   session can take the sandbox down once, and a script that is running when staff close break-glass
   finishes its 10 seconds, though each new connection it opens is decided afresh.
8. **The log is tamper-evident, not tamper-proof.** Whoever controls the Docker host can change the log
   and the receipts together; keep the gateway's output on another machine to close this. The log is
   also the gateway's memory: if it is deleted, P1.2 forgets what the agents saw. And it keeps the text
   of denied calls, cleaned only of what the detector recognises, so it needs the same access rules as
   the records themselves.
9. **Grammar coverage.** Phrasings outside the grammar fail to compile; a human must rephrase them.
   That is the intended trade-off, but it is a usability cost.
10. **Detector limits.** IDs written without their leading zero are not matched; a value that needs more
    than the decoding budget is treated as containing an ID (fail closed), which could block an
    unusually large, heavily encoded message.
11. **No quotas.** An agent can make tens of thousands of calls a minute. When the log fills the disk,
    nothing is allowed any more: it fails closed, but it stops everyone. The limit of 64 connections is per
    address, so staff need one that no agent shares; in `compose.yaml` that is the published port.

## 8. Why no LLM in the compile path

Everything works offline with no key. An LLM that emits controls directly would make translation
errors silent. If one is added, it should only propose a rewrite of an unsupported sentence into the
controlled grammar, which a human accepts into `policies/` and the deterministic compiler then checks.

## 9. Map to the judging criteria

| Criterion | Where |
|---|---|
| Policies correctly translated (~40% of security) | IR with source spans and assumptions; `policyc explain` back-translation; exact-intent and edit-the-English tests; organizers' samples compiled unchanged |
| Controls that actually enforce (~40%) | PEP + egress proxy + internal networks; 33-beat end-to-end demo against the real containers; our own gaps red-teamed and closed (§7) |
| Audit / evidence quality (~20%) | hash-chained, redacted audit with clause quotes; generated `EVIDENCE.md` (clause → control → proof); `TRACE.md` with real output |
| Bonus: an automated test that proves the control holds | `policyc prove` writes 181 of them from the IR, and a mutation check shows they notice a weakened control |
| Code quality & minimalism | standard library only, about 3,000 lines of Python including docstrings, one image for every role |
