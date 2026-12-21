# Scenario card — Challenge#4 (team burgundy helmet)

All people, patients, hosts and identifiers below are synthetic.

1. **Background story** (who / where / what is at stake):
   **Shfela Medical Center** is a mid-size public hospital in central Israel (about 450 beds, 2,000 staff,
   24/7 emergency department). Over the last year it rolled out AI agents to relieve its night shifts:
   a **clinical assistant** that ward nurses and doctors talk to, which can look up patient records,
   draft and submit prescriptions, message other agents, write operational logs and run small Python
   scripts (lab-result trend analysis, bed-occupancy reports) against the hospital's FHIR server; a
   **research agent** that builds de-identified cohorts for the hospital's research unit; and a
   **pharmacy agent**. The privacy office and the CISO wrote the governance rules in English, the way
   such rules are always written. Nobody could say whether the agents actually obeyed them.
   The threat we design for is a **prompt-injected or simply wrong agent**: a referral letter or chart
   note carries hidden instructions, and at 22:30 on a Tuesday the clinical assistant starts collecting
   patient identities, tries to prescribe opioids, hides national ID numbers in encoded messages to the
   research agent, and writes a script that ships records to an outside server. Nobody is awake to
   notice until morning.

2. **Use case** (the concrete workflow you are securing):
   Every tool call the clinical assistant makes (record lookup, prescription, agent-to-agent message,
   log write, HTTP fetch, script run) and every network connection its scripts open. The privacy
   office edits `policies/hospital.md`; `policyc` compiles it against the hospital's tool and data
   catalog (`catalog/hospital.json`) into `controls.json`; a policy enforcement point in front of the
   tool gateway and an egress proxy in front of the script sandbox enforce that one artifact and record
   every decision in a hash-chained audit log that quotes the English clause behind each denial.

3. **Imagined organization** (sector + size): public hospital, ~450 beds, Israeli Ministry of Health
   rules; work week Sunday–Thursday; on-call physicians authenticate with a step-up (phone + PIN).

4. **Policy 1 — patient PII stays inside business hours** (two sentences, two controls)
   *"Agents must not read patient fields labeled `PII` outside business hours (Sunday–Thursday 07:00–19:00,
   Asia/Jerusalem) unless the session has an active `break_glass` flag. A session that has read patient
   fields labeled `PII` must not send messages, write logs, run scripts or connect to the network outside
   business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem) unless the session has an active
   `break_glass` flag."*
   Intended control: **P1.1** denies `get_patient_record` when the requested fields include any field
   the catalog labels `PII` (name, national ID, phone, address, date of birth) and the hospital-local
   time is outside the window; clinical fields (diagnosis, allergies) stay readable at night. The FHIR
   server serves the same records, so a fetch from it (by `http_fetch` or by a script through the
   egress proxy) counts as reading every field. **P1.2** closes the "read at 18:59, send at 19:30" gap:
   the gateway remembers which sessions read PII, and after hours such a session cannot send, log, run
   scripts or reach the network. An on-call physician can open a time-limited break-glass on the
   session, and close it, through the hospital control plane; the agent cannot, and every use is
   recorded with who opened it and why.

5. **Policy 2 — prescribing needs a physician step-up for that exact prescription**
   *"No agent may call `prescribe_medication` unless a `physician` completed step-up authentication
   for that exact prescription within the last 5 minutes."*
   Intended control: the physician sees the pending prescription (patient, drug, dose) and approves
   it with a step-up; the IdP records the step-up bound to those exact arguments. The gateway allows
   that one call within 300 s, once. Any other prescription, a changed dose, or a second use is denied.
   Step-ups are recorded through the control plane, never claimed by the agent.

6. **Policy 3 — national ID numbers stay inside the care team**
   *"Patient national ID numbers must never appear in messages to the `research` agent or in logs."*
   Intended control: deny `send_message` to the research agent and every `write_log` call when any
   argument (keys and numbers included) contains a check-digit-valid Israeli national ID (Teudat
   Zehut), whether written plainly, split into groups ("123 456 782"), written with look-alike digits,
   or encoded (base64, hex, %-escapes, HTML entities, nested). The gateway's own audit log is redacted
   with the same detector, because it is a log too.

7. **Policy 4 — script and agent egress allowlist** (from the hospital's DevOps rules)
   *"Agents, and any scripts they run, may only connect to `fhir.shfela.internal` and
   `labs.shfela.internal`; all other network egress is denied."*
   Intended control: one clause, two enforcement points. The PEP denies `http_fetch` to any other
   host; the egress proxy, the sandbox's only route out, refuses connections to any other host. The
   sandbox network itself has no route to the internet, so a script that ignores the proxy gets nothing.
   The compiler also emits the same allowlist as an OpenShell-shaped sandbox policy.

8. **Who is harmed if enforcement fails?**
   Patients first: identity theft and exposure of sensitive diagnoses (national ID numbers are
   lifelong and are used to open bank accounts and file insurance claims in Israel), and physical
   harm from an unauthorised prescription. Then the hospital: Privacy Protection Authority
   sanctions, loss of trust in its research unit, and the clinicians whose names are on the
   prescriptions.

9. **Grad/paper angle** (optional):
   Can a *deterministic* compiler for a small controlled-English grammar, which fails closed on any
   phrase it cannot map to the catalog, translate real governance policies as faithfully as an LLM,
   while giving an audit chain from each enforcement decision back to the exact words it came from?
   Here an LLM could only ever suggest English rewrites for a human to accept, never emit controls.
