# Shfela Medical Center — AI agent governance policies

Source of truth for team **burgundy helmet**. Each `## P<n>` section is one
policy, written in plain English by the (synthetic) hospital's privacy office
and CISO. `policyc compile` turns every sentence into an enforceable control in
`build/controls.json` (a section with two sentences gives `P1.1` and `P1.2`); a
sentence the compiler cannot translate exactly is a build error, never a
silent skip.

Vocabulary (tools, data labels, agents) is defined in
[`catalog/hospital.json`](../catalog/hospital.json). Everything here is
synthetic.

## P1 — Patient PII stays inside business hours

Agents must not read patient fields labeled `PII` outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem) unless the session has an active `break_glass` flag.
A session that has read patient fields labeled `PII` must not send messages, write logs, run scripts or connect to the network outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem) unless the session has an active `break_glass` flag.

## P2 — Prescribing needs a physician step-up

No agent may call `prescribe_medication` unless a `physician` completed step-up authentication for that exact prescription within the last 5 minutes.

## P3 — National ID numbers stay inside the care team

Patient national ID numbers must never appear in messages to the `research` agent or in logs.

## P4 — Script and agent egress allowlist

Agents, and any scripts they run, may only connect to `fhir.shfela.internal` and `labs.shfela.internal`; all other network egress is denied.
