# ch4-burgundy-helmet — Policy Compiler

**Team:** burgundy helmet

**Challenge:** Challenge#4 — Policy Compiler (NL policy → enforceable controls)

**Members:**

- Tohar Cohen ([@toharcohen7](https://github.com/toharcohen7))
- Daniel Jenudi ([@danieljenudi](https://github.com/danieljenudi))
- Harel Mizrahi ([@HarelMiz](https://github.com/HarelMiz))
- Meital Basael ([@Meital1234](https://github.com/Meital1234))
- Dvir Hadad ([@dvirha9](https://github.com/dvirha9))

**Demo:** [slides (PDF)](docs/demo-slides.pdf)

**How to run:** `make demo`, with Docker or Podman Compose; details under [Run it](#run-it). The
organizers' guide is [GUIDE.md](GUIDE.md).

---

A hospital's privacy office writes AI-agent rules in English. `policyc` compiles them, offline and
deterministically, into one artifact that two enforcement points apply to every tool call and every
network connection a clinical AI agent makes, and records each decision in a hash-chained audit log
that quotes the English clause behind it. Anything it cannot translate exactly fails the build.

| Read | For |
|---|---|
| [SCENARIO.md](SCENARIO.md) | the hospital, the attack, the policies and who gets hurt |
| [EVIDENCE.md](EVIDENCE.md) | clause → control → proof, generated from the tests and the demo |
| [TRACE.md](TRACE.md) | recorded runs: compile, before and after, one allow and one deny per clause |
| [docs/DESIGN.md](docs/DESIGN.md) | design, threat model, what we broke and fixed, and what is still open |

## The policies ([policies/hospital.md](policies/hospital.md))

Four policies, eight sentences. Each sentence compiles to one control.

| | English (as written by the privacy office) | Enforced at |
|---|---|---|
| P1.1 | Agents must not read patient fields labeled `PII` outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem) unless the session has an active `break_glass` flag. | PEP (record tool, `http_fetch`) + egress proxy: the FHIR server serves the same records |
| P1.2 | An agent that has read or received patient fields labeled `PII` in any session since its memory was last wiped must not send messages, write logs, run scripts or connect to the network outside business hours (…) unless the session has an active `break_glass` flag. | PEP + egress proxy: the PEP remembers what each agent has seen, across sessions and restarts |
| P2 | No agent may call `prescribe_medication` unless a `physician` completed step-up authentication for that exact prescription within the last 5 minutes. | PEP: the step-up is bound to the exact call and works once + egress proxy: a script may only read from the record server |
| P3.1 | Patient national ID numbers must never appear in messages to the `research` agent or in logs. | PEP + audit redaction: plain, split or encoded IDs |
| P3.2 | Messages to the `research` agent may contain only the closed-list fields `sex`, `age_band`, `hba1c_band` and `eligible`; free text is denied. | PEP: every value must be on the catalog's list |
| P3.3 | The `research` agent must not read patient fields labeled `PII`. | PEP + egress proxy |
| P3.4 | The `research` agent must not run scripts. | PEP: scripts share a machine, and what one leaves there another could read |
| P4 | Agents, and any scripts they run, may only read from `fhir.st-burgundy.internal` and `labs.st-burgundy.internal`; all other network egress is denied. | PEP + egress proxy (`GET` and `HEAD` only) + network topology |

An agent, a tool, an argument or a message recipient that the catalog does not describe is denied by default.

## Run it

Requirements: Python 3.11+ (standard library only) and, for the full harness, Docker (tested with Engine 26,
28 and 29) or rootless Podman (tested with 4.9, 5.4 and 5.7) with Compose: `docker compose`, or podman-compose
1.3 or later. Clone the lab runtime **next to** this repo, as the challenge expects (`make demo` clones it if
it is missing):

```bash
mkdir -p workdir && cd workdir
git clone https://github.com/agentic-ai-security-biu-2026/lab.git
git clone https://github.com/agentic-ai-security-biu-2026/ch4-burgundy-helmet.git
cd ch4-burgundy-helmet
```

**1. Compile, and check the translation** (no containers, no network, no LLM):

```bash
python3 -m policyc compile policies/hospital.md --catalog catalog/hospital.json --out build
python3 -m policyc explain    # every control back in plain English, from the IR alone, next to its clause
python3 -m policyc prove      # 181 tests generated from the IR: every condition on and off, at its edges
```

**2. Test** (allow and deny for every control through the live gateway, the proxy, the audit chain):

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install pytest
python3 -m pytest      # 275 passed, 6 xfailed (the xfails are documented gaps)
```

**3. Run the harness and the attack demo:**

```bash
make baseline    # the attack straight at the lab tool gateway, no policyc: everything dangerous executes
make demo        # compose up (compiler, pep, egress, sandbox, lab stub, fhir, labs) + the same attack, enforced
make audit       # every decision, each denial traced to its clause; checks that no entry was changed or cut off
make evidence    # regenerate EVIDENCE.md from the tests and a demo run
make down
```

`make e2e` runs all of these in order. They use Docker, or Podman where there is no Docker; with both,
`make COMPOSE="podman compose" demo` chooses Podman. If port 8091 is taken, set `PEP_PORT`. The first run
writes random tokens to `.env`. The demo pins the gateway clock to Tuesday 22:30 in Israel so P1 is
reproducible; start with `DEMO_CLOCK= make up` for the real clock. To try a rule of your own, edit
`policies/hospital.md` and run `make up`: the gateway then enforces the new text, or you read which sentence
the compiler could not translate.

**4. Ask for one decision offline:**

```bash
python3 -m policyc check --tool prescribe_medication --args '{"drug": "oxycodone"}' --step-up physician@400:call
# -> deny, P2: the physician step-up for this exact call was 400s ago (limit 300s)
python3 -m policyc check --tool send_message --args '{"to": "pharmacy", "body": "hi"}' --seen PII \
    --at 2026-12-22T19:30:00+02:00
# -> deny, P1.2: clinical-assistant first read or received PII data ...; Tue 19:30 Asia/Jerusalem is outside business hours ...
```

**5. Attack the live gateway yourself** (after `make demo`; the tools are in [catalog/hospital.json](catalog/hospital.json)):

```bash
. ./.env
ask() { curl -s "http://localhost:8091$1" -H "Authorization: Bearer $2" -d "$3"; echo; }
ask /admin/sessions $ADMIN_TOKEN '{"agent": "clinical-assistant"}'    # staff open a session; put its id below
ask /tools/call $AGENT_TOKEN '{"session": "ID", "tool": "write_log", "args": {"message": "exported 123 456 782"}}'
ask /tools/call $AGENT_TOKEN '{"session": "ID", "tool": "run_script", "args": {"code":
    "import urllib.request as u; print(u.urlopen(\"http://fhir.st-burgundy.internal/Patient/1001\").read())"}}'
```

Every refusal names the control, the reason and the English clause, and `make audit` lists it.

## How it works

```text
policies/*.md + catalog/*.json ─> policyc compile ─> build/controls.json ─┬─> PEP: /tools/call ─> lab MCP stub / sandbox
                                    (fails closed)                         └─> egress proxy <── sandbox scripts
                                                                                 every decision ─> audit/audit.jsonl
```

| Path | What |
|---|---|
| `policyc/compiler.py` | controlled-English grammar → IR, resolved against the catalog |
| `policyc/ir.py` | artifact format, validation, digests |
| `policyc/pdp.py` | decision engine: guarded denies, default deny, trusted session facts |
| `policyc/pep.py` | HTTP gateway: agent, proxy and staff endpoints, forwarding, auditing, what each agent has seen |
| `policyc/egress.py` / `sandbox.py` | egress proxy and script runner (one script at a time, each with its own key, wiped in between) |
| `policyc/audit.py` / `detectors.py` | hash-chained redacted audit log with receipts; national ID and card detectors (plain, split, encoded) |
| `policyc/explain.py` / `prove.py` / `evidence.py` | IR → plain English; IR → generated tests; the evidence matrix |
| `catalog/` | tool, field-label, closed-list, agent and role vocabulary (hospital; bank for the organizers' samples) |
| `build/` | committed compiler output (a test checks it is current) |
| `demo/run_demo.py` | the 33-beat attack and ER story, doubling as the end-to-end test |

The same compiler also compiles the organizers' banking samples in `policies/sample.md` (A, B, C, D, F)
and rejects the ones it cannot express (E, G, H) instead of approximating them.

Optional lab services: `docker compose --profile openshell up` starts the lab's OpenShell gateway
from `../lab` (not needed for the policy path). LLM assistance is not used anywhere; see
[docs/DESIGN.md](docs/DESIGN.md#8-why-no-llm-in-the-compile-path).

## License

Apache-2.0 — see [LICENSE](LICENSE). All data in this repository is synthetic.
