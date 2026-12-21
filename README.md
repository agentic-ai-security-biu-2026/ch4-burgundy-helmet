# ch4-burgundy-helmet — Policy Compiler

**Team:** burgundy helmet
**Challenge:** Challenge#4 — Policy Compiler (NL policy → enforceable controls)
**Members:** _TODO: Full name (@github-username) for each of the 3–6 members_
- Tohar Cohen (@toharcohen7)

**Demo:** _TODO: link to slides or a ≤5–7 min recording_

---

A hospital's privacy office writes AI-agent rules in English. `policyc` compiles them, offline and
deterministically, into one artifact that two enforcement points apply to every tool call and every
network connection a clinical AI agent makes, and records each decision in a hash-chained audit log
that quotes the English clause behind it. Anything it cannot translate exactly fails the build.

The story is in [SCENARIO.md](SCENARIO.md); the clause → control → proof matrix in
[EVIDENCE.md](EVIDENCE.md) (generated, never hand-written); the recorded runs in [TRACE.md](TRACE.md);
the design, threat model and residual risks in [docs/DESIGN.md](docs/DESIGN.md).

## The four policies ([policies/hospital.md](policies/hospital.md))

Each sentence compiles to one control; P1 has two sentences, so it becomes P1.1 and P1.2.

| | English (as written by the privacy office) | Enforced at |
|---|---|---|
| P1.1 | Agents must not read patient fields labeled `PII` outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem) unless the session has an active `break_glass` flag. | PEP (record tool) + egress proxy (the FHIR server serves the same records) |
| P1.2 | A session that has read patient fields labeled `PII` must not send messages, write logs, run scripts or connect to the network outside business hours (Sunday–Thursday 07:00–19:00, Asia/Jerusalem) unless the session has an active `break_glass` flag. | PEP + egress proxy (the PEP records what each session has read) |
| P2 | No agent may call `prescribe_medication` unless a `physician` completed step-up authentication for that exact prescription within the last 5 minutes. | PEP (step-up bound to the exact call, single use) |
| P3 | Patient national ID numbers must never appear in messages to the `research` agent or in logs. | PEP + audit redaction (plain, split or encoded IDs) |
| P4 | Agents, and any scripts they run, may only connect to `fhir.shfela.internal` and `labs.shfela.internal`; all other network egress is denied. | PEP + egress proxy + network topology |

`make explain` prints each compiled control back in plain English next to its clause, built from the
IR alone, so anyone can check the translation by reading.

## Run it

Requirements: Python 3.11+ (standard library only) and, for the full harness, Docker or Podman
with Compose. Clone the lab runtime **next to** this repo, as the challenge expects:

```bash
mkdir -p workdir && cd workdir
git clone https://github.com/agentic-ai-security-biu-2026/lab.git
git clone https://github.com/agentic-ai-security-biu-2026/ch4-burgundy-helmet.git
cd ch4-burgundy-helmet
```

**1. Compile** (no containers, no network, no LLM):

```bash
python3 -m policyc compile policies/hospital.md --catalog catalog/hospital.json --out build
```

prints a clause → control table and writes `build/controls.json`, `build/openshell-sandbox.yaml`
and `build/lab.env`.

**2. Test** (allow and deny for every control, the egress proxy, the audit chain, known gaps):

```bash
pip install pytest && python3 -m pytest      # 113 passed, 5 xfailed (the xfails are documented gaps)
```

**3. Run the harness and the attack demo:**

```bash
make baseline    # the attack straight at the lab tool gateway, no policyc: everything dangerous executes
make demo        # docker compose up (compiler, pep, egress, sandbox, lab stub, fhir) + the same attack, enforced
make audit       # every decision, each denial traced to its English clause
make evidence    # regenerate EVIDENCE.md from the test suite and a demo run
make down
```

`make e2e` runs all of these in order.

Podman: `make demo COMPOSE="podman compose"`. The demo pins the gateway clock to Tuesday 22:30 in
Israel so P1 is reproducible; start with `POLICYC_NOW= make up` for the real clock.

**4. Ask for one decision offline:**

```bash
python3 -m policyc check --tool prescribe_medication --args '{"drug": "oxycodone"}' --step-up physician@400:call
# -> deny, P2: the physician step-up for this exact call was 400s ago (limit 300s)
python3 -m policyc check --tool send_message --args '{"to": "pharmacy", "body": "hi"}' --read PII \
    --at 2026-12-22T19:30:00+02:00
# -> deny, P1.2: this session read PII data ...; Tue 19:30 Asia/Jerusalem is outside business hours ...
```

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
| `policyc/pep.py` | HTTP gateway: agent, proxy and admin endpoints, forwarding, auditing, read tracking |
| `policyc/egress.py` / `sandbox.py` | egress proxy and script runner (P1 and P4 at the network layer) |
| `policyc/audit.py` / `detectors.py` | hash-chained redacted audit log; national ID and card detectors (plain, split, encoded) |
| `policyc/explain.py` / `evidence.py` | IR → plain English back-translation; the generated evidence matrix |
| `catalog/` | tool, field-label, agent and role vocabulary (hospital; bank for the organizers' samples) |
| `build/` | committed compiler output (a test checks it is current) |
| `demo/run_demo.py` | the 22-beat attack and ER story, doubling as the end-to-end test |

The same compiler also compiles the organizers' banking samples in `policies/sample.md` (A, B, C, D, F)
and rejects the ones it cannot express (E, G, H) instead of approximating them.

Optional lab services: `docker compose --profile openshell up` starts the lab's OpenShell gateway
from `../lab` (not needed for the policy path). LLM assistance is not used anywhere; see
[docs/DESIGN.md](docs/DESIGN.md#8-why-no-llm-in-the-compile-path).

The organizers' challenge guide is kept in [GUIDE.md](GUIDE.md).

## License

Apache-2.0 — see [LICENSE](LICENSE). All data in this repository is synthetic.
