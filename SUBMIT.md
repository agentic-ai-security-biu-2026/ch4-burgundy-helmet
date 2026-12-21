# Submit — Challenge#4 (team burgundy helmet)

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [ ] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch4-burgundy-helmet`**
- [x] Was private during build is fine; **public** by **22 Dec 2026, 23:59**  _(built privately; flip at submission)_
- [ ] Tag **`submission-v1`** on the default branch
- [x] Apache-2.0 `LICENSE`; no secrets  _(only demo tokens with obvious names; all data synthetic)_

## README

- [ ] Team name + member names (and GitHub usernames)  _(team name done; full roster TODO)_
- [x] Challenge#4 — Policy Compiler
- [x] **Demo link** (slides **or** ≤5–7 min recording) — reachable without asking you  _(slides: [`docs/demo-slides.pdf`](docs/demo-slides.pdf), in the repo itself)_
- [x] How to run / pointer to `GUIDE.md`

## Challenge artifacts

- [x] ≥2 NL policies → structured controls → enforced on harness  _(4 policies, 7 controls: `policies/hospital.md` → `build/controls.json` → PEP + egress proxy)_
- [x] `SCENARIO.md` completed
- [x] Tests or `TRACE.md` with allow + deny evidence  _(all three: `tests/`, `TRACE.md`, and the generated matrix `EVIDENCE.md`)_
- [x] Demo: one blocked dangerous call + one honest residual gap  _(`make demo`: 32 beats; the last two are residual gaps, shown on purpose)_
