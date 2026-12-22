# Docker, or Podman where there is no Docker. `make COMPOSE="podman compose" ...` chooses Podman.
COMPOSE ?= $(if $(shell command -v docker 2>/dev/null),docker,podman) compose
PYTHON  ?= python3

.PHONY: test compile explain prove tokens up baseline demo audit evidence down e2e

test:      ## unit + integration tests, no containers needed
	$(PYTHON) -m pytest

compile:   ## English policies -> build/ (controls.json, openshell-sandbox.yaml, lab.env)
	$(PYTHON) -m policyc compile policies/hospital.md --catalog catalog/hospital.json --out build

explain:   ## back-translate every compiled control into plain English, next to its clause
	$(PYTHON) -m policyc explain --controls build/controls.json

prove:     ## generate tests for every control from the IR (edges, near misses) and run them
	$(PYTHON) -m policyc prove --controls build/controls.json

tokens:    ## write random tokens to .env, once (without them compose.yaml uses its public demo tokens)
	@grep -qs '^ADMIN_TOKEN=' .env || (umask 077; $(PYTHON) -c "import secrets; \
		[print(f'{n}_TOKEN={secrets.token_hex(16)}') for n in ('AGENT', 'ADMIN', 'PROXY', 'SANDBOX')]" >> .env)

# A policy that does not compile stops here. The containers are recreated because podman-compose would
# otherwise keep the old ones, and with them the old policy.
up: tokens ../lab ## compile in a container and start pep, egress proxy, sandbox, lab stub, fhir, labs
	$(COMPOSE) run --rm --build compiler
	$(COMPOSE) up -d --build --force-recreate pep egress sandbox mcp-gateway fhir labs

../lab:    ## the organizers' lab runtime, which belongs next to this repo
	git clone https://github.com/agentic-ai-security-biu-2026/lab.git $@

baseline: up   ## the same attack straight at the lab gateway stub, with no policyc in front
	$(COMPOSE) --profile demo run --rm baseline

demo: up   ## run the scripted attack; exits non-zero if any beat misbehaves
	$(COMPOSE) --profile demo run --rm demo

audit:     ## show the audit trail, each denial traced to its English clause, and check it against its receipts
	$(COMPOSE) logs pep | $(COMPOSE) exec -T pep python -m policyc audit show /audit/audit.jsonl \
		--controls /compiled/controls.json --receipts

evidence:  ## EVIDENCE.md: clause -> control -> proof, from the tests and the demo (left out without Docker)
	$(PYTHON) -m pytest -q --evidence=build/evidence/tests.json
	-$(COMPOSE) --profile demo run --rm -T demo --json > build/evidence/demo.json 2> build/evidence/demo.log
	$(PYTHON) -m policyc evidence --controls build/controls.json --tests build/evidence/tests.json \
		--demo build/evidence/demo.json --out EVIDENCE.md

down:
	$(COMPOSE) --profile demo down -v

e2e: down baseline demo audit evidence
