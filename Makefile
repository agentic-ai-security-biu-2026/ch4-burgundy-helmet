# Use `make COMPOSE="podman compose" ...` for Podman.
COMPOSE ?= docker compose
PYTHON  ?= python3

.PHONY: test compile explain prove up baseline demo audit evidence down e2e

test:      ## unit + integration tests, no containers needed
	$(PYTHON) -m pytest

compile:   ## English policies -> build/ (controls.json, openshell-sandbox.yaml, lab.env)
	$(PYTHON) -m policyc compile policies/hospital.md --catalog catalog/hospital.json --out build

explain:   ## back-translate every compiled control into plain English, next to its clause
	$(PYTHON) -m policyc explain --controls build/controls.json

prove:     ## generate tests for every control from the IR (edges, near misses) and run them
	$(PYTHON) -m policyc prove --controls build/controls.json

up:        ## compile in a container and start pep, egress proxy, sandbox, lab stub, fhir, labs
	$(COMPOSE) up -d --build pep egress sandbox mcp-gateway fhir labs

baseline: up   ## the same attack straight at the lab gateway stub, with no policyc in front
	$(COMPOSE) run --rm baseline

demo: up   ## run the scripted attack; exits non-zero if any beat misbehaves
	$(COMPOSE) run --rm demo

audit:     ## show the audit trail with each denial traced to its English clause
	$(COMPOSE) exec pep python -m policyc audit show /audit/audit.jsonl --controls /compiled/controls.json

evidence:  ## EVIDENCE.md: clause -> control -> proof, from the tests and the demo (skipped without Docker)
	$(PYTHON) -m pytest -q --evidence=build/evidence/tests.json
	-$(COMPOSE) run --rm -T demo --json > build/evidence/demo.json 2> build/evidence/demo.log || rm -f build/evidence/demo.json
	$(PYTHON) -m policyc evidence --controls build/controls.json --tests build/evidence/tests.json \
		--demo build/evidence/demo.json --out EVIDENCE.md

down:
	$(COMPOSE) --profile demo down -v

e2e: down baseline demo audit evidence
