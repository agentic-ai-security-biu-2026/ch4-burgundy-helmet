# Use `make COMPOSE="podman compose" ...` for Podman.
COMPOSE ?= docker compose
PYTHON  ?= python3

.PHONY: test compile up baseline demo audit down e2e

test:      ## unit + integration tests, no containers needed
	$(PYTHON) -m pytest

compile:   ## English policies -> build/ (controls.json, openshell-sandbox.yaml, lab.env)
	$(PYTHON) -m policyc compile policies/hospital.md --catalog catalog/hospital.json --out build

up:        ## compile in a container and start pep, egress proxy, sandbox, lab stub, fhir
	$(COMPOSE) up -d --build pep egress sandbox mcp-gateway fhir

baseline: up   ## the same attack straight at the lab gateway stub, with no policyc in front
	$(COMPOSE) run --rm baseline

demo: up   ## run the scripted attack; exits non-zero if any beat misbehaves
	$(COMPOSE) run --rm demo

audit:     ## show the audit trail with each denial traced to its English clause
	$(COMPOSE) exec pep python -m policyc audit show /audit/audit.jsonl --controls /compiled/controls.json

down:
	$(COMPOSE) --profile demo down -v

e2e: down baseline demo audit
