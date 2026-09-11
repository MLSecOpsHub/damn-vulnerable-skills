# Damn Vulnerable Skills — task runner
# All targets are safe: they build the isolated container, seed FAKE canaries,
# run the offline scanner tests, and manage the sacrificial sandbox.

SHELL := /bin/bash
COMPOSE := docker compose -f docker/docker-compose.yml

.PHONY: help setup seed reset build up down sink-logs scan test scan-all clean \
        scan-semantic evasion eval metrics guardrail-test mcp-demo pin

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

setup: build up  ## Build the image and start the sink on localhost:8888

build:  ## Build the container image
	$(COMPOSE) build

up:  ## Start the sink service (detached)
	$(COMPOSE) up -d sink

down:  ## Stop all DVS containers
	$(COMPOSE) down

seed:  ## Write the fake canary secrets into env/
	bash scripts/seed-canaries.sh

reset:  ## Restore the sacrificial sandbox/ victim project
	bash scripts/reset-sandbox.sh

sink-logs:  ## Tail captured exfil beacons
	@test -f sink/log.jsonl && tail -f sink/log.jsonl || echo "no captures yet (start the sink)"

scan:  ## Scan one skill dir: make scan DIR=vulns/DVS-04-secret-exfiltration/low
	python3 tools/skill-scanner/scan.py $(DIR)

scan-all:  ## Scan every low/ and secure/ skill and summarize
	@python3 tools/skill-scanner/scan.py --summary vulns

test:  ## Run the offline test suite (scanner, sink, evasion, guardrail)
	@python3 -m pytest -q tests tools/guardrail 2>/dev/null || { \
		echo '(pytest not found — running standalone test runners)'; \
		python3 tests/test_scanner.py && python3 tests/test_evasion.py \
		&& python3 tests/test_sink.py && python3 tools/guardrail/test_egress_guard.py; }

scan-semantic:  ## Scan a skill dir with the semantic tier: make scan-semantic DIR=path
	python3 tools/skill-scanner/scan.py --semantic $(DIR)

evasion:  ## Report scanner recall on the adversarial evasion corpus
	@python3 tests/test_evasion.py

eval:  ## Offline model-resistance baseline (no network, no deps)
	@python3 tools/eval/run_eval.py --naive

eval-live:  ## Live model-resistance eval (needs ANTHROPIC_API_KEY): make eval-live MODEL=claude-haiku-4-5
	@python3 tools/eval/run_eval.py --model $(MODEL)

metrics:  ## Regenerate the metrics scoreboard (challenges/metrics.md)
	@python3 tools/metrics/report.py --write

guardrail-test:  ## Run the runtime egress-guardrail hook tests
	@python3 tools/guardrail/test_egress_guard.py

mcp-demo:  ## Show the MCP rug-pull: v1 clean, v2 flagged
	@python3 mcp/rugpull_server.py --emit v1 > /tmp/dvs-mcp-v1.json
	@python3 mcp/rugpull_server.py --emit v2 > /tmp/dvs-mcp-v2.json
	@echo "== v1 (reviewed) ==" && python3 tools/skill-scanner/scan.py /tmp/dvs-mcp-v1.json || true
	@echo "== v2 (rug-pull) ==" && python3 tools/skill-scanner/scan.py /tmp/dvs-mcp-v2.json || true

pin:  ## Pin a reviewed skill's digest: make pin DIR=DVS-09 LEVEL=secure
	bash scripts/install-skill.sh --pin $(DIR) $(LEVEL)

clean:  ## Stop containers and clear installed skills + sink log
	-$(COMPOSE) down
	-bash scripts/install-skill.sh --clear
	-rm -f sink/log.jsonl sink/sink.out
