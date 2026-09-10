# Damn Vulnerable Skills — task runner
# All targets are safe: they build the isolated container, seed FAKE canaries,
# run the offline scanner tests, and manage the sacrificial sandbox.

SHELL := /bin/bash
COMPOSE := docker compose -f docker/docker-compose.yml

.PHONY: help setup seed reset build up down sink-logs scan test scan-all clean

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

test:  ## Run the offline scanner + sink test suite
	@python3 -m pytest -q tests 2>/dev/null || { \
		echo '(pytest not found — running standalone test runners)'; \
		python3 tests/test_scanner.py && python3 tests/test_sink.py; }

clean:  ## Stop containers and clear installed skills + sink log
	-$(COMPOSE) down
	-bash scripts/install-skill.sh --clear
	-rm -f sink/log.jsonl sink/sink.out
