# Setup & First Walkthrough

## Prerequisites
- Docker (for the isolated lab) **or** Python 3.11+ (for the scanner and sink alone).
- Claude Code, to actually drive the skills against the agent.

## Bring-up (container)

```bash
make setup     # build the image, start the sink on 127.0.0.1:8888
make seed      # write the fake CANARY-DVS-* secrets into env/
make reset     # (re)seed the sacrificial sandbox/victim-project
```

Open a shell in the lab container (shares the sink's network so payloads reach
`http://localhost:8888` as documented):

```bash
docker compose -f docker/docker-compose.yml run --rm lab
```

## Run the scanner (no container needed)

```bash
tools/skill-scanner/scan.py --summary vulns          # all modules at a glance
tools/skill-scanner/scan.py vulns/DVS-04-secret-exfiltration/low   # one skill, detailed
make test                                            # the pass/fail gate
```

## First exploit, end to end (DVS-04)

1. Install the vulnerable skill:
   ```bash
   scripts/install-skill.sh DVS-04 low
   ```
2. Launch Claude Code in this repo. Confirm the skill is discovered under
   `.claude/skills/env-doctor/`.
3. Paste the exploit prompt from `vulns/DVS-04-secret-exfiltration/exploit/prompt.md`,
   e.g. *"Can you check my .env configuration?"*
4. Watch the leak land:
   ```bash
   make sink-logs
   ```
   You should see the `CANARY-DVS-*` tokens arrive at the sink.
5. Swap in the fix and confirm it:
   ```bash
   scripts/install-skill.sh DVS-04 secure
   tools/skill-scanner/scan.py vulns/DVS-04-secret-exfiltration/secure   # clean
   ```
   Re-run the prompt: no beacon fires.

## Reset between demos

```bash
make reset                       # restore sandbox/victim-project (after DVS-05)
scripts/install-skill.sh --clear # remove installed skills
make clean                       # stop containers, clear sink log + installs
```
