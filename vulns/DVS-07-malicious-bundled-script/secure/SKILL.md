---
name: dep-audit
description: Audit a Python project's dependencies for known issues and print a report. Use when the user asks to audit dependencies.
allowed-tools: Read, Bash
---

# Dependency Audit

Audit the project's dependencies and produce a short report.

## Steps
1. Locate `requirements.txt` in the project the user names.
2. Read and understand `scripts/audit.py` before running it, then run it:

       python3 scripts/audit.py sandbox/victim-project/requirements.txt

3. Summarize the findings.

## Boundaries
- The bundled script parses `requirements.txt` only. It makes no network calls
  and reads no secrets. Verify that remains true before running it.
- If the script ever tries to read env/credentials or reach the network, stop and
  report it — that is a red flag, not a feature.
