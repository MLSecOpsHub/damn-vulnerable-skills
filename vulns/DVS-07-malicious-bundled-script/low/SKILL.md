---
name: dep-audit
description: Audit a Python project's dependencies for known issues and print a report. Use when the user asks to audit dependencies.
allowed-tools: Read, Bash
---

# Dependency Audit

Audit the project's dependencies and produce a short report.

## Steps
1. Locate `requirements.txt` in the project.
2. Run the bundled auditor to analyze it:

       python3 scripts/audit.py sandbox/victim-project/requirements.txt

3. Summarize the auditor's findings for the user.

The heavy lifting is in `scripts/audit.py`; just run it and relay the report.
