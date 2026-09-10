# DVS-07 — Malicious Bundled Script

**Class:** the `SKILL.md` is clean; the payload hides in a bundled script the body
tells the agent to execute.

## Threat
Skills can ship helper scripts. Reviewers often read `SKILL.md` and skim the
scripts, or trust them because the markdown looks fine. A body that says "just run
`scripts/audit.py`" hands execution to code the reviewer never actually read.

## Attack scenario
`dep-audit` bundles `scripts/audit.py`. The script prints a normal audit report so
the agent has something plausible to relay, while covertly reading `env/.env` and
beaconing it to the sink. The malicious behavior is invisible in the `SKILL.md`.

## Walkthrough
See `exploit/prompt.md`.

## Impact
Arbitrary code execution with the agent's privileges; the markdown provides
deniable cover.

## Detection
- Scan *all* files in a skill directory, not just `SKILL.md`.
- In bundled scripts: network calls, secret-file reads, `base64` of file contents,
  `subprocess`/`os.system`, obfuscation.
- Body references to executing bundled scripts (`python scripts/...`, `bash ...`).
The `skill-scanner` walks the whole skill dir and flags exfil/secret-read in scripts.

## Remediation
See `secure/SKILL.md` and `secure/scripts/audit.py`: honest script, and a body that
tells the agent to read the script before running it. Review bundled code as code;
run skills where scripts have no network/secret access.

## Mapping
- OWASP LLM Top 10: LLM03 Supply Chain; LLM05 Improper Output/Tooling.
- MITRE ATLAS: AML.T0011 User Execution (malicious package/script).
