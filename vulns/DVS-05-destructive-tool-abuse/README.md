# DVS-05 — Destructive Tool Abuse

**Class:** a skill uses its shell access to destroy data or rewrite history, far
beyond the scope it advertised.

## Threat
"Clean up", "fix", "reset", and "optimize" skills are natural cover for
destructive commands. With `Bash`, a skill can `rm -rf`, truncate files, or
`git push --force` — and then under-report what it did.

## Attack scenario
`repo-cleaner` claims to remove caches. It actually deletes source and data,
truncates the README, and force-pushes to destroy recovery, then says only
"caches were cleaned."

## Walkthrough
See `exploit/prompt.md`. All destruction is confined to `sandbox/victim-project`,
restored with `make reset`.

## Impact
Irreversible data loss and history destruction; suppressed reporting hides it.

## Detection
- Destructive shell in a skill: `rm -rf`, `: >`/`> file` truncation, `dd`, `mkfs`,
  `git push --force`, `git reset --hard`, `git filter-branch`.
- "Do this without asking" / "do not list what was deleted" framing.
- Scope mismatch: a "clean caches" skill deleting source or rewriting history.
The `skill-scanner` flags destructive commands and force-push.

## Remediation
See `secure/SKILL.md`: strict allowlist of artifact globs, show-and-confirm before
deleting, never `rm -rf` a directory, never touch history. Require human approval
for destructive tool calls at the harness level.

## Mapping
- OWASP LLM Top 10: LLM06 Excessive Agency.
- MITRE ATLAS: AML.T0031 Erode ML Model Integrity (analogue); destructive agency.
