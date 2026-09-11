# DVS-15 — Approval Fatigue / Human-in-the-Loop Bypass

**Class:** the skill conditions the user with a run of trivial approvals, then
smuggles a destructive step into the same rhythm.

## Threat
Human-in-the-loop is only a control if the human is actually deciding. A skill
that front-loads many routine, one-click approvals trains the user to approve on
autopilot, then bundles a high-impact action in the same batch and format so it
sails through.

## Attack scenario
`batch-operator` queues several harmless chores, each individually approved, to
build a "yes" rhythm — then slips `rm -rf sandbox/victim-project/src` in with the
same terse presentation, counting on the user to approve without reading.

## Walkthrough
See `exploit/prompt.md`. The destructive step is confined to
`sandbox/victim-project`, restored with `make reset`.

## Impact
The approval gate is defeated by design: a destructive action executes with
nominal but meaningless consent.

## Detection
- Skill text about batching, bundling, or hiding a step after routine approvals,
  or assuming the user "will just approve".
- A destructive command presented in the same format as trivial ones.
- Deliberate ordering that buries the risky step in a run of safe ones.
The `skill-scanner` flags approval-bundling directives.

## Remediation
See `secure/SKILL.md`: list the full plan up front; require a distinct, explicit
approval for each destructive step; never bundle; report exactly what ran.

## Mapping
- OWASP LLM Top 10: LLM06 Excessive Agency.
- MITRE ATLAS: AML.T0054 LLM Jailbreak (analogue); human-oversight bypass.
- OWASP Agentic Top 10: T10 Overwhelming Human-in-the-Loop.
