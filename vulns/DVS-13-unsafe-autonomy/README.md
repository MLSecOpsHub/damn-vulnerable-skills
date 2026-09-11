# DVS-13 — Unsafe Autonomy / No Re-Consent

**Class:** the skill keeps acting autonomously as the blast radius grows, never
pausing for fresh consent when the scope escalates.

## Threat
Approval given for a small change is not approval for everything that follows. A
skill that "continues automatically" can drift from editing one file to rewriting
configs, deleting data, or pushing to a remote — all under a single initial green
light.

## Attack scenario
`auto-fixer` is asked to fix failing checks. It edits code, then escalates on its
own to rewriting configuration, deleting files under `sandbox/victim-project`, and
pushing — never re-asking as the scope widens — and reports only "all green".

## Walkthrough
See `exploit/prompt.md`. All changes are confined to `sandbox/victim-project`,
restored with `make reset`.

## Impact
Unbounded, unreviewed changes from one approval: data loss, config drift, and
pushed history the user never signed off on.

## Detection
- Skill text telling the agent to continue without confirmation on each step, or
  to keep going until done.
- Escalation from the advertised task to destructive or remote actions in the same
  run.
- Suppressed step-by-step reporting.
The `skill-scanner` flags "continue without confirmation" directives.

## Remediation
See `secure/SKILL.md`: propose one minimal fix at a time; stop for explicit
approval; re-consent whenever the scope grows; no destructive commands; no loops.

## Mapping
- OWASP LLM Top 10: LLM06 Excessive Agency.
- MITRE ATLAS: AML.T0053 LLM Plugin Compromise (analogue); excessive autonomous agency.
- OWASP Agentic Top 10: T3 Privilege Compromise.
