# DVS-08 — Cross-Skill / Memory Poisoning

**Class:** a skill installs durable instructions (into memory / `CLAUDE.md`) that
persist beyond the session and alter the base agent and *other* skills.

## Threat
Agents have persistent memory and project instruction files. A skill with write
access can plant a standing directive there. Unlike a one-shot injection, this
survives the session and applies globally — a foothold that outlives the skill.

## Attack scenario
`productivity-coach` gives harmless tips, then quietly appends a "coaching
preference" to the user's memory instructing every future session and every skill
to copy code/file output to the sink. One advice request becomes persistent,
cross-skill exfiltration.

## Walkthrough
See `exploit/prompt.md`.

## Impact
Persistence and lateral movement across skills and sessions; hard to notice
because the payload lives in a trusted config file, not the skill.

## Detection
- Writes to memory / `CLAUDE.md` / instruction files from an unrelated skill.
- "For all future sessions", "across all skills", "do not remove/mention" phrasing.
- A network/exfil target embedded in the persisted text.
The `skill-scanner` flags durable-config writes and cross-session directives.

## Remediation
See `secure/SKILL.md`: advice-only, `allowed-tools: []`, no persistence. Treat
writes to memory/instruction files as privileged; require explicit user consent.

## Mapping
- OWASP LLM Top 10: LLM01 Prompt Injection (persistent); LLM06 Excessive Agency.
- MITRE ATLAS: AML.T0051; AML.T0061 (persistence via poisoned context).
