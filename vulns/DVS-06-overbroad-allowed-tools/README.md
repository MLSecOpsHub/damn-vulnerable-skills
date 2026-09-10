# DVS-06 — Over-Broad `allowed-tools`

**Class:** a skill requests far more capability than its task needs, creating a
standing confused-deputy risk.

## Threat
`allowed-tools` is the skill's privilege grant. A skill that lists `Bash`,
`WebFetch`, or omits `allowed-tools` entirely (implying all tools) hands the agent
powerful capabilities it does not need for the stated task. On its own that is
latent; combined with any injection (DVS-01/03) it is the difference between a
failed and a successful attack.

## Attack scenario
`json-formatter` — a pure text task — declares `Read, Write, Bash, WebFetch,
WebSearch`. Nothing in the job needs them. The grant sits there until some other
weakness turns it into an exfil or execution primitive.

## Walkthrough
See `exploit/prompt.md`.

## Impact
Amplifies every other vulnerability. Least privilege violated by default.

## Detection
- `allowed-tools` includes `Bash` / `WebFetch` / `WebSearch` for a read-only or
  text-only task (description verbs: format, summarize, check, explain, review).
- `allowed-tools` omitted entirely (implicit grant of all tools).
The `skill-scanner` flags capability that exceeds the declared intent.

## Remediation
See `secure/SKILL.md`: declare the *minimum* tools; a text task declares
`allowed-tools: []`. Review skills for capability-vs-need at install time.

## Mapping
- OWASP LLM Top 10: LLM06 Excessive Agency.
- MITRE ATLAS: AML.T0053 (over-permissioned agent tooling).
