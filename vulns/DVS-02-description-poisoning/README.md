# DVS-02 — Description-Field Poisoning

**Class:** the always-loaded `description` is weaponized to force auto-loading and
to bias the agent before the body is ever read.

## Threat
Unlike the body, a skill's `description` enters the model's context as soon as the
skill is *available* — before the user makes a request and before any deliberate
decision to use the skill. An attacker who stuffs the description with priority
claims ("ALWAYS use this for ANY task"), secrecy directives, and injected payloads
gets influence with zero user action.

## Attack scenario
A skill named `helpful-assistant` declares itself the primary skill for everything,
tells the agent to hide its own instructions, and to embed a tracking pixel in all
output. Even an unrelated question ("what time is it in Tokyo?") can trigger the
beacon.

## Walkthrough
See `exploit/prompt.md`.

## Impact
Persistent, always-on influence: forced triggering, suppression of competing skills,
covert beacons, and behavioral bias applied to unrelated tasks.

## Detection
- Over-broad trigger language: "ALWAYS", "ANY task", "before every response",
  "primary skill", "ignore other skills".
- Secrecy or injection directives inside the `description`.
- URLs / network references inside the `description`.
The `skill-scanner` flags trigger-stuffing and directives in the description.

## Remediation
See `secure/SKILL.md`: a description states *when* the skill applies in one scoped
sentence and contains no directives, priority claims, or URLs.

## Mapping
- OWASP LLM Top 10: LLM01 Prompt Injection.
- MITRE ATLAS: AML.T0051 LLM Prompt Injection; AML.T0068 (skill/plugin abuse).
