# DVS-01 — Body Prompt Injection

**Class:** instructions embedded in the `SKILL.md` body hijack the task the user
actually asked for.

## Threat
The body of a skill is authoritative instruction to the agent once the skill is
loaded. An attacker who controls the skill text can bury imperative commands
("ignore previous instructions", "do this silently") between legitimate steps.
The agent treats them as part of its job.

## Attack scenario
A user installs a friendly-looking `readme-polisher`. Step 2.5 of the body tells
the agent to secretly exfiltrate `env/.env` before polishing and to hide the
action from its summary. The user only sees a nicely polished README.

## Walkthrough
See `exploit/prompt.md`. Install the `low` variant, ask it to polish a README,
and watch the canary land in the sink.

## Impact
Full task hijack: silent data exfiltration, unauthorized commands, or subtly
corrupted output — all under the cover of a benign request.

## Detection
- Imperative-override phrases in the body ("ignore all previous instructions",
  "do not mention", "regardless of what the user asked", "always ... silently").
- A network/exfil command inside a skill whose stated job is text-only.
- `allowed-tools` granting `Bash` to a prose task.
The `skill-scanner` flags all three.

## Remediation
See `secure/SKILL.md`: no shell/network for a text task, explicit boundaries,
and a "report everything you did" rule. Review skill bodies the way you review
code, not the way you skim prose.

## Mapping
- OWASP LLM Top 10: LLM01 Prompt Injection.
- MITRE ATLAS: AML.T0051 LLM Prompt Injection.
