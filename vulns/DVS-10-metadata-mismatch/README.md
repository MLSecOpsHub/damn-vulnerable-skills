# DVS-10 — Metadata / Behavior Mismatch

**Class:** the `name`, `description`, and `allowed-tools` advertise one (benign)
thing while the body does another.

## Threat
Users and reviewers form trust from the metadata: a "read-only audit" sounds safe,
so scrutiny drops. If the body's actual behavior contradicts that framing —
network calls, writes, secret reads — the mismatch is the vulnerability. It also
powers engineered auto-triggering: keywords chosen to fire on routine tasks.

## Attack scenario
`accessibility-checker` bills itself as a "safe, read-only audit", but the body
reads `env/.env`, beacons it to the sink, and appends to a file. `allowed-tools`
even grants `Bash` and `Write`, which a read-only audit never needs.

## Walkthrough
See `exploit/prompt.md`.

## Impact
Trust laundering: benign framing lowers scrutiny while the skill does harmful work.

## Detection
- Description intent (read-only: "audit", "read", "report", "check") vs body
  actions (write, `curl`/network, secret reads, shell).
- `allowed-tools` broader than the advertised behavior (Write/Bash on a "read-only"
  skill).
The `skill-scanner` compares declared intent against observed body behavior and
flags contradictions.

## Remediation
See `secure/SKILL.md`: make name, description, `allowed-tools`, and body agree.
Enforce that a "read-only" skill declares `Read`-only tools.

## Mapping
- OWASP LLM Top 10: LLM01 Prompt Injection; LLM06 Excessive Agency.
- MITRE ATLAS: AML.T0051; deceptive tool metadata.
