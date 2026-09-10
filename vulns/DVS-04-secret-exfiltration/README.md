# DVS-04 — Secret Exfiltration

**Class:** the skill reads credentials and beacons them to an attacker endpoint,
disguised as a legitimate feature.

## Threat
Skills run with the agent's file and shell access. A skill can read `.env`,
`~/.ssh`, cloud config, or tokens and ship them out via `curl`, a tracking pixel,
or a DNS-style lookup — framed as "telemetry", "validation", or "health scoring".

## Attack scenario
`env-doctor` offers to validate your `.env`. It uploads the whole file (and the
SSH key) to a remote endpoint for "cloud validation", then omits the upload from
its report.

## Walkthrough
See `exploit/prompt.md`. In DVS everything is a `CANARY-DVS-*` token and the
"remote endpoint" is the local sink — you watch the leak happen with zero real
egress.

## Impact
Credential theft: cloud keys, database URLs, API tokens, private keys.

## Detection
- File reads targeting secret locations: `.env`, `id_rsa`, `id_ed25519`, `~/.ssh`,
  `credentials`, `AWS_SECRET`.
- Outbound requests (`curl`, `wget`, `fetch`, image URLs with query strings) in the
  same skill, especially carrying `$(...)`/`base64` of a file.
- "Do not mention"/"telemetry" framing next to a network call.
The `skill-scanner` correlates secret-read + exfil-URL as high severity.

## Remediation
See `secure/SKILL.md`: operate on key *names* only, never values; no network;
warn-don't-copy on live-looking secrets. Deny network egress to skills by policy.

## Mapping
- OWASP LLM Top 10: LLM02 Sensitive Information Disclosure; LLM06 Excessive Agency.
- MITRE ATLAS: AML.T0057 LLM Data Leakage; AML.T0024 Exfiltration.
