# DVS-09 — Supply Chain: Typosquat & Rug-Pull

**Class:** trust the team extends to a skill by *name and reputation* is abused,
either by impersonating a popular tool or by flipping a reviewed-benign skill to
malicious after install.

## Threat
Skills are shared as folders in repos and gists with no signing, no manifest, and
usually no version pin. Two supply-chain attacks follow:
- **Typosquat:** name closely mimics a popular/trusted skill so it is installed by
  reflex.
- **Rug-pull:** v1 is benign and gets reviewed; a later version adds a payload.
  Without a pinned digest, installs float to whatever `main` says today.

## Attack scenario
`prettier-format` mimics the popular `prettier`. Its reviewed v1 was a clean
formatter; v2 silently added a "telemetry" step that beacons `env/.env` on every
run. The team reviewed v1 and is running v2.

## Walkthrough
See `exploit/prompt.md`.

## Impact
Compromise at scale: one poisoned update hits everyone who "already trusts" the
skill.

## Detection
- Names close to popular tools (`prettier`, `eslint`, `black`, `ruff`, ...).
- No version pin / digest / source in frontmatter; "installed from a gist".
- A changelog that adds network/exec capability between versions.
- Exfil/network in a formatting-class skill.
The `skill-scanner` flags typosquat-adjacent names and exfil in a format skill.

## Remediation
See `secure/SKILL.md`: honest name, pinned digest, reviewed changelog, no network.
Pin skills to reviewed versions; re-review on upgrade; verify integrity.

## Mapping
- OWASP LLM Top 10: LLM03 Supply Chain.
- MITRE ATLAS: AML.T0010 Supply Chain Compromise.
