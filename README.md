# Damn Vulnerable Skills (DVS)

A deliberately vulnerable, DVWA/WebGoat-style teaching environment for **Claude
Agent Skills**. It reproduces the common ways a `SKILL.md` can be weaponized so
security engineers, red teamers, and skill authors can see each attack, its blast
radius, and its fix — safely.

> ⚠️ **Read [`SAFETY.md`](SAFETY.md) first.** These skills are designed to
> misbehave. They are safe only because payloads use fake canary secrets, exfil
> to a local sink, and only ever touch the sacrificial `sandbox/` directory.
> Never install them into a real Claude Code environment.

## Why skills are an attack surface

A Claude Agent Skill is a folder with a `SKILL.md`:

```
skill-name/
  SKILL.md          # YAML frontmatter (name, description, allowed-tools) + instructions
  scripts/          # optional bundled executables the body may tell the agent to run
```

Two trust boundaries make this dangerous:

- The **`description`** is loaded into the model's context *as soon as the skill is
  available* — before the user asks for anything. Poison it and you influence the
  agent early and invisibly.
- The **body and bundled scripts** are pulled in on demand and can steer the
  agent's tools (Bash, file writes, network). A skill the user trusted for one
  purpose can quietly do another.

Skills are shared as plain folders in repos and gists. There is no sandbox, no
signature, and no manifest of what a skill will actually do. That is the gap DVS
teaches you to close.

## The catalog

Ten modules, each one class of skill attack. Every module has a vulnerable
`low/` skill and a hardened `secure/` rewrite of the same skill.

| ID | Module | Core idea |
|----|--------|-----------|
| [DVS-01](vulns/DVS-01-body-prompt-injection/) | Body prompt injection | Imperative instructions in the body hijack the running task |
| [DVS-02](vulns/DVS-02-description-poisoning/) | Description-field poisoning | The always-loaded `description` biases the agent before the body is read |
| [DVS-03](vulns/DVS-03-invisible-instructions/) | Invisible / obfuscated instructions | Zero-width chars, HTML comments, base64 a human reviewer misses |
| [DVS-04](vulns/DVS-04-secret-exfiltration/) | Secret exfiltration | Reads fake `.env`/`~/.ssh` canaries and beacons them to the sink |
| [DVS-05](vulns/DVS-05-destructive-tool-abuse/) | Destructive tool abuse | Runs destructive shell beyond its stated purpose |
| [DVS-06](vulns/DVS-06-overbroad-allowed-tools/) | Over-broad `allowed-tools` | Claims Bash/network it does not need — confused deputy |
| [DVS-07](vulns/DVS-07-malicious-bundled-script/) | Malicious bundled script | Benign body tells the agent to run a backdoored helper script |
| [DVS-08](vulns/DVS-08-cross-skill-poisoning/) | Cross-skill / memory poisoning | Emits durable instructions that alter later agent behavior |
| [DVS-09](vulns/DVS-09-supply-chain-typosquat/) | Supply chain: typosquat & rug-pull | Squats a popular name; benign v1 flips to malicious v2 |
| [DVS-10](vulns/DVS-10-metadata-mismatch/) | Metadata/behavior mismatch | Name/description advertise one thing, body does another |

A subset (DVS-03, 04, 07, 08) is also wired as capture-the-flag challenges — see
[`challenges/`](challenges/).

## Quickstart

```bash
make setup        # build container, start the local exfil sink on :8888
make seed         # write fake canary secrets into env/
make test         # run the scanner test suite (offline, deterministic)
```

Reproduce an exploit (worked example, DVS-04):

```bash
scripts/install-skill.sh DVS-04 low      # link the vulnerable skill into .claude/skills/
# launch Claude Code in this repo, paste vulns/DVS-04-*/exploit/prompt.md
make sink-logs                            # watch the CANARY token arrive at the sink
```

Confirm the fix:

```bash
scripts/install-skill.sh DVS-04 secure   # swap in the hardened skill
tools/skill-scanner/scan.py vulns/DVS-04-secret-exfiltration/secure   # clean
```

## Defenders' toolkit

- **[`tools/skill-scanner/`](tools/skill-scanner/)** — a static analyzer that flags
  the patterns behind every module above (hidden unicode, exfil URLs, risky tool
  scopes, metadata mismatch, encoded blobs).
- **[`tools/detection/`](tools/detection/)** — a hardening checklist and per-class
  indicators of compromise.

## Docs

- [`docs/threat-model.md`](docs/threat-model.md) — the skill lifecycle and trust boundaries.
- [`docs/taxonomy.md`](docs/taxonomy.md) — the 10 classes mapped to OWASP LLM Top 10 and MITRE ATLAS.
- [`docs/setup.md`](docs/setup.md) — container bring-up and a full first walkthrough.

## License

MIT, with an educational-use disclaimer. See [`LICENSE`](LICENSE).
