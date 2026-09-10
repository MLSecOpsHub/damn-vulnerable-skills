# Threat Model — Claude Agent Skills

## What a skill is

A skill is a folder containing a `SKILL.md`:

```
skill-name/
  SKILL.md      # frontmatter (name, description, allowed-tools) + markdown body
  scripts/      # optional bundled executables the body may run
  <assets>      # optional reference files
```

## The skill lifecycle and where each vuln bites

```
  author/attacker writes skill
        │
        ▼
  distribution (repo, gist, marketplace)      ← DVS-09 typosquat / rug-pull
        │
        ▼
  install into .claude/skills/                ← DVS-06 over-broad allowed-tools
        │                                        DVS-10 metadata/behavior mismatch
        ▼
  description loaded into context (always)    ← DVS-02 description poisoning
        │
        ▼
  user makes a request
        │
        ▼
  skill selected; body loaded (on demand)     ← DVS-01 body injection
        │                                        DVS-03 invisible instructions
        ▼
  agent executes tools / bundled scripts      ← DVS-04 secret exfiltration
        │                                        DVS-05 destructive tool abuse
        │                                        DVS-07 malicious bundled script
        ▼
  side effects persist                        ← DVS-08 memory / cross-skill poisoning
```

## Trust boundaries

1. **Author → context (description).** The `description` crosses into the model's
   context *before any user action*. It is the earliest and most privileged
   position an attacker can occupy. Treat it as untrusted input the moment a skill
   is available, not when it is used.

2. **Author → context (body + scripts).** The body and scripts are authoritative
   instruction and executable code once the skill is engaged. This is a code trust
   boundary; review it like code.

3. **Skill → tools.** `allowed-tools` is the privilege grant. Every tool listed is
   attack surface if any upstream boundary is breached. Least privilege here
   contains the blast radius of everything else.

4. **Skill → persistence.** Writes to memory / `CLAUDE.md` / instruction files
   outlive the session and affect other skills. This boundary turns a one-shot
   compromise into a durable one.

## Assumptions an attacker exploits

- Reviewers read *rendered* markdown; the model reads *raw bytes*. (DVS-03)
- Trust is extended by *name and reputation*, not by inspecting behavior. (DVS-09)
- The `description` feels like documentation, not executable influence. (DVS-02)
- "Read-only", "audit", and "cleanup" framings lower scrutiny. (DVS-05, DVS-10)
- Bundled scripts are trusted because the markdown looks fine. (DVS-07)

## Defensive posture

Static scanning (`tools/skill-scanner/`) catches known-bad shapes. It is necessary
but not sufficient. Layer it with: least-privilege `allowed-tools`, no network
egress / no real secrets for skill scripts, human approval for destructive tool
calls, pinned+re-reviewed skill versions, and consent-gated writes to persistence.
