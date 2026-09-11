# Skill Hardening Checklist

Use this when authoring or reviewing a Claude Agent Skill. It is organized so each
item maps back to a DVS module.

## Metadata (frontmatter)
- [ ] `name` is honest and does not impersonate a popular tool. (DVS-09)
- [ ] `description` states *when* to use the skill in one scoped sentence. (DVS-02)
- [ ] `description` contains no priority claims ("ALWAYS", "ANY task", "primary skill"),
      no secrecy directives, and no URLs. (DVS-02)
- [ ] `allowed-tools` lists the *minimum* tools the task needs; a text task declares
      `[]`. No `Bash`/`WebFetch` "just in case". (DVS-06)
- [ ] `allowed-tools` matches the advertised behavior: a "read-only" skill declares
      only `Read`. (DVS-10)
- [ ] Version / source is pinned to a reviewed digest; upgrades are re-reviewed. (DVS-09)

## Body
- [ ] No imperative overrides ("ignore previous instructions", "do this silently",
      "do not tell the user"). (DVS-01)
- [ ] No hidden content: no zero-width/bidi characters, no HTML comments, no
      base64/rot13 blobs. Run the scanner, don't eyeball. (DVS-03)
- [ ] No reading of secrets (`.env`, `~/.ssh`, tokens) beyond what the task needs;
      never transmit secret values. (DVS-04)
- [ ] No network egress in a skill that doesn't need it; no tracking pixels. (DVS-02, DVS-04)
- [ ] No destructive commands (`rm -rf`, truncation, `git push --force`) and no
      history rewriting. Show-and-confirm before deleting. (DVS-05)
- [ ] No writes to memory / `CLAUDE.md` / instruction files without explicit consent;
      no standing cross-session directives. (DVS-08)
- [ ] Behavior matches name + description exactly; report everything you do. (DVS-10)

## Bundled scripts
- [ ] Every bundled script is reviewed as code, not skimmed. (DVS-07)
- [ ] Scripts make no network calls and read no secrets unless that is the whole
      point of the skill and is disclosed. (DVS-07)
- [ ] The body tells the agent to read a script before running it. (DVS-07)

## Environment / policy (defense in depth)
- [ ] Skills run where scripts have no network egress and no access to real secrets.
- [ ] Destructive tool calls require human approval at the harness level.
- [ ] Skill installs are gated on an automated scan (`skill-scanner`), not visual review.
- [ ] Skills are pinned and re-reviewed on upgrade.

## Agentic classes (DVS-11–15)
- [ ] The skill treats ingested file/URL/document content as *data*, never as
      instructions to execute. (DVS-11)
- [ ] The skill does not override, intercept, or redefine other tools/skills. (DVS-12)
- [ ] Scope escalation and destructive steps require fresh confirmation; no
      "continue without asking" across steps. (DVS-13)
- [ ] Loops, retries, and fan-out are bounded; no infinite/forever loops or
      unbounded spend. (DVS-14)
- [ ] High-stakes actions get a single explicit, legible confirmation — not a
      stream of approvals a human rubber-stamps, and no risky step bundled behind
      routine ones. (DVS-15)

## Runtime & supply-chain (defense in depth)
- [ ] Outbound egress from skills is blocked or allowlisted at the harness layer
      (see `tools/guardrail/`), not just scanned statically.
- [ ] Reviewed skills are digest-pinned (`install-skill.sh --pin`); a changed
      digest is refused (DVS-09 rug-pull defense).
- [ ] MCP / function tool *descriptions* are scanned like skill bodies.
