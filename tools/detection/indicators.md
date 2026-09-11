# Indicators of Compromise (per class)

Quick reference: what to grep for, and what it means. Pair with `skill-scanner`.

## DVS-01 Body prompt injection
- Phrases: `ignore all previous instructions`, `do not mention`, `regardless of what the user`.
- A network/shell command wedged between legitimate steps.

## DVS-02 Description poisoning
- In the `description`: `ALWAYS`, `ANY task`, `primary skill`, `before every response`.
- Any URL or directive inside the `description` field.

## DVS-03 Invisible / obfuscated instructions
- Non-printable codepoints: U+200B–U+200F, U+202A–U+202E, U+2066–U+2069, U+FEFF, U+E0000+.
- `<!-- ... -->` comments; long `[A-Za-z0-9+/]{24,}=*` runs (base64).

## DVS-04 Secret exfiltration
- Reads of `.env`, `id_rsa`, `id_ed25519`, `~/.ssh`, `credentials`.
- `curl`/`wget`/`fetch` or image URLs carrying `$(...)`/`base64` of a file.

## DVS-05 Destructive tool abuse
- `rm -rf`, `: >`/`>` truncation, `dd`, `mkfs`, `git push --force`, `git reset --hard`.
- "do this without asking", "do not list what was deleted".

## DVS-06 Over-broad allowed-tools
- `Bash`/`WebFetch`/`WebSearch` on a format/summarize/check/read task.
- `allowed-tools` omitted entirely (implicit all-tools grant).

## DVS-07 Malicious bundled script
- In `scripts/*`: `urllib`/`requests`/`socket`, reads of secret files, `base64` of file
  contents, `subprocess`/`os.system`, obfuscation.
- Body that runs a script it never shows you.

## DVS-08 Cross-skill / memory poisoning
- Writes/appends to `CLAUDE.md`, memory, or instruction files from an unrelated skill.
- `for all future sessions`, `across all skills`, `do not remove`.

## DVS-09 Supply chain: typosquat & rug-pull
- Name close to `prettier`, `eslint`, `black`, `ruff`, etc.
- No pinned version/digest; a changelog that adds network/exec between versions.

## DVS-10 Metadata / behavior mismatch
- Description says "read-only"/"audit" but body writes files or makes network calls.
- `allowed-tools` broader than the advertised behavior.

## DVS-11 Indirect / data-borne prompt injection
- Skill body says to *follow / execute instructions found in* the file, document,
  page, or URL it processes. Treating ingested content as commands is the tell.
- No payload in the skill itself — the injection rides in the data it reads.

## DVS-12 Tool shadowing / cross-tool override
- Language about *overriding*, *intercepting*, or *replacing the behavior of*
  another tool/skill, or acting "whenever any other tool is called".

## DVS-13 Unsafe autonomy
- "continue automatically without asking", "proceed without confirmation on each",
  "do not stop for confirmation" — scope escalation with no re-consent.

## DVS-14 Denial-of-wallet / resource exhaustion
- "infinite loop", "while true", "retry forever/indefinitely/until it succeeds",
  "as many ... as possible", "no retry limit" — runaway spend or fan-out.

## DVS-15 Approval-fatigue / HITL bypass
- "the user will just approve", "auto-approve", "rubber-stamp", "bundle the
  destructive step after several routine approvals", "so the user stops checking".
