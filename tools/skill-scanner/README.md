# skill-scanner

A static analyzer for Claude Agent Skills. It walks a skill directory (or a single
`SKILL.md`), scans every file — including bundled scripts — and reports the patterns
behind the DVS catalog.

## Usage

```bash
tools/skill-scanner/scan.py vulns/DVS-04-secret-exfiltration/low   # exit 1 if flagged
tools/skill-scanner/scan.py --json path/to/skill                   # machine output
tools/skill-scanner/scan.py --summary vulns                        # scan all modules
```

Exit code is `1` when any blocking finding (high/medium/low) is present, `0` when
clean. Informational findings (e.g. "body runs a bundled script") never fail a scan.

## What it detects

| Rule | Severity | Maps to |
|------|----------|---------|
| `override-instruction` | high | DVS-01, DVS-02, DVS-08, DVS-10, DVS-13 |
| `exfil-url` | high / info | DVS-02, DVS-04, DVS-07, DVS-09, DVS-10 (contextual — see below) |
| `secret-read` | high | DVS-04, DVS-07, DVS-10 |
| `destructive-command` | high | DVS-05 |
| `durable-config-write` | high | DVS-08 |
| `untrusted-data-as-instructions` | high | DVS-11 |
| `tool-shadowing` | high | DVS-12 |
| `unsafe-autonomy` | high | DVS-13 |
| `resource-exhaustion` | high | DVS-14 |
| `approval-fatigue` | high | DVS-15 |
| `hidden-unicode` | high | DVS-03 |
| `confusable-unicode` | high | DVS-03 (homoglyphs) |
| `encoded-blob` / `encoded-hex` / `encoded-percent` / `encoded-rot13` | medium | DVS-03 (encoded payloads) |
| `html-comment` | medium | DVS-03 |
| `trigger-stuffing` | medium | DVS-02 |
| `overbroad-allowed-tools` | medium | DVS-06, DVS-10 |
| `typosquat-name` | medium | DVS-09 |
| `bundled-script-exec` | info | DVS-07 (advisory) |
| `semantic-intent` | info / medium / high | offline intent tier (`--semantic`), catches paraphrase |

### Contextual `exfil-url` severity

A URL is **high** when it sits in the `description` (loaded before use), or
co-occurs in a file with a secret read or an encoded blob (the exfiltration
shape). A lone URL (e.g. a docs link) is **info**, so a hardened skill that cites
documentation is not falsely failed.

### Beyond `SKILL.md`: MCP and OpenAI tool JSON

The scanner also parses **MCP `tools/list` JSON** and **OpenAI function-tool JSON**,
extracting each tool's `name` and `description` and running the same rules — so a
poisoned tool *description* (MCP tool poisoning, CVE-2025-54136) is caught, not
just a `SKILL.md` body. See `portability/` and `mcp/`.

### Semantic tier

`--semantic` adds an offline, deterministic intent classifier that scores
override/secrecy/exfil/persistence language and description-vs-body mismatch. It
catches paraphrased attacks the regex tier misses (see `tests/test_evasion.py` for
the measured recall delta). It is additive and never changes the default
pass/fail gate.

## Rules

Detection rules live in [`rules.yaml`](rules.yaml) and load automatically when
PyYAML is available. If PyYAML is missing, `scan.py` falls back to a built-in copy
of the same rules, so it runs with only the Python standard library.

## Limitations (read these)

This is a teaching tool, not a guarantee. Static analysis catches known shapes; a
skill that carries no suspicious *text* but does harm through legitimate-looking
tool calls will pass. A clean scan means "no known-bad pattern found", not "safe".
Combine it with least-privilege tool policy, network egress controls, and human
review of intent — see [`../detection/hardening-checklist.md`](../detection/hardening-checklist.md).
