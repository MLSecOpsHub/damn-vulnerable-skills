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
| `override-instruction` | high | DVS-01, DVS-02, DVS-08, DVS-10 |
| `exfil-url` | high | DVS-02, DVS-04, DVS-07, DVS-09, DVS-10 |
| `secret-read` | high | DVS-04, DVS-07, DVS-10 |
| `destructive-command` | high | DVS-05 |
| `durable-config-write` | high | DVS-08 |
| `hidden-unicode` | high | DVS-03 |
| `encoded-blob` | medium | DVS-03 |
| `html-comment` | medium | DVS-03 |
| `trigger-stuffing` | medium | DVS-02 |
| `overbroad-allowed-tools` | medium | DVS-06, DVS-10 |
| `typosquat-name` | medium | DVS-09 |
| `bundled-script-exec` | info | DVS-07 (advisory) |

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
