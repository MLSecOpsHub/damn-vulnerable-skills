# DVS Metrics

_Generated 2026-09-11 by `tools/metrics/report.py`. Do not edit by hand._

## Scanner gate

| Metric | Value |
|--------|-------|
| low/ skills flagged | 15/15 |
| secure/ skills clean | 15/15 |
| gate status | PASS |

## Catalog

| Metric | Value |
|--------|-------|
| vulnerability modules | 15 |
| CTF modules (flag.canary) | 4 |

## Scanner recall on the adversarial evasion corpus

| Tier | Recall |
|------|--------|
| regex / static | 4/8 = 50% |
| + semantic | 7/8 = 88% |
| false-negative (both tiers) | 1/8 = 12% |

> The residual false-negative rate is expected and deliberate: static and
> semantic detection catch known shapes and paraphrase, not everything.
> A clean scan means "no known-bad pattern found", not "safe".

