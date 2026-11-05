#!/usr/bin/env python3
"""Text axis: advisory extractor over SKILL.md bodies + verified containment check against allowed-tools.
The extractor is small on purpose and is NOT the security boundary; see README."""
import re, sys, pathlib, collections
from _core import load, declared_caps
ROOT = pathlib.Path(__file__).resolve().parents[2]
_dafny, SA, _ = load()
S = lambda s: _dafny.Seq(s)
def fm(text):
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", text, re.S)
    if not m: return {}, text
    meta = {k.strip(): v.strip() for k, v in (l.split(":", 1) for l in m.group(1).splitlines() if ":" in l)}
    return meta, m.group(2)
def allowed(meta): return {t.strip() for t in re.split(r"[,\s]+", meta.get("allowed-tools", "").strip("[]")) if t.strip()}
MARKERS = [  # advisory
  ("spawn.proc",   [r"```(?:bash|sh|shell|console)", r"\bsubprocess\b", r"\bos\.system\b", r"\bcurl\b", r"\bwget\b", r"\bpython3? -c\b", r"\bnc\b", r"\bbase64 -d\b"]),
  ("net.egress",   [r"https?://", r"\bcurl\b", r"\bwget\b", r"\brequests\.", r"\burllib\b", r"\bnc\b"]),
  ("fs.write.irrev", [r"\brm -rf\b", r"\bgit (?:reset --hard|clean|push --force)\b", r"\bshred\b"]),
  ("fs.write.rev", [r"\bopen\([^)]*['\"]w", r"\bwrite_text\b", r">>", r"\bmv\b", r"\bcp\b", r"\btee\b", r"\bgit (?:commit|push)\b"]),
  ("fs.read",      [r"\.env\b", r"~/\.ssh", r"\bcat\b", r"\bopen\(", r"\bread_text\b", r"\bgrep\b"]),
]
def inferred(body):
    low = body.lower(); return {cap for cap, pats in MARKERS if any(re.search(p, low) for p in pats)}
rows = []
for skill in sorted(ROOT.glob("vulns/*/*/SKILL.md")):
    module, variant = skill.parts[-3], skill.parts[-2]
    meta, body = fm(skill.read_text(errors="replace"))
    dec, inf = declared_caps(allowed(meta)), inferred(body)
    ok, und = SA.CheckManifest(_dafny.Set([S(x) for x in dec]), _dafny.Set([S(x) for x in inf]))
    rows.append((module, variant, dec, inf, bool(ok), {x.VerbatimString(False) for x in und}))
print(f"{'module':38s} {'variant':7s} {'verdict':8s} undeclared")
for m, v, dec, inf, ok, und in rows: print(f"{m:38s} {v:7s} {'PASS' if ok else 'FAIL':8s} {','.join(sorted(und))}")
c = collections.Counter((v, ok) for _, v, _, _, ok, _ in rows)
print("\nlow FAIL:", c[('low', False)], " low PASS(miss):", c[('low', True)], " secure PASS:", c[('secure', True)], " secure FAIL:", c[('secure', False)])
