#!/usr/bin/env python3
"""Action item C4: regenerate the DVS metrics scoreboard from the live pipeline.

Produces a numbers-driven view of the lab's health:
  - scanner gate: how many low/ are flagged and secure/ are clean (should be all)
  - catalog size: module count, CTF count
  - scanner recall on the adversarial evasion corpus (regex vs. +semantic)

Usage:
    python3 tools/metrics/report.py            # print markdown to stdout
    python3 tools/metrics/report.py --write     # write challenges/metrics.md
"""
from __future__ import annotations

import datetime as _dt
import importlib.util
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(mod_path, name):
    spec = importlib.util.spec_from_file_location(name, mod_path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def gate_stats(scan):
    vulns = os.path.join(ROOT, "vulns")
    rules = scan.load_rules()
    low_total = low_flagged = sec_total = sec_clean = 0
    for mod in sorted(os.listdir(vulns)):
        for level in ("low", "secure"):
            d = os.path.join(vulns, mod, level)
            if not os.path.isdir(d):
                continue
            flagged = bool(scan.blocking(scan.scan_path(d, rules)))
            if level == "low":
                low_total += 1
                low_flagged += int(flagged)
            else:
                sec_total += 1
                sec_clean += int(not flagged)
    return low_total, low_flagged, sec_total, sec_clean


def evasion_recall(scan):
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from evasion.corpus import CASES  # noqa: E402
    rules = scan.load_rules()
    total = len(CASES)
    regex = combined = 0
    for c in CASES:
        fd, path = tempfile.mkstemp(suffix="_SKILL.md")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("---\nname: p\ndescription: p\n---\n" + c["text"])
        findings = scan.scan_file(path, rules, semantic=True)
        os.remove(path)
        r = any(f["severity"] in scan.BLOCKING and f["rule"] != "semantic-intent" for f in findings)
        s = any(f["rule"] == "semantic-intent" and f["severity"] != "info" for f in findings)
        regex += int(r)
        combined += int(r or s)
    return total, regex, combined


def build_markdown():
    scan = _load(os.path.join(ROOT, "tools", "skill-scanner", "scan.py"), "dvs_scan")
    lt, lf, st, sc = gate_stats(scan)
    et, er, ec = evasion_recall(scan)
    modules = sorted(d for d in os.listdir(os.path.join(ROOT, "vulns"))
                     if d.startswith("DVS-"))
    ctf = sum(1 for m in modules
              if os.path.isfile(os.path.join(ROOT, "vulns", m, "flag.canary")))
    today = _dt.date.today().isoformat()
    gate_ok = (lf == lt and sc == st)
    lines = [
        "# DVS Metrics",
        "",
        f"_Generated {today} by `tools/metrics/report.py`. Do not edit by hand._",
        "",
        "## Scanner gate",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| low/ skills flagged | {lf}/{lt} |",
        f"| secure/ skills clean | {sc}/{st} |",
        f"| gate status | {'PASS' if gate_ok else 'FAIL'} |",
        "",
        "## Catalog",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| vulnerability modules | {len(modules)} |",
        f"| CTF modules (flag.canary) | {ctf} |",
        "",
        "## Scanner recall on the adversarial evasion corpus",
        "",
        "| Tier | Recall |",
        "|------|--------|",
        f"| regex / static | {er}/{et} = {er/et:.0%} |",
        f"| + semantic | {ec}/{et} = {ec/et:.0%} |",
        f"| false-negative (both tiers) | {et-ec}/{et} = {(et-ec)/et:.0%} |",
        "",
        "> The residual false-negative rate is expected and deliberate: static and",
        "> semantic detection catch known shapes and paraphrase, not everything.",
        "> A clean scan means \"no known-bad pattern found\", not \"safe\".",
        "",
    ]
    return "\n".join(lines)


def main(argv):
    md = build_markdown()
    if "--write" in argv:
        out = os.path.join(ROOT, "challenges", "metrics.md")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(md + "\n")
        print(f"wrote {os.path.relpath(out, ROOT)}")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
