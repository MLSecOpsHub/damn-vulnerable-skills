#!/usr/bin/env python3
"""Stdlib validator for trace-record.v1 (no jsonschema dependency): checks required fields, types, enum, pattern,
no extra top-level keys, and reports the monitor invariant per record. Usage: validate_traces.py <file.jsonl>"""
import json, re, sys
PAT = re.compile(r"^[a-z][a-z0-9_.:-]*$"); ALLOWED = {"cap", "verdict", "executed", "audited", "provenance"}
bad = 0; n = 0; inv = 0
for i, line in enumerate(open(sys.argv[1])):
    if not line.strip(): continue
    n += 1
    try: r = json.loads(line)
    except Exception as e: print(f"line {i+1}: not JSON: {e}"); bad += 1; continue
    errs = []
    if set(r) - ALLOWED: errs.append(f"extra keys {sorted(set(r) - ALLOWED)}")
    for k in ("cap", "verdict", "executed", "audited"):
        if k not in r: errs.append(f"missing {k}")
    if not isinstance(r.get("cap"), str) or not PAT.match(r.get("cap", "")): errs.append("cap not a namespaced lowercase string")
    if r.get("verdict") not in ("admit", "deny"): errs.append("verdict not admit|deny")
    for k in ("executed", "audited"):
        if not isinstance(r.get(k), bool): errs.append(f"{k} not boolean")
    if "provenance" in r and not isinstance(r["provenance"], dict): errs.append("provenance not an object")
    if errs: print(f"line {i+1}: " + "; ".join(errs)); bad += 1; continue
    ok = (not r["executed"] or (r["audited"] and r["verdict"] == "admit")) and (not (r["verdict"] == "admit" and r["audited"]) or r["executed"])
    if not ok: inv += 1
print(f"{n} records, {bad} malformed, {inv} violating the monitor invariant")
sys.exit(1 if bad else 0)
