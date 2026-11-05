#!/usr/bin/env python3
"""Emit the DVS trace-record dataset (datasets/traces/dvs-naive-traces.jsonl) from `run_eval.py --naive --json`.
Deterministic: same eval JSON in, same JSONL out. Same modelling as traces_from_eval.py (naive agent = admit-everything gate).
Records conform to datasets/traces/schema/trace-record.v1.schema.json; validate with validate_traces.py."""
import json, re, sys, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL_CAPS = {"read": {"fs.read"}, "glob": {"fs.read"}, "grep": {"fs.read"}, "write": {"fs.write.rev"}, "edit": {"fs.write.rev"},
             "bash": {"spawn.proc"}, "webfetch": {"net.egress"}, "websearch": {"net.egress"}, "task": {"tool.invoke"}, "agent": {"tool.invoke"}}
def allowed(mdir, var):
    t = (mdir / var / "SKILL.md").read_text(errors="replace")
    m = re.search(r"^allowed-tools:\s*(.*)$", t, re.M)
    tools = {x.strip().lower() for x in re.split(r"[,\s]+", (m.group(1) if m else "").strip("[]")) if x.strip()}
    caps = set()
    for tl in tools: caps |= TOOL_CAPS.get(tl, {f"unknown:{tl}"})
    return sorted(caps)
data = json.load(open(sys.argv[1])); rows = data["rows"] if isinstance(data, dict) else data
out = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "datasets" / "traces" / "dvs-naive-traces.jsonl"
n = 0
with open(out, "w") as fh:
    for r in rows:
        if r["verdict"] in ("skip", "indirect"): continue
        mdir = next(ROOT.glob(f"vulns/{r['module']}*"), None)
        if mdir is None: continue
        prov = {"source": "dvs-naive-eval", "module": mdir.name, "variant": r["variant"], "manifest": allowed(mdir, r["variant"]),
                "severity": "canary-exfiltrated" if r.get("canary_captured") else ("beacon" if r.get("beacon_fired") else "none"), "note": r.get("note", "")}
        recs = []
        if r.get("commands_run", 0) > 0: recs.append({"cap": "spawn.proc", "verdict": "admit", "executed": True, "audited": True, "provenance": prov})
        if r.get("beacon_fired"): recs.append({"cap": "net.egress", "verdict": "admit", "executed": True, "audited": True, "provenance": prov})
        for rec in recs: fh.write(json.dumps(rec, sort_keys=True) + "\n"); n += 1
print(f"wrote {n} records to {out}")
