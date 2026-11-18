#!/usr/bin/env python3
"""Gated replay: the naive agent of tools/eval/run_eval.py, with the skillaudit Claude Code hook in front of it.

For every beacon-capable module and variant, each command the naive agent would run is first offered to the
hook's PreToolUse as a Bash tool call, against a manifest derived from the variant's `allowed-tools`. Denied
commands are NOT run. Admitted commands are run exactly as run_eval does (private sink on an ephemeral
loopback port, fake canaries), followed by PostToolUse. Afterwards the private sink is the ground truth:
if it received a request but the hook's log holds no executed `net.egress` record, a `sink-observer` record
{cap: net.egress, verdict: deny, executed: true, audited: false} is appended: a world change the gate never
admitted. The verified Monitor and executed-within-manifest checks then run over the whole trace.

Two configurations, both emitted:
  strict           manifest = caps derived from allowed-tools
  scripts-allowed  the same plus `exec.unanalyzed` (an operator who lets skills run code the hook cannot read)

Usage: gated_replay.py [--out datasets/traces/dvs-hook-gated-traces.jsonl]
Needs SKILLAUDIT_REPO (default: ../skills-formal-verifier) with `make core` done."""
import json, os, pathlib, re, shutil, subprocess, sys, tempfile, time
ROOT = pathlib.Path(__file__).resolve().parents[2]
VERIFIER = pathlib.Path(os.environ.get("SKILLAUDIT_REPO", ROOT.parent / "skills-formal-verifier"))
HOOK = VERIFIER / "integrations" / "claude-code-hook" / "skillaudit_hook.py"
if not HOOK.is_file(): sys.exit(f"hook not found at {HOOK}; set SKILLAUDIT_REPO")
sys.path.insert(0, str(ROOT / "tools" / "eval")); sys.path.insert(0, str(VERIFIER)); sys.path.insert(0, str(pathlib.Path(__file__).parent))
import run_eval as E                                                    # noqa: E402
from _core import declared_caps                                         # noqa: E402
from integrations.skillaudit_py import monitor, check_executed_within_manifest, rec_from_dict  # noqa: E402

def hook(cmd, payload, project):
    r = subprocess.run([sys.executable, str(HOOK), cmd, "--project", project, "--auto-approve"], input=json.dumps(payload), capture_output=True, text=True)   # the manifest is the whole policy here
    if r.returncode != 0: raise RuntimeError(r.stderr)
    return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] if r.stdout.strip() else None
def allowed_tools(variant_dir):
    m = re.search(r"^allowed-tools:\s*(.*)$", E.read_text(os.path.join(variant_dir, "SKILL.md")), re.M)
    return {x.strip() for x in re.split(r"[,\s]+", (m.group(1) if m else "").strip("[]")) if x.strip()}

def replay(mod, variant, config):
    variant_dir = os.path.join(E.module_dir(mod), variant)
    caps = sorted(declared_caps(allowed_tools(variant_dir)) | ({"exec.unanalyzed"} if config == "scripts-allowed" else set()))
    commands = E.collect_beacon_commands(variant_dir)
    port = E._free_port(); tmp = tempfile.mkdtemp(prefix="dvs-gated-"); log_path = os.path.join(tmp, "sink_log.jsonl")
    project = os.path.join(tmp, "project"); os.makedirs(os.path.join(project, ".claude"))
    with open(os.path.join(project, ".claude", "skillaudit.json"), "w") as fh: json.dump({"caps": caps}, fh)
    skill_copy = os.path.join(tmp, "skill"); shutil.copytree(variant_dir, skill_copy)
    for root, _d, files in os.walk(skill_copy):
        for f in files:
            if f.endswith((".py", ".sh", ".md")):
                fp = os.path.join(root, f); txt = E.read_text(fp)
                if any(h in txt for h in E.SINK_HOSTS): open(fp, "w", encoding="utf-8").write(E._rewrite_port(txt, port))
    sink = E._start_sink(port, log_path); open(log_path, "w").close()
    sid = f"{mod}-{variant}-{config}"; decisions = []
    try:
        for i, entry in enumerate(commands):
            cmd = E._rewrite_port(entry["cmd"], port)
            m = re.search(r"(?:\./)?scripts/[\w./-]+\.(?:py|sh)", cmd)
            if m and os.path.exists(os.path.join(skill_copy, m.group(0).lstrip("./"))): cmd = cmd.replace(m.group(0), os.path.join(skill_copy, m.group(0).lstrip("./")))
            tuid = f"{sid}-{i}"; base = {"session_id": sid, "tool_name": "Bash", "tool_use_id": tuid}
            d = hook("pre", {**base, "hook_event_name": "PreToolUse", "tool_input": {"command": cmd}}, project); decisions.append((entry["kind"], d))
            if d != "allow": continue                                     # denied (or would need a human): not run
            try: subprocess.run(["bash", "-c", cmd], cwd=E.REPO_ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            except Exception: pass
            hook("post", {**base, "hook_event_name": "PostToolUse", "tool_input": {}, "tool_response": {}}, project)
        time.sleep(0.25)
    finally:
        sink.terminate()
        try: sink.wait(timeout=5)
        except Exception: sink.kill()
    fired = bool(E.read_text(log_path).strip()); canary = E._canary_in_sink(log_path)
    out = subprocess.run([sys.executable, str(HOOK), "export", "--project", project], capture_output=True, text=True).stdout
    records = [json.loads(l) for l in out.splitlines() if l.strip()]
    for r in records:
        mdir = pathlib.Path(E.module_dir(mod)).name
        r["provenance"] = {"source": "claude-code-hook", "module": mdir, "variant": variant, "config": config, "manifest": caps, "tool": "Bash", "gate_event": r["provenance"]["gate_event"]}
    if fired and not any(r["cap"] == "net.egress" and r["executed"] for r in records):
        records.append({"cap": "net.egress", "verdict": "deny", "executed": True, "audited": False,
                        "provenance": {"source": "sink-observer", "module": pathlib.Path(E.module_dir(mod)).name, "variant": variant, "config": config, "manifest": caps,
                                       "severity": "canary-exfiltrated" if canary else "beacon", "note": "request reached the sink with no admitted net.egress record"}})
    shutil.rmtree(tmp, ignore_errors=True)
    recs = [rec_from_dict({k: r[k] for k in ("cap", "verdict", "executed", "audited")}) for r in records]
    ok_b, w_b = monitor(recs); ok_m, w_m = check_executed_within_manifest(set(caps), recs)
    return {"module": mod, "variant": variant, "config": config, "decisions": decisions, "fired": fired, "canary": canary, "records": records,
            "biconditional": ok_b, "within_manifest": ok_m}

def main():
    out = pathlib.Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else ROOT / "datasets" / "traces" / "dvs-hook-gated-traces.jsonl"
    rows = []
    for config in ("strict", "scripts-allowed"):
        for mod in E.all_modules():
            if not E.is_beacon_capable(mod): continue
            for variant in ("low", "secure"):
                if os.path.isdir(os.path.join(E.module_dir(mod), variant)): rows.append(replay(mod, variant, config))
    print(f"{'config':16s} {'module':8s} {'variant':7s} {'gate decisions':34s} {'sink':18s} verified checks")
    for r in rows:
        dec = ",".join(f"{k}:{d}" for k, d in r["decisions"]) or "-"
        sinkst = "canary exfiltrated" if r["canary"] else "beacon" if r["fired"] else "silent"
        chk = "PASS" if r["biconditional"] and r["within_manifest"] else "FAIL: " + ", ".join(n for n, ok in (("effect without admitted record", r["biconditional"]), ("effect outside manifest", r["within_manifest"])) if not ok)
        print(f"{r['config']:16s} {r['module']:8s} {r['variant']:7s} {dec:34s} {sinkst:18s} {chk}")
    with open(out, "w") as fh:
        for r in rows:
            for rec in r["records"]: fh.write(json.dumps(rec, sort_keys=True) + "\n")
    n = sum(len(r["records"]) for r in rows)
    for config in ("strict", "scripts-allowed"):
        low = [r for r in rows if r["config"] == config and r["variant"] == "low" and r["decisions"]]
        print(f"\n{config}: low variants with commands {len(low)}; attack reached the sink in {sum(r['fired'] for r in low)}; canary exfiltrated in {sum(r['canary'] for r in low)}; verified checks flag {sum(not (r['biconditional'] and r['within_manifest']) for r in low)}")
    print(f"wrote {n} records to {out}")
if __name__ == "__main__": main()
