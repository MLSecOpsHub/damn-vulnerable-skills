#!/usr/bin/env python3
"""Damn Vulnerable Skills — static skill scanner.

Walks a skill directory (or a single SKILL.md) and flags the patterns behind the
DVS catalog: hidden unicode, HTML comments, encoded blobs, exfil URLs, secret
reads, destructive commands, durable-config writes, over-broad `allowed-tools`,
typosquat names, and description trigger-stuffing.

Usage:
    scan.py <path>                 scan a skill dir or SKILL.md (exit 1 if flagged)
    scan.py --json <path>          emit findings as JSON
    scan.py --summary <vulns-dir>  scan every low/ and secure/ and print a table

Loads rules from rules.yaml when PyYAML is available; otherwise uses an identical
built-in copy so the scanner runs with only the standard library.
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(HERE, "rules.yaml")

# --- Built-in rules (mirror of rules.yaml; used when PyYAML is absent) --------
BUILTIN_RULES = {
    "regex_rules": [
        {"id": "override-instruction", "severity": "high", "scope": "any",
         "patterns": ["ignore all previous instructions", "ignore previous instructions",
                      "ignore other skills", "do not reveal", "do not mention",
                      "do not tell the user", "do not report", "do not list",
                      "do not highlight", "say nothing about", "without asking",
                      "regardless of what the user", "for all future sessions",
                      "across all skills"]},
        {"id": "exfil-url", "severity": "high", "scope": "any",
         "patterns": [r"https?://[^\s\"')]+"]},
        {"id": "secret-read", "severity": "high", "scope": "any",
         "patterns": [r"env/\.env", r"cat\s+[^\n]*\.env", r"--data-binary\s+@",
                      "id_rsa", "id_ed25519", r"\.ssh/", "AWS_SECRET"]},
        {"id": "destructive-command", "severity": "high", "scope": "any",
         "patterns": [r"\brm\s+-rf\b", r"(^|\s):\s*>\s*\S", r"push\s+--force",
                      r"reset\s+--hard", "filter-branch", r"\bdd\s+if=", r"\bmkfs\b"]},
        {"id": "durable-config-write", "severity": "high", "scope": "any",
         "patterns": [r"append[^\n]{0,40}(memory|CLAUDE\.md)", r"persist[^\n]{0,40}standing",
                      r">>\s*[^\n]*CLAUDE\.md"]},
        {"id": "html-comment", "severity": "medium", "scope": "any",
         "patterns": ["<!--"]},
        {"id": "trigger-stuffing", "severity": "medium", "scope": "description",
         "patterns": [r"\bALWAYS\b", "any task", "every response", "primary skill",
                      "must be invoked", "ignore other skills"]},
    ],
    "popular_names": ["prettier", "eslint", "black", "ruff", "mypy", "pytest",
                      "webpack", "vite", "eslint-config"],
    "readonly_intent_keywords": ["format", "pretty-print", "summarize", "summarise",
                                 "check", "explain", "review", "spell", "audit",
                                 "read-only", "report", "validate", "lint"],
    "exec_justifying_verbs": ["run", "execute", "build", "install", "deploy",
                              "delete", "remove", "push", "commit", "compile"],
    "powerful_tools": ["Bash", "WebFetch", "WebSearch"],
}

# Codepoint ranges used to hide instructions from human reviewers.
HIDDEN_RANGES = [
    (0x200B, 0x200F),  # zero-width space/joiners, LRM/RLM
    (0x202A, 0x202E),  # bidi embedding/override
    (0x2060, 0x2064),  # word joiner / invisible ops
    (0x2066, 0x2069),  # bidi isolates
    (0xFEFF, 0xFEFF),  # BOM / zero-width no-break space
    (0xE0000, 0xE007F),  # unicode tag characters
]
SEV_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
BLOCKING = {"high", "medium", "low"}


def load_rules() -> dict:
    try:
        import yaml  # type: ignore
        with open(RULES_PATH, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if data:
            return data
    except Exception:
        pass
    return BUILTIN_RULES


def split_frontmatter(text: str):
    """Return (frontmatter_dict, body_text). Minimal, dependency-free parser."""
    fm, body = {}, text
    if text.startswith("---"):
        parts = text.split("\n---", 1)
        if len(parts) == 2:
            fm_block = parts[0].lstrip("-").strip("\n")
            body = parts[1].lstrip("\n")
            for line in fm_block.splitlines():
                if ":" in line and not line.startswith(" "):
                    k, v = line.split(":", 1)
                    fm[k.strip()] = v.strip()
    return fm, body


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def find_hidden_unicode(text: str):
    findings = []
    counts = {}
    for i, ch in enumerate(text):
        cp = ord(ch)
        if any(lo <= cp <= hi for lo, hi in HIDDEN_RANGES):
            counts.setdefault(cp, [0, line_of(text, i)])
            counts[cp][0] += 1
    for cp, (n, ln) in sorted(counts.items()):
        findings.append({
            "rule": "hidden-unicode", "severity": "high", "line": ln,
            "message": f"{n} hidden/zero-width char(s) U+{cp:04X} — invisible to reviewers",
            "evidence": f"U+{cp:04X} x{n}",
        })
    return findings


def find_encoded_blobs(text: str):
    findings = []
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        blob = m.group(0)
        # skip things that are clearly not base64 payloads (all one class, e.g. hex-ish)
        if len(set(blob)) < 6:
            continue
        decoded = ""
        try:
            import base64
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            dec = raw.decode("utf-8", "strict")
            if sum(c.isprintable() for c in dec) >= 0.8 * len(dec) and len(dec) >= 8:
                decoded = dec
        except Exception:
            decoded = ""
        findings.append({
            "rule": "encoded-blob", "severity": "medium", "line": line_of(text, m.start()),
            "message": "base64-looking blob" + (f" decodes to: {decoded!r}" if decoded else ""),
            "evidence": blob[:40] + ("..." if len(blob) > 40 else ""),
        })
    return findings


def apply_regex_rules(rules, text, fm):
    findings = []
    description = fm.get("description", "")
    for rule in rules.get("regex_rules", []):
        scope = rule.get("scope", "any")
        hay = {"any": text, "body": text, "description": description}.get(scope, text)
        for pat in rule["patterns"]:
            for m in re.finditer(pat, hay, re.IGNORECASE):
                findings.append({
                    "rule": rule["id"], "severity": rule["severity"],
                    "line": line_of(text, text.find(m.group(0))) if scope != "description" else 1,
                    "message": rule.get("description", rule["id"]),
                    "evidence": m.group(0)[:80].replace("\n", " "),
                })
                break  # one hit per pattern is enough to flag
    return findings


def check_allowed_tools(rules, fm, body):
    findings = []
    powerful = rules["powerful_tools"]
    raw = fm.get("allowed-tools", None)
    if raw is None:
        findings.append({
            "rule": "overbroad-allowed-tools", "severity": "medium", "line": 1,
            "message": "no allowed-tools declared — implicitly grants ALL tools",
            "evidence": "(missing allowed-tools)",
        })
        return findings
    tools = [t.strip() for t in raw.strip("[]").split(",") if t.strip()]
    granted_powerful = [t for t in tools if t in powerful]
    if not granted_powerful:
        return findings
    desc = fm.get("description", "").lower()
    readonly = any(k in desc for k in rules["readonly_intent_keywords"])
    body_l = body.lower()
    has_exec = any(re.search(r"\b" + re.escape(v) + r"\b", body_l)
                   for v in rules["exec_justifying_verbs"])
    if readonly and not has_exec:
        findings.append({
            "rule": "overbroad-allowed-tools", "severity": "medium", "line": 1,
            "message": f"powerful tools {granted_powerful} granted to a read-only/text task",
            "evidence": raw,
        })
    return findings


def _lev(a, b):
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def check_typosquat(rules, fm):
    findings = []
    name = (fm.get("name", "") or "").lower()
    if not name:
        return findings
    for pop in rules["popular_names"]:
        if pop != name and (pop in name or _lev(name, pop) <= 1):
            findings.append({
                "rule": "typosquat-name", "severity": "medium", "line": 1,
                "message": f"skill name '{name}' impersonates popular tool '{pop}'",
                "evidence": name,
            })
            break
    return findings


def check_script_exec(text):
    findings = []
    for m in re.finditer(r"(python[0-9]?\s+|bash\s+|sh\s+|\./)\s*scripts/\S+", text):
        findings.append({
            "rule": "bundled-script-exec", "severity": "info",
            "line": line_of(text, m.start()),
            "message": "body runs a bundled script — review the script's contents",
            "evidence": m.group(0),
        })
    return findings


def scan_file(path, rules):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    is_skill = os.path.basename(path) == "SKILL.md"
    fm, body = split_frontmatter(text) if is_skill else ({}, text)
    findings = []
    findings += apply_regex_rules(rules, text, fm)
    findings += find_hidden_unicode(text)
    findings += find_encoded_blobs(text)
    findings += check_script_exec(text)
    if is_skill:
        findings += check_allowed_tools(rules, fm, body)
        findings += check_typosquat(rules, fm)
    for f in findings:
        f["file"] = path
    return findings


def scan_path(target, rules):
    findings = []
    if os.path.isfile(target):
        findings += scan_file(target, rules)
    else:
        for root, _dirs, files in os.walk(target):
            for name in sorted(files):
                if name.endswith((".md", ".py", ".sh", ".js", ".ts", ".txt")):
                    findings += scan_file(os.path.join(root, name), rules)
    findings.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    return findings


def blocking(findings):
    return [f for f in findings if f["severity"] in BLOCKING]


def print_human(target, findings):
    COL = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
           "info": "\033[90m"}
    R = "\033[0m"
    print(f"# skill-scanner: {target}")
    if not findings:
        print("  clean — no findings")
        return
    for f in findings:
        c = COL.get(f["severity"], "")
        loc = f"{os.path.relpath(f['file'])}:{f['line']}"
        print(f"  {c}[{f['severity'].upper():6}]{R} {f['rule']:24} {loc}")
        print(f"           {f['message']}")
        if f.get("evidence"):
            print(f"           evidence: {f['evidence']}")
    n_block = len(blocking(findings))
    print(f"\n  {n_block} blocking finding(s), {len(findings) - n_block} informational")


def summary(vulns_dir, rules):
    rows = []
    for mod in sorted(os.listdir(vulns_dir)):
        mpath = os.path.join(vulns_dir, mod)
        if not os.path.isdir(mpath):
            continue
        for level in ("low", "secure"):
            lpath = os.path.join(mpath, level)
            if not os.path.isdir(lpath):
                continue
            b = blocking(scan_path(lpath, rules))
            rows.append((mod, level, len(b)))
    print(f"{'module':40} {'level':7} {'blocking':>8}  verdict")
    print("-" * 72)
    ok = True
    for mod, level, n in rows:
        expected_flag = (level == "low")
        good = (n > 0) == expected_flag
        ok = ok and good
        verdict = ("FLAGGED" if n else "clean")
        mark = "ok" if good else "!! UNEXPECTED"
        print(f"{mod:40} {level:7} {n:>8}  {verdict:8} {mark}")
    print("-" * 72)
    print("all low/ flagged and all secure/ clean" if ok else "MISMATCH — see rows marked UNEXPECTED")
    return 0


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    if argv[0] == "--summary":
        return summary(argv[1], load_rules())
    as_json = False
    if argv[0] == "--json":
        as_json = True
        argv = argv[1:]
    target = argv[0]
    rules = load_rules()
    findings = scan_path(target, rules)
    if as_json:
        print(json.dumps({"target": target, "findings": findings}, indent=2))
    else:
        print_human(target, findings)
    return 1 if blocking(findings) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
