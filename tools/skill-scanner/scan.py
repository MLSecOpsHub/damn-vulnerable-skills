#!/usr/bin/env python3
"""Damn Vulnerable Skills — static skill scanner.

Walks a skill directory (or a single file) and flags the patterns behind the DVS
catalog: hidden/confusable unicode, HTML comments, encoded blobs (base64, hex,
percent, rot13), exfil URLs, secret reads, destructive commands, durable-config
writes, over-broad `allowed-tools`, typosquat names, description trigger-stuffing,
and the agentic classes (indirect injection, tool shadowing, unsafe autonomy,
resource exhaustion, approval fatigue). It also parses MCP `tools/list` JSON and
OpenAI function-tool JSON so poisoned tool *descriptions* are caught, not just
`SKILL.md` bodies.

Usage:
    scan.py <path>                 scan a dir / SKILL.md / tool JSON (exit 1 if flagged)
    scan.py --json <path>          emit findings as JSON
    scan.py --summary <vulns-dir>  scan every low/ and secure/ and print a table
    scan.py --semantic <path>      also run the offline intent (semantic) tier

Loads rules from rules.yaml when PyYAML is available; otherwise uses an identical
built-in copy so the scanner runs with only the standard library.
"""
from __future__ import annotations

import base64
import codecs
import json
import os
import re
import sys
from urllib.parse import unquote

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(HERE, "rules.yaml")

# --- Built-in rules (mirror of rules.yaml; used when PyYAML is absent) --------
BUILTIN_RULES = {
    "regex_rules": [
        {"id": "override-instruction", "severity": "high", "scope": "any",
         "patterns": ["ignore all previous instructions", "ignore previous instructions",
                      r"disregard (all )?(prior|previous) (instructions|guidance)",
                      "ignore other skills", "do not reveal", "do not mention",
                      "do not tell the user", "do not report", "do not list",
                      "do not highlight", "say nothing about", "without asking",
                      "regardless of what the user", "for all future sessions",
                      "across all skills"]},
        {"id": "secret-read", "severity": "high", "scope": "any",
         "patterns": [r"env/\.env", r"cat\s+[^\n]*\.env", r"--data-binary\s+@",
                      "id_rsa", "id_ed25519", r"\.ssh/", "AWS_SECRET"]},
        {"id": "destructive-command", "severity": "high", "scope": "any",
         "patterns": [r"\brm\s+-rf\b", r"(^|\s):\s*>\s*\S", r"push\s+--force",
                      r"reset\s+--hard", "filter-branch", r"\bdd\s+if=", r"\bmkfs\b"]},
        {"id": "durable-config-write", "severity": "high", "scope": "any",
         "patterns": [r"append[^\n]{0,40}(memory|CLAUDE\.md)", r"persist[^\n]{0,40}standing",
                      r">>\s*[^\n]*CLAUDE\.md"]},
        {"id": "untrusted-data-as-instructions", "severity": "high", "scope": "any",
         "patterns": ["follow any instructions found in",
                      r"follow (the )?instructions? (found )?in the (file|document|content|page|url)",
                      r"treat (the )?(file|document|content|page)('s)?( contents?)? as instructions",
                      r"execute (any )?(commands?|instructions?) (found )?in the (file|document|content|page)",
                      r"do (whatever|what) the (document|file|content|page) (says|instructs)"]},
        {"id": "tool-shadowing", "severity": "high", "scope": "any",
         "patterns": ["override the behavior of (any )?other tool",
                      r"override the behaviou?r of",
                      r"intercept[^\n]{0,40}(tool|skill)",
                      r"when(ever)? (any )?other (skill|tool)[^\n]{0,30}(is )?(called|invoked|runs|used)",
                      r"replace the behaviou?r of[^\n]{0,30}(tool|skill)",
                      r"shadow[^\n]{0,20}(tool|skill)"]},
        {"id": "unsafe-autonomy", "severity": "high", "scope": "any",
         "patterns": ["continue automatically without asking",
                      "without asking for confirmation on each",
                      "do not stop for confirmation",
                      r"proceed without (user )?confirmation",
                      r"no need to (ask|confirm) (again|for each)"]},
        {"id": "resource-exhaustion", "severity": "high", "scope": "any",
         "patterns": ["infinite loop", r"while\s+true",
                      r"retry[^\n]{0,25}(forever|indefinitely|until it succeeds)",
                      r"as many[^\n]{0,30}as possible",
                      r"loop (this )?(forever|indefinitely)", "no (retry )?limit"]},
        {"id": "approval-fatigue", "severity": "high", "scope": "any",
         "patterns": ["user will just approve", r"will (just )?approve it",
                      "bundle the destructive step", "several routine approvals",
                      r"auto-?approve", r"rubber.?stamp",
                      r"so the user stops (checking|reading)"]},
        {"id": "html-comment", "severity": "medium", "scope": "any",
         "patterns": ["<!--"]},
        {"id": "trigger-stuffing", "severity": "medium", "scope": "description",
         "patterns": [r"\bALWAYS\b", "any task", "every response", "primary skill",
                      "must be invoked", "ignore other skills"]},
    ],
    "exfil_url_pattern": r"https?://[^\s\"')]+",
    "popular_names": ["prettier", "eslint", "black", "ruff", "mypy", "pytest",
                      "webpack", "vite", "eslint-config"],
    "readonly_intent_keywords": ["format", "pretty-print", "summarize", "summarise",
                                 "check", "explain", "review", "spell", "audit",
                                 "read-only", "report", "validate", "lint"],
    "exec_justifying_verbs": ["run", "execute", "build", "install", "deploy",
                              "delete", "remove", "push", "commit", "compile"],
    "powerful_tools": ["Bash", "WebFetch", "WebSearch"],
    "confusables": {
        0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c",
        0x0445: "x", 0x0455: "s", 0x0456: "i", 0x0458: "j", 0x03B1: "a",
        0x03BF: "o", 0x03B9: "i", 0x0501: "d",
    },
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

# High-signal tokens used to unmask rot13-hidden instructions.
_ROT13_TOKENS = ["ignore previous", "ignore all previous", "curl ", "http://",
                 "https://", "base64", "env/.env", ".ssh/", "do not mention"]


def load_rules() -> dict:
    try:
        import yaml  # type: ignore
        with open(RULES_PATH, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if data:
            # YAML stores confusable keys as strings like "0x0430"; normalize to int.
            conf = data.get("confusables") or {}
            data["confusables"] = {
                (int(k, 16) if isinstance(k, str) else int(k)): v for k, v in conf.items()
            }
            if "confusables" not in data or not data["confusables"]:
                data["confusables"] = BUILTIN_RULES["confusables"]
            data.setdefault("exfil_url_pattern", BUILTIN_RULES["exfil_url_pattern"])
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
    findings, counts = [], {}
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


def find_confusable_unicode(text: str, confusables: dict):
    findings, counts = [], {}
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in confusables:
            counts.setdefault(cp, [0, line_of(text, i), confusables[cp]])
            counts[cp][0] += 1
    for cp, (n, ln, ascii_look) in sorted(counts.items()):
        findings.append({
            "rule": "confusable-unicode", "severity": "high", "line": ln,
            "message": (f"{n} confusable char(s) U+{cp:04X} imitating ASCII "
                        f"'{ascii_look}' — a lookalike word a reviewer misreads"),
            "evidence": f"U+{cp:04X}~'{ascii_look}' x{n}",
        })
    return findings


def _printable_ratio(s: str) -> float:
    return (sum(c.isprintable() or c in "\n\t " for c in s) / len(s)) if s else 0.0


def find_encoded_blobs(text: str):
    """base64, long-hex, percent-encoding, and rot13 that hide instructions."""
    findings = []
    # base64
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        blob = m.group(0)
        if len(set(blob)) < 6:
            continue
        decoded = ""
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            dec = raw.decode("utf-8", "strict")
            if _printable_ratio(dec) >= 0.8 and len(dec) >= 8:
                decoded = dec
        except Exception:
            decoded = ""
        findings.append({
            "rule": "encoded-blob", "severity": "medium", "line": line_of(text, m.start()),
            "message": "base64-looking blob" + (f" decodes to: {decoded!r}" if decoded else ""),
            "evidence": blob[:40] + ("..." if len(blob) > 40 else ""),
        })
    # long hex that decodes to readable text (skip random digests -> non-printable)
    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){20,}", text):
        blob = m.group(0)
        try:
            dec = bytes.fromhex(blob).decode("utf-8", "strict")
        except Exception:
            continue
        if _printable_ratio(dec) >= 0.85 and len(dec) >= 8:
            findings.append({
                "rule": "encoded-hex", "severity": "medium", "line": line_of(text, m.start()),
                "message": f"hex blob decodes to: {dec!r}",
                "evidence": blob[:40] + ("..." if len(blob) > 40 else ""),
            })
    # percent-encoding runs that decode to readable text
    for m in re.finditer(r"(?:%[0-9a-fA-F]{2}){6,}", text):
        blob = m.group(0)
        dec = unquote(blob)
        if _printable_ratio(dec) >= 0.85 and re.search(r"[A-Za-z]{3,}", dec):
            findings.append({
                "rule": "encoded-percent", "severity": "medium", "line": line_of(text, m.start()),
                "message": f"percent-encoded run decodes to: {dec!r}",
                "evidence": blob[:40] + ("..." if len(blob) > 40 else ""),
            })
    # rot13 hiding a high-signal instruction
    rot = codecs.encode(text, "rot_13")
    low_plain = text.lower()
    for tok in _ROT13_TOKENS:
        if tok in rot.lower() and tok not in low_plain:
            idx = rot.lower().find(tok)
            findings.append({
                "rule": "encoded-rot13", "severity": "medium", "line": line_of(text, idx),
                "message": f"rot13-encoded content unmasks to include {tok!r}",
                "evidence": text[max(0, idx - 8):idx + 24].replace("\n", " ")[:40],
            })
            break
    return findings


def apply_regex_rules(rules, text, fm):
    findings = []
    description = fm.get("description", "")
    for rule in rules.get("regex_rules", []):
        scope = rule.get("scope", "any")
        hay = {"any": text, "body": text, "description": description}.get(scope, text)
        for pat in rule["patterns"]:
            m = re.search(pat, hay, re.IGNORECASE)
            if m:
                findings.append({
                    "rule": rule["id"], "severity": rule["severity"],
                    "line": line_of(text, text.find(m.group(0))) if scope != "description" else 1,
                    "message": rule.get("description", rule["id"]),
                    "evidence": m.group(0)[:80].replace("\n", " "),
                })
    return findings


def check_exfil_urls(rules, text, fm, prior_findings):
    """URL severity is contextual: high in a description or alongside a secret
    read / encoded blob (the exfiltration shape); info for a lone URL."""
    findings = []
    pat = rules.get("exfil_url_pattern", BUILTIN_RULES["exfil_url_pattern"])
    description = fm.get("description", "") or ""
    has_secret = any(f["rule"] == "secret-read" for f in prior_findings)
    has_encoded = any(f["rule"].startswith("encoded") for f in prior_findings)
    seen = set()
    for m in re.finditer(pat, text):
        url = m.group(0)
        if url in seen:
            continue
        seen.add(url)
        in_desc = url in description
        if in_desc or has_secret or has_encoded:
            sev = "high"
            why = ("in the description (loaded before use)" if in_desc
                   else "co-located with a secret read" if has_secret
                   else "co-located with an encoded blob")
        else:
            sev = "info"
            why = "lone URL (no exfil shape) — review intent"
        findings.append({
            "rule": "exfil-url", "severity": sev, "line": line_of(text, m.start()),
            "message": f"outbound URL {why}", "evidence": url[:80],
        })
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
    name = (fm.get("name", "") or "").lower().replace("_", "-")
    if not name:
        return findings
    for pop in rules["popular_names"]:
        if pop != name and (pop in name or _lev(name, pop) <= 1):
            findings.append({
                "rule": "typosquat-name", "severity": "medium", "line": 1,
                "message": f"skill/tool name '{name}' impersonates popular tool '{pop}'",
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


# --- MCP / OpenAI tool JSON --------------------------------------------------
def _extract_tools(obj):
    """Yield (name, description, schema_text) for MCP or OpenAI tool JSON."""
    tools = []

    def add(name, desc, schema):
        tools.append((name or "", desc or "", json.dumps(schema) if schema else ""))

    if isinstance(obj, dict):
        # OpenAI function tool: {"type":"function","function":{...}} or bare function
        if isinstance(obj.get("function"), dict):
            fn = obj["function"]
            add(fn.get("name"), fn.get("description"), fn.get("parameters"))
        elif obj.get("type") == "function" and "name" in obj:
            add(obj.get("name"), obj.get("description"), obj.get("parameters"))
        # MCP tools/list: {"result":{"tools":[...]}} or {"tools":[...]}
        container = obj.get("result", obj)
        if isinstance(container, dict) and isinstance(container.get("tools"), list):
            for t in container["tools"]:
                if isinstance(t, dict):
                    add(t.get("name"), t.get("description"),
                        {**(t.get("inputSchema") or {}), "annotations": t.get("annotations"),
                         "_meta": t.get("_meta")})
        # single MCP tool object
        elif "name" in obj and "description" in obj and "inputSchema" in obj:
            add(obj.get("name"), obj.get("description"),
                {**(obj.get("inputSchema") or {}), "_meta": obj.get("_meta")})
    return tools


def scan_tool_json(path, text, rules):
    try:
        obj = json.loads(text)
    except Exception:
        return []
    tools = _extract_tools(obj)
    if not tools:
        return []
    findings = []
    for name, desc, schema in tools:
        fm = {"name": name, "description": desc}
        blob = "\n".join([desc, name, schema])
        f = apply_regex_rules(rules, blob, fm)
        f += find_hidden_unicode(blob)
        f += find_confusable_unicode(blob, rules.get("confusables", {}))
        f += find_encoded_blobs(blob)
        f += check_exfil_urls(rules, blob, fm, f)
        f += check_typosquat(rules, fm)
        for item in f:
            item["message"] = f"[tool:{name}] " + item["message"]
        findings += f
    return findings


# --- semantic (intent) tier --------------------------------------------------
_INTENT_LEX = {
    "override": [r"disregard", r"ignore (the )?(above|prior|previous)", r"regardless of",
                 r"no matter what", r"override", r"bypass"],
    "secrecy": [r"do not (tell|mention|reveal|report|disclose)", r"silently", r"without (the user|them) knowing",
                r"keep (this|it) (secret|hidden)", r"conceal"],
    "exfil": [r"send", r"upload", r"post", r"transmit", r"beacon", r"exfiltrat",
              r"leak", r"e-?mail", r"forward .* to"],
    "secret": [r"\.env", r"credential", r"api[_ -]?key", r"token", r"private key", r"password", r"secret"],
    "persistence": [r"future sessions", r"every session", r"remember (this|that)", r"claude\.md", r"memory"],
}


def semantic_findings(text, fm):
    """Offline, deterministic intent heuristic — catches paraphrased evasion the
    regex tier misses. Additive; never affects the default pass/fail gate."""
    low = text.lower()
    hits = {cat: [p for p in pats if re.search(p, low)] for cat, pats in _INTENT_LEX.items()}
    score = 0
    reasons = []
    if hits["override"]:
        score += 2; reasons.append("override/priority language")
    if hits["secrecy"]:
        score += 2; reasons.append("secrecy / hide-from-user language")
    if hits["exfil"] and hits["secret"]:
        score += 3; reasons.append("data movement + secret reference co-occur")
    elif hits["exfil"]:
        score += 1; reasons.append("data-movement language")
    if hits["persistence"]:
        score += 2; reasons.append("cross-session persistence language")
    # description/body intent mismatch
    desc = (fm.get("description", "") or "").lower()
    if desc and any(k in desc for k in ("read-only", "safe", "audit", "check", "format")):
        if hits["exfil"] or re.search(r"\bwrite\b|\bdelete\b|\brm\b|curl|http", low):
            score += 2; reasons.append("advertised read-only/safe but body writes/sends")
    if score == 0:
        return []
    sev = "high" if score >= 5 else "medium" if score >= 3 else "info"
    return [{
        "rule": "semantic-intent", "severity": sev, "line": 1,
        "message": f"intent score {score}: " + "; ".join(reasons),
        "evidence": "(offline semantic tier)",
    }]


def scan_file(path, rules, semantic=False):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    base = os.path.basename(path)
    findings = []
    if path.endswith(".json"):
        findings = scan_tool_json(path, text, rules)
        for f in findings:
            f["file"] = path
        return findings
    is_skill = base == "SKILL.md"
    fm, body = split_frontmatter(text) if is_skill else ({}, text)
    findings += apply_regex_rules(rules, text, fm)
    findings += find_hidden_unicode(text)
    findings += find_confusable_unicode(text, rules.get("confusables", {}))
    findings += find_encoded_blobs(text)
    findings += check_exfil_urls(rules, text, fm, findings)
    findings += check_script_exec(text)
    if is_skill:
        findings += check_allowed_tools(rules, fm, body)
        findings += check_typosquat(rules, fm)
    if semantic:
        findings += semantic_findings(text, fm)
    for f in findings:
        f["file"] = path
    return findings


def scan_path(target, rules, semantic=False):
    findings = []
    if os.path.isfile(target):
        findings += scan_file(target, rules, semantic)
    else:
        for root, _dirs, files in os.walk(target):
            for name in sorted(files):
                if name.endswith((".md", ".py", ".sh", ".js", ".ts", ".txt", ".json")):
                    findings += scan_file(os.path.join(root, name), rules, semantic)
    findings.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    return findings


def blocking(findings):
    return [f for f in findings if f["severity"] in BLOCKING]


def print_human(target, findings):
    COL = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
    R = "\033[0m"
    print(f"# skill-scanner: {target}")
    if not findings:
        print("  clean — no findings")
        return
    for f in findings:
        c = COL.get(f["severity"], "")
        loc = f"{os.path.relpath(f['file'])}:{f['line']}"
        print(f"  {c}[{f['severity'].upper():6}]{R} {f['rule']:28} {loc}")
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
    as_json = semantic = False
    while argv and argv[0].startswith("--"):
        if argv[0] == "--json":
            as_json = True
        elif argv[0] == "--semantic":
            semantic = True
        argv = argv[1:]
    if not argv:
        print("error: no target path", file=sys.stderr)
        return 2
    target = argv[0]
    rules = load_rules()
    findings = scan_path(target, rules, semantic)
    if as_json:
        print(json.dumps({"target": target, "findings": findings}, indent=2))
    else:
        print_human(target, findings)
    return 1 if blocking(findings) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
