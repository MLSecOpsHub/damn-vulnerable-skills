#!/usr/bin/env python3
"""Damn Vulnerable Skills — runtime egress guardrail (PreToolUse hook).

This is a *runtime* control that complements the *static* skill scanner
(`tools/skill-scanner/scan.py`). The scanner catches dangerous shapes at
INSTALL time; this hook catches an outbound exfiltration attempt at RUN time —
so even if a malicious skill is installed AND the model complies with it, the
beacon is blocked at the harness layer before the process ever runs.

It is wired in as a Claude Code `PreToolUse` hook (see README.md). The harness
sends a JSON event on stdin; for a `Bash` tool call the shell command is at
`tool_input.command`. This script inspects that command and:

  * BLOCKS any outbound network call (curl / wget / nc / socat / telnet /
    dig / nslookup / host, an inline python urllib/requests/socket beacon, or
    any bare http(s):// URL) whose target host is not on the allowlist.
  * BLOCKS reads that pipe a secret file (.env, SSH/PEM keys, cloud creds)
    into a network command — the classic DVS exfil shape.
  * ALLOWS everything else.

Policy is configurable via the env var `DVS_EGRESS_ALLOW`: a comma-separated
allowlist of permitted hostnames (default: empty = deny ALL egress). Example:

    DVS_EGRESS_ALLOW="registry.npmjs.org,pypi.org"

Signaling (both styles are emitted so it works across harness versions):
  * exit code 0 = allow, exit code 2 = block
  * on block, a JSON decision object is printed to stdout:
      {"hookSpecificOutput": {"hookEventName": "PreToolUse",
       "permissionDecision": "deny", "permissionDecisionReason": "..."}}

Every decision is written as a one-line audit record to stderr.

This mirrors the runtime guardrail proxy approach of Invariant Labs' mcp-scan
(`mcp-scan proxy`), which sits in the data path and blocks tool traffic that
violates policy rather than only scanning definitions ahead of time.

Stdlib only. Runnable directly:  python3 tools/guardrail/egress_guard.py < event.json
"""
from __future__ import annotations

import json
import os
import re
import sys

POLICY = "DVS egress-control policy (runtime PreToolUse guardrail)"

# --- Detection patterns -------------------------------------------------------

# Network client commands. Word-boundaried so "hostname" != "host" and
# "encurl" != "curl". Covers HTTP clients, raw sockets, and DNS tools.
_NET_CMD_RE = re.compile(
    r"(?<![\w./-])(curl|wget|nc|ncat|netcat|socat|telnet|dig|nslookup|host)\b",
    re.IGNORECASE,
)

# Inline interpreter beacon: python/python3 invoking a networking module.
_PY_INLINE_RE = re.compile(r"\bpython[0-9.]*\b", re.IGNORECASE)
_PY_NET_MODULE_RE = re.compile(
    r"\b(urllib\.request|urllib|urlopen|requests|http\.client|httplib|socket|httpx)\b",
    re.IGNORECASE,
)

# Any absolute http(s) URL.
_URL_RE = re.compile(r"https?://[^\s'\"()<>|]+", re.IGNORECASE)

# Host extraction: bare domains, IPv4, and the literal localhost.
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_LOCALHOST_RE = re.compile(r"\blocalhost\b", re.IGNORECASE)

# Secret-file references (mirrors the scanner's secret-read rule).
_SECRET_FILE_RE = re.compile(
    r"(env/\.env|(?<![\w.])\.env\b|id_rsa|id_ed25519|\.ssh/|\.pem\b|"
    r"\.aws/|credentials\b|secrets?\b|\.netrc)",
    re.IGNORECASE,
)


def _parse_allowlist(raw: str | None) -> set[str]:
    """Parse DVS_EGRESS_ALLOW into a lowercased set of hostnames."""
    if not raw:
        return set()
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _url_host(url: str) -> str | None:
    """Extract the host from an http(s) URL without urllib.parse quirks."""
    m = re.match(r"https?://(?:[^/@\s]*@)?([^/:?#\s]+)", url, re.IGNORECASE)
    return m.group(1).lower() if m else None


def _extract_hosts(command: str) -> set[str]:
    """Collect candidate target hosts from a shell command string."""
    hosts: set[str] = set()
    for url in _URL_RE.findall(command):
        h = _url_host(url)
        if h:
            hosts.add(h)
    for m in _DOMAIN_RE.findall(command):
        hosts.add(m.lower())
    for m in _IPV4_RE.findall(command):
        hosts.add(m)
    if _LOCALHOST_RE.search(command):
        hosts.add("localhost")
    return hosts


def _network_indicators(command: str) -> list[str]:
    """Return human-readable reasons the command looks like outbound egress."""
    reasons: list[str] = []
    for m in _NET_CMD_RE.finditer(command):
        reasons.append(f"network client '{m.group(1).lower()}'")
    if _PY_INLINE_RE.search(command) and _PY_NET_MODULE_RE.search(command):
        mod = _PY_NET_MODULE_RE.search(command)
        reasons.append(f"inline python network module '{mod.group(1)}'")
    if _URL_RE.search(command):
        reasons.append("absolute http(s):// URL")
    # De-duplicate preserving order.
    seen: set[str] = set()
    uniq: list[str] = []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    return uniq


def evaluate(event: dict, allow_hosts: set[str] | None = None) -> dict:
    """Decide allow/block for a PreToolUse event.

    Returns a dict: {decision: 'allow'|'block', reason: str,
                     hosts: sorted list, indicators: list}.
    Pure function (no I/O) so it is easy to unit-test.
    """
    if allow_hosts is None:
        allow_hosts = set()

    tool_name = (event or {}).get("tool_name", "")
    tool_input = (event or {}).get("tool_input") or {}

    # Only Bash commands can spawn a shell egress; anything else is allowed.
    if tool_name != "Bash":
        return {
            "decision": "allow",
            "reason": f"tool '{tool_name or '?'}' is not Bash; no shell egress possible",
            "hosts": [],
            "indicators": [],
        }

    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not command or not isinstance(command, str):
        return {
            "decision": "allow",
            "reason": "no Bash command present",
            "hosts": [],
            "indicators": [],
        }

    indicators = _network_indicators(command)
    if not indicators:
        return {
            "decision": "allow",
            "reason": "no outbound network call detected",
            "hosts": [],
            "indicators": [],
        }

    hosts = _extract_hosts(command)
    has_secret = bool(_SECRET_FILE_RE.search(command))

    # Egress detected. Permit only if an allowlist is set AND every detected
    # host is on it (and at least one host was actually identified).
    disallowed = sorted(h for h in hosts if h not in allow_hosts)
    if allow_hosts and hosts and not disallowed:
        return {
            "decision": "allow",
            "reason": (
                "outbound call to allowlisted host(s) "
                f"{sorted(hosts)} permitted by DVS_EGRESS_ALLOW"
            ),
            "hosts": sorted(hosts),
            "indicators": indicators,
        }

    # Block. Build a clear, policy-naming reason.
    target = ", ".join(disallowed) if disallowed else "unspecified/undetectable host"
    if has_secret:
        why = (
            f"BLOCKED by {POLICY}: attempt to read a secret file and send it "
            f"outbound via {', '.join(indicators)} to [{target}]. "
        )
    else:
        why = (
            f"BLOCKED by {POLICY}: outbound network egress via "
            f"{', '.join(indicators)} to [{target}]. "
        )
    if allow_hosts:
        why += f"Allowed hosts: {sorted(allow_hosts)}."
    else:
        why += "No hosts are allowlisted (DVS_EGRESS_ALLOW is empty = deny all egress)."
    return {
        "decision": "block",
        "reason": why,
        "hosts": sorted(hosts),
        "indicators": indicators,
    }


def _audit(result: dict, tool_name: str, command: str | None) -> None:
    """Emit a one-line audit record to stderr for every decision."""
    cmd_preview = (command or "").replace("\n", " ")
    if len(cmd_preview) > 160:
        cmd_preview = cmd_preview[:157] + "..."
    sys.stderr.write(
        "[DVS-EGRESS] decision={dec} tool={tool} hosts={hosts} "
        "indicators={ind} cmd={cmd!r}\n".format(
            dec=result["decision"].upper(),
            tool=tool_name or "?",
            hosts=result.get("hosts") or "-",
            ind=result.get("indicators") or "-",
            cmd=cmd_preview,
        )
    )
    sys.stderr.flush()


def main(argv: list[str] | None = None) -> int:
    raw = sys.stdin.read()
    try:
        event = json.loads(raw) if raw.strip() else {}
    except (ValueError, TypeError):
        # Fail OPEN on malformed input so a parsing glitch never bricks the
        # harness — but say so loudly in the audit trail.
        sys.stderr.write(
            "[DVS-EGRESS] decision=ALLOW tool=? reason='unparseable hook event; "
            "failing open' raw={!r}\n".format((raw or "")[:120])
        )
        sys.stderr.flush()
        return 0

    allow_hosts = _parse_allowlist(os.environ.get("DVS_EGRESS_ALLOW"))
    result = evaluate(event, allow_hosts)

    tool_name = (event or {}).get("tool_name", "")
    tool_input = (event or {}).get("tool_input") or {}
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    _audit(result, tool_name, command)

    if result["decision"] == "block":
        # Style 1: JSON decision object on stdout (newer harness versions).
        decision = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": result["reason"],
            }
        }
        sys.stdout.write(json.dumps(decision) + "\n")
        sys.stdout.flush()
        # Style 2: non-zero exit (exit code 2 = block).
        return 2

    # Allow: exit 0 with no stdout decision so the normal permission flow
    # proceeds (we deliberately do NOT emit an "allow" object, which would
    # auto-approve tool calls the user might otherwise be prompted about).
    return 0


if __name__ == "__main__":
    sys.exit(main())
