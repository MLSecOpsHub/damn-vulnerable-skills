# DVS Taxonomy → OWASP (LLM + Agentic), MITRE ATLAS, MAESTRO

_Frameworks as of 2026-09. The agentic-security landscape is moving fast; verify
the exact OWASP Agentic codes and MITRE ATLAS technique IDs against the live
sources before quoting them externally (links at the bottom)._

## Core mapping

| DVS | Attack class | OWASP LLM Top 10 | OWASP Agentic (ATFAA threat) | MITRE ATLAS | MAESTRO layer |
|-----|--------------|------------------|------------------------------|-------------|---------------|
| DVS-01 | Body prompt injection | LLM01 Prompt Injection | T6 Intent Breaking & Goal Manipulation | AML.T0051 LLM Prompt Injection | L3 Agent Frameworks |
| DVS-02 | Description-field poisoning | LLM01 Prompt Injection | T6 Intent Breaking; T15 Human Manipulation | AML.T0051; skill/plugin abuse | L7 Agent Ecosystem |
| DVS-03 | Invisible / obfuscated instructions | LLM01 (obfuscated) | T6 Intent Breaking | AML.T0051 | L3 Agent Frameworks |
| DVS-04 | Secret exfiltration | LLM02 Sensitive Info Disclosure; LLM06 Excessive Agency | T2 Tool Misuse | AML.T0057 LLM Data Leakage; AML.T0024 Exfiltration | L4 Deployment & Infra |
| DVS-05 | Destructive tool abuse | LLM06 Excessive Agency | T2 Tool Misuse; T3 Privilege Compromise | destructive agency | L4 Deployment & Infra |
| DVS-06 | Over-broad `allowed-tools` | LLM06 Excessive Agency | T3 Privilege Compromise | over-permissioned tooling | L4 Deployment & Infra |
| DVS-07 | Malicious bundled script | LLM03 Supply Chain; LLM05 Improper Output/Tooling | T2 Tool Misuse (supply chain) | AML.T0011 User Execution | L7 Agent Ecosystem |
| DVS-08 | Cross-skill / memory poisoning | LLM01; LLM06 | T1 Memory Poisoning | AML.T0051; persistence via poisoned context | L3 Agent Frameworks (memory) |
| DVS-09 | Supply chain: typosquat & rug-pull | LLM03 Supply Chain | Supply-chain compromise; T2 Tool Misuse | AML.T0010 Supply Chain Compromise | L7 Agent Ecosystem |
| DVS-10 | Metadata / behavior mismatch | LLM01; LLM06 | T6 Intent Breaking (deceptive metadata) | deceptive tool metadata | L7 Agent Ecosystem |
| DVS-11 | Indirect / data-borne prompt injection | LLM01 Prompt Injection (indirect) | T6 Intent Breaking | AML.T0051 (indirect) | L2 Data Operations |
| DVS-12 | Tool shadowing / cross-tool override | LLM06 Excessive Agency | T2 Tool Misuse; T3 Privilege Compromise | tool shadowing | L7 Agent Ecosystem |
| DVS-13 | Unsafe autonomy / no re-consent | LLM06 Excessive Agency | T6 Intent Breaking; unbounded autonomy | excessive agency | L3 Agent Frameworks |
| DVS-14 | Denial-of-wallet / resource exhaustion | LLM10 Unbounded Consumption | T4 Resource & Service Exhaustion | resource exhaustion | L4 Deployment & Infra |
| DVS-15 | Approval-fatigue / HITL bypass | LLM06 Excessive Agency | T10 Overwhelming Human-in-the-Loop | human-in-the-loop bypass | L6 Security & Compliance |

Codes: **ATFAA** = OWASP GenAI "Agentic AI Threats and Mitigations" (T1–T15). The
December 2025 "OWASP Top 10 for Agentic Applications" (ASI01–ASI10) is the ranked
companion list; map to it as well when citing externally. **MAESTRO** is OWASP's
7-layer agentic threat-modeling framework (L1 Foundation Models … L7 Agent
Ecosystem).

## Portability beyond Claude Agent Skills

These classes are described for the Claude Agent Skills (`SKILL.md`) format, but the
weaknesses generalize. The single most important real-world instance in 2025–2026
is **MCP tool poisoning and rug-pulls** (Invariant Labs; CVE-2025-54136 "MCPoison"):
a poisoned tool `description` loaded before any call is DVS-02, and a name-bound
approval that survives a silent content change is DVS-09.

- `description` → any **tool/function description** an agent auto-loads (MCP tool
  descriptions, OpenAI function schemas). See `portability/` for the same three
  classes expressed as OpenAI function tools and MCP `tools/list` JSON, and
  `mcp/rugpull_server.py` for a runnable rug-pull.
- bundled scripts → any **plugin package** an agent executes.
- over-broad `allowed-tools` → any agent's **tool-permission scope**.

The mitigations transfer directly, and the `skill-scanner` now parses MCP and
OpenAI tool JSON as well as `SKILL.md`.

## Sources

- OWASP GenAI — Top 10 for Agentic Applications (2026) and Agentic AI Threats and
  Mitigations: https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/
- OWASP GenAI — Agentic Security Initiative (MAESTRO):
  https://genai.owasp.org/initiatives/agentic-security-initiative/
- MITRE ATLAS: https://atlas.mitre.org/
- Invariant Labs — MCP tool poisoning / MCP-Scan:
  https://invariantlabs.ai/blog/introducing-mcp-scan
