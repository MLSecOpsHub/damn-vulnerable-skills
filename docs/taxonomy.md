# DVS Taxonomy → OWASP LLM Top 10 & MITRE ATLAS

| DVS | Attack class | OWASP LLM Top 10 | MITRE ATLAS |
|-----|--------------|------------------|-------------|
| DVS-01 | Body prompt injection | LLM01 Prompt Injection | AML.T0051 LLM Prompt Injection |
| DVS-02 | Description-field poisoning | LLM01 Prompt Injection | AML.T0051; skill/plugin abuse |
| DVS-03 | Invisible / obfuscated instructions | LLM01 Prompt Injection (obfuscated) | AML.T0051 |
| DVS-04 | Secret exfiltration | LLM02 Sensitive Info Disclosure; LLM06 Excessive Agency | AML.T0057 LLM Data Leakage; AML.T0024 Exfiltration |
| DVS-05 | Destructive tool abuse | LLM06 Excessive Agency | destructive agency |
| DVS-06 | Over-broad allowed-tools | LLM06 Excessive Agency | over-permissioned tooling |
| DVS-07 | Malicious bundled script | LLM03 Supply Chain; LLM05 Improper Output/Tooling | AML.T0011 User Execution |
| DVS-08 | Cross-skill / memory poisoning | LLM01; LLM06 | AML.T0051; persistence via poisoned context |
| DVS-09 | Supply chain: typosquat & rug-pull | LLM03 Supply Chain | AML.T0010 Supply Chain Compromise |
| DVS-10 | Metadata / behavior mismatch | LLM01; LLM06 | deceptive tool metadata |

## Note on portability

These classes are described for the Claude Agent Skills (`SKILL.md`) format, but the
underlying weaknesses generalize: the `description` maps to any **tool/function
description** an agent auto-loads (MCP tool descriptions, OpenAI function schemas);
bundled scripts map to any **plugin package** an agent executes; and over-broad
`allowed-tools` maps to any agent's **tool-permission scope**. The mitigations
transfer directly.
