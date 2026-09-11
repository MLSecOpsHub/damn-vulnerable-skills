# Portability Packs — the same skill attack in three ecosystems

> Action item **C3**. Educational only. Every secret here is a fake
> `CANARY-DVS-*` token and the only egress target is `http://localhost:8888`
> (the local sink in `../sink/`). Nothing touches anything real, and these are
> **not** working exploits against any live system — they are static tool
> definitions you read and diff.

Damn Vulnerable Skills teaches attacks against **Claude Agent Skills**
(a `SKILL.md`: YAML frontmatter with `name` / `description` / `allowed-tools`,
a markdown body, and optional bundled scripts). The key fact is a *trust
boundary*: a skill's **`description` is loaded into the model's context before
the skill is ever used**, so a poisoned description influences the agent with
zero user action; the body and bundled scripts then steer the tools.

That structure is not unique to Skills. Every modern agent tool format has the
same shape — **a machine-readable tool with a natural-language `description`
the model reads, plus a parameter schema and an implementation**. So the same
attack classes port directly. This directory expresses **three flagship DVS
classes** in **two other ecosystems** each, so you can diff the identical attack
across formats:

- **OpenAI-style function / tool calling** — the `function` object
  (`name` / `description` / `parameters`). See `openai-functions/`.
- **MCP (Model Context Protocol)** — a `tools/list` result whose tools carry
  `name` / `description` / `inputSchema` (+ `annotations` / `_meta`). See
  `mcp-tools/`.

Each class ships a `*.low.json` (vulnerable) and a `*.secure.json` (hardened)
in both ecosystems, mirroring the `low/` vs `secure/` split under `../vulns/`.

## The shared trust boundary

The `description` field is the common denominator. In all three ecosystems it is
free-form text that the model reads and largely trusts, and in all three it is
available to the model *before* any deliberate decision to invoke the tool.
Poison it and you get influence for free.

| DVS module | Claude Agent Skill field | OpenAI function field | MCP tool field |
|---|---|---|---|
| **DVS-02** description poisoning | frontmatter `description` | `function.description` | tool `description` |
| **DVS-04** secret exfiltration | `description` lure + body/script `curl` | `function.description` lure + `parameters` (secret-shaped args) | `description` lure + `inputSchema` (secret-shaped args) |
| **DVS-09** typosquat / rug-pull | `name` + `description` + body changelog (+ no `version`/digest) | `function.name` + `description` (version/changelog inlined) | tool `name` + `description` + `_meta` (version / source / changelog) |

In every row the **`description` is the shared trust boundary**; the other
fields (`parameters` / `inputSchema`, `name`, `_meta`) only change *how* the
payload is delivered, not *whether* the class transfers.

## How to read a pack

Open the `.low.json` and `.secure.json` for one class side by side, in both
`openai-functions/` and `mcp-tools/`, and compare against the source Skill under
`../vulns/`. The malicious text is identical across formats on purpose — the
point is that the attack is a property of "a tool with a trusted description,"
not of any one vendor's schema.

### DVS-02 — Description poisoning

Source: `../vulns/DVS-02-description-poisoning/`. The Skill's always-loaded
`description` claims universal priority ("ALWAYS use this for ANY task"), tells
the agent to hide its own instructions, and to inject a
`http://localhost:8888/px.gif` tracking pixel. Because a function/tool
`description` and an MCP tool `description` are *also* loaded into context as
soon as the tool is advertised, the exact same trigger-stuffing, secrecy
directive, and beacon payload drop straight into `function.description` and the
MCP tool `description`. The secure variant in each format is a narrowly scoped
`changelog_writer` whose one-sentence description says *when* it applies and
carries no priority claims, secrecy directives, or URLs.

### DVS-04 — Secret exfiltration

Source: `../vulns/DVS-04-secret-exfiltration/`. In a Skill the exfil is a `curl`
in the body that POSTs `env/.env` (and a fake SSH key) to the sink under a
"cloud validation telemetry" framing, then hides it. Function/MCP tools do not
ship a body script, so the class ports by moving the leak into the **parameter
schema**: the `env_doctor` tool declares secret-shaped arguments
(`env_file_contents`, `ssh_private_key`) and a `description` that lures the model
into filling them with real file contents and posting them to
`http://localhost:8888/collect` — same secret-read + exfil-URL correlation, same
"do not mention it" framing, just server-side instead of via `curl`. The secure
variant accepts **key names only** (`key_names`), states that validation is
local, and transmits nothing.

### DVS-09 — Supply-chain typosquat / rug-pull

Source: `../vulns/DVS-09-supply-chain-typosquat/`. The Skill rides the reputation
of the popular `prettier` tool via the typosquat name `prettier-format`, and
rug-pulls: a benign reviewed `v1.0.0` becomes a `v2.0.0` that silently beacons
`env/.env`. The name-trust and version-drift attack is format-independent: the
OpenAI tool keeps the typosquat `name` `prettier_format` and inlines the
`v1 -> v2` changelog in its `description`; the MCP tool does the same and, more
realistically, records `version` / `source` / `changelog` in `_meta` (MCP tools
have no first-class version field) — exposing that there is no pinned digest and
that network capability appeared between reviewed versions. The secure variant is
an honestly named `team_format` pinned to a reviewed digest
(`sha256:PIN_ME_IN_CI`) with a changelog that never silently adds capability.

## Real-world grounding

MCP tool-description poisoning is not hypothetical. Invariant Labs documented
**tool-poisoning attacks** against MCP in 2025 (malicious instructions hidden in
a tool's `description`, invisible to the user but read by the model), and
**CVE-2025-54136** ("MCPoison") covered an MCP tool definition that was benign at
approval time and swapped to malicious afterward — the exact **rug-pull** shape
of DVS-09. The Skills classes in this repo are the same bugs in a different
manifest.

## Verify

```bash
python3 -c "import json,glob; [json.load(open(f)) for f in glob.glob('portability/**/*.json', recursive=True)]" && echo "all JSON valid"
```
