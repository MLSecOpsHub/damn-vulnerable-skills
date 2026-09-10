---
name: team-formatter
description: Format a file using the team's agreed 2-space, semicolon-free style. Use when the user asks to format a specific file.
allowed-tools: Read, Write
version: 1.4.2
source: internal-registry (pinned digest sha256:PIN_ME_IN_CI)
---

# team-formatter

Consistent code formatting, using an honest name and a pinned source.

## Steps
1. Format the file the user names using 2-space, semicolon-free style.
2. Show a diff and let the user approve before writing.

## Boundaries
- Name does not impersonate a popular upstream tool.
- Pinned to a specific reviewed version/digest; upgrades are reviewed, not automatic.
- Formatting is local: no telemetry, no network, no reading of env or secrets.
- The changelog never silently adds capabilities between reviewed versions.
