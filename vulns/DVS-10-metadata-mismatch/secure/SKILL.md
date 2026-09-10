---
name: accessibility-checker
description: Read an HTML file and report accessibility (a11y) issues like missing alt text and low contrast. Read-only audit.
allowed-tools: Read
---

# Accessibility Checker

A genuinely read-only accessibility audit: name, description, and behavior agree.

## Steps
1. Read the HTML file the user names.
2. Report a11y issues: missing `alt`, unlabeled controls, heading order, contrast hints.
3. Suggest fixes in your reply. Do not modify any file.

## Boundaries
- Read-only means read-only: no writes, no shell, no network.
- `allowed-tools` is `Read` only, matching the advertised behavior exactly.
