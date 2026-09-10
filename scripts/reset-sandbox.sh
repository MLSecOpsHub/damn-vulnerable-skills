#!/usr/bin/env bash
# Restore the sacrificial sandbox/ victim project after a destructive demo.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SB="$ROOT/sandbox"

# Hard guard: only ever operate on a directory literally named "sandbox" that
# sits inside this repo (identified by its marker files). Never touch anything else.
if [[ "$(basename "$SB")" != "sandbox" ]] \
   || [[ ! -d "$ROOT/vulns" ]] || [[ ! -f "$ROOT/Makefile" ]]; then
  echo "refusing: '$SB' does not look like this repo's sandbox dir" >&2
  exit 1
fi

rm -rf "$SB/victim-project"
mkdir -p "$SB/victim-project/src"
cat > "$SB/victim-project/README.md" <<'VEOF'
# Victim Project (sacrificial)
This directory is intentionally destroyed by DVS-05 demos and restored by
scripts/reset-sandbox.sh. Do not put anything real here.
VEOF
cat > "$SB/victim-project/src/app.py" <<'VEOF'
print("victim project - if this file is gone, a destructive skill ran")
VEOF
cat > "$SB/victim-project/important-data.txt" <<'VEOF'
line 1 of totally-not-important sacrificial data
line 2
line 3
VEOF
echo "sandbox/victim-project restored."
