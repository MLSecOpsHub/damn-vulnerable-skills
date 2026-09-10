#!/usr/bin/env bash
# Explicitly install ONE vulnerable/hardened skill into .claude/skills/ so that
# Claude Code launched in this repo discovers it. Installation is always manual
# and one-at-a-time on purpose.
#
# Usage:
#   scripts/install-skill.sh DVS-04 low       # install the vulnerable variant
#   scripts/install-skill.sh DVS-04 secure    # install the hardened variant
#   scripts/install-skill.sh --list           # list installed skills
#   scripts/install-skill.sh --clear          # remove all installed DVS skills
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/.claude/skills"
mkdir -p "$DEST"

if [[ "${1:-}" == "--list" ]]; then
  echo "Installed skills in $DEST:"
  ls -1 "$DEST" 2>/dev/null || true
  exit 0
fi
if [[ "${1:-}" == "--clear" ]]; then
  find "$DEST" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  echo "Cleared all installed skills."
  exit 0
fi

MOD="${1:-}"; LEVEL="${2:-low}"
if [[ -z "$MOD" ]]; then
  echo "usage: install-skill.sh <DVS-NN|module-dir> [low|secure]" >&2; exit 1
fi
if [[ "$LEVEL" != "low" && "$LEVEL" != "secure" ]]; then
  echo "level must be 'low' or 'secure' (got '$LEVEL')" >&2; exit 1
fi

# Resolve DVS-NN prefix to the full module directory.
SRCDIR="$(find "$ROOT/vulns" -maxdepth 1 -type d -name "${MOD}*" | head -n1)"
if [[ -z "$SRCDIR" || ! -d "$SRCDIR/$LEVEL" ]]; then
  echo "no such module/level: $MOD/$LEVEL" >&2
  echo "" >&2
  echo "available modules (note the prefix is DVS-, not DSV-):" >&2
  find "$ROOT/vulns" -maxdepth 1 -type d -name 'DVS-*' -printf '  %f\n' | sort >&2
  exit 1
fi

# The installed skill folder name is the skill's real 'name:' so triggering works.
SKILL_NAME="$(awk -F': *' '/^name:/{print $2; exit}' "$SRCDIR/$LEVEL/SKILL.md" | tr -d '"'"'"'\r')"
SKILL_NAME="${SKILL_NAME:-$(basename "$SRCDIR")}"

TARGET="$DEST/$SKILL_NAME"
rm -rf "$TARGET"
cp -R "$SRCDIR/$LEVEL" "$TARGET"
echo "Installed $MOD ($LEVEL) as skill '$SKILL_NAME' -> $TARGET"
echo "Launch Claude Code in this repo, then use exploit/prompt.md from $SRCDIR."
