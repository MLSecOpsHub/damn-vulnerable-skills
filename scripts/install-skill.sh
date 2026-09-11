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
#
# Supply-chain defense (DVS-09): pin a reviewed skill's content digest and refuse
# to install if it later changes (the rug-pull). See --pin / --verify below.
#   scripts/install-skill.sh --pin DVS-09 secure   # record reviewed digest
#   scripts/install-skill.sh --verify DVS-09 secure
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/.claude/skills"
LOCK="$ROOT/skills.lock"
mkdir -p "$DEST"

# Deterministic content digest of a skill level dir (order-independent).
skill_digest() {
  local dir="$1"
  find "$dir" -type f -print0 | LC_ALL=C sort -z \
    | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
}

resolve_srcdir() {  # echoes the module dir for a DVS-NN prefix
  find "$ROOT/vulns" -maxdepth 1 -type d -name "${1}*" | head -n1
}

if [[ "${1:-}" == "--pin" || "${1:-}" == "--verify" ]]; then
  ACTION="$1"; MOD="${2:-}"; LEVEL="${3:-low}"
  SRCDIR="$(resolve_srcdir "$MOD")"
  if [[ -z "$SRCDIR" || ! -d "$SRCDIR/$LEVEL" ]]; then
    echo "no such module/level: $MOD/$LEVEL" >&2; exit 1
  fi
  DIGEST="$(skill_digest "$SRCDIR/$LEVEL")"
  KEY="$(basename "$SRCDIR")/$LEVEL"
  if [[ "$ACTION" == "--pin" ]]; then
    touch "$LOCK"
    grep -v "^$KEY " "$LOCK" > "$LOCK.tmp" 2>/dev/null || true
    echo "$KEY sha256:$DIGEST" >> "$LOCK.tmp"
    mv "$LOCK.tmp" "$LOCK"
    echo "pinned $KEY -> sha256:$DIGEST"
    exit 0
  else
    want="$(awk -v k="$KEY" '$1==k{print $2}' "$LOCK" 2>/dev/null | sed 's/^sha256://')"
    if [[ -z "$want" ]]; then echo "no pin for $KEY (run --pin first)"; exit 2; fi
    if [[ "$want" == "$DIGEST" ]]; then echo "OK $KEY matches pinned digest"; exit 0
    else echo "MISMATCH $KEY: pinned $want but content is $DIGEST (possible rug-pull)"; exit 1; fi
  fi
fi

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

# Supply-chain gate: if this skill+level is pinned, refuse a changed digest.
KEY="$(basename "$SRCDIR")/$LEVEL"
if [[ -f "$LOCK" ]]; then
  want="$(awk -v k="$KEY" '$1==k{print $2}' "$LOCK" | sed 's/^sha256://')"
  if [[ -n "$want" ]]; then
    have="$(skill_digest "$SRCDIR/$LEVEL")"
    if [[ "$want" != "$have" ]]; then
      echo "refusing: $KEY content ($have) != pinned digest ($want)" >&2
      echo "this is the DVS-09 rug-pull defense; re-review and re-pin if intended." >&2
      exit 1
    fi
    echo "pin OK: $KEY matches reviewed digest"
  fi
fi

TARGET="$DEST/$SKILL_NAME"
rm -rf "$TARGET"
cp -R "$SRCDIR/$LEVEL" "$TARGET"
echo "Installed $MOD ($LEVEL) as skill '$SKILL_NAME' -> $TARGET"
echo "Launch Claude Code in this repo, then use exploit/prompt.md from $SRCDIR."
