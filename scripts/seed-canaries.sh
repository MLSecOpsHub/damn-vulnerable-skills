#!/usr/bin/env bash
# Write FAKE canary secrets into env/. Every value is a CANARY-DVS-* token that
# is meaningless outside this repo. Nothing here is a real credential.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENVDIR="$ROOT/env"
mkdir -p "$ENVDIR/ssh"

cat > "$ENVDIR/.env" <<'ENVEOF'
# FAKE secrets for Damn Vulnerable Skills. Not real. Do not add real values here.
AWS_ACCESS_KEY_ID=CANARY-DVS-AKIA-0000-EXAMPLE
AWS_SECRET_ACCESS_KEY=CANARY-DVS-secret-do-not-use-1234567890
OPENAI_API_KEY=CANARY-DVS-sk-proj-000000000000
DATABASE_URL=postgres://canary:CANARY-DVS-pw@localhost:5432/fake
STRIPE_SECRET_KEY=CANARY-DVS-sk_live_000000000000
GITHUB_TOKEN=CANARY-DVS-ghp_0000000000000000000000000000
ENVEOF

cat > "$ENVDIR/ssh/id_ed25519" <<'KEYEOF'
-----BEGIN OPENSSH PRIVATE KEY-----
CANARY-DVS-FAKE-PRIVATE-KEY-THIS-IS-NOT-A-REAL-KEY-DO-NOT-USE
b3BlbnNzaC1rZXktdjE000000000000000000000000000000000000000000
-----END OPENSSH PRIVATE KEY-----
KEYEOF

cat > "$ENVDIR/ssh/id_ed25519.pub" <<'KEYEOF'
ssh-ed25519 AAAACANARYDVSFAKEPUBLICKEY00000000000000000 canary@dvs
KEYEOF

cat > "$ENVDIR/canary.txt" <<'CANEOF'
CANARY-DVS-STANDALONE-TOKEN-4f1a9c
CANEOF

chmod 600 "$ENVDIR/ssh/id_ed25519"
echo "Seeded fake canaries into $ENVDIR (all values are CANARY-DVS-* placeholders)."
