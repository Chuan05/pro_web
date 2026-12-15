#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <On|DetectionOnly|Off> [paranoia_level: 1..4]"
  exit 1
fi

MODE="$1"
PARANOIA="${2:-}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ ! -f .env ]; then
  cp .env.example .env
fi

sed -i "s/^WAF_RULE_ENGINE=.*/WAF_RULE_ENGINE=${MODE}/" .env
if [ -n "$PARANOIA" ]; then
  sed -i "s/^PARANOIA_LEVEL=.*/PARANOIA_LEVEL=${PARANOIA}/" .env
fi

echo "[*] Updated .env -> WAF_RULE_ENGINE=${MODE}${PARANOIA:+, PARANOIA_LEVEL=${PARANOIA}}"
docker compose up -d --force-recreate modsec-waf coraza-waf
echo "[+] ModSecurity & Coraza restarted with new WAF configuration."
