#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  echo "[*] Created .env from .env.example"
fi

mkdir -p logs/modsec logs/coraza reports

echo "[*] Building and starting DVWA + ModSecurity + Coraza + Dashboard..."
docker compose up -d --build

echo "[*] Waiting for DVWA healthcheck..."
for i in $(seq 1 30); do
  if docker inspect --format='{{.State.Health.Status}}' dvwa-app 2>/dev/null | grep -q "healthy"; then
    echo "[+] DVWA is healthy."
    break
  fi
  sleep 2
done

source .env
echo ""
echo "=========================================================="
echo "  WAF Lab is running!"
echo "  - DVWA Direct (No WAF) : http://localhost:${DVWA_DIRECT_PORT:-8081}"
echo "  - ModSecurity + CRS v4 : http://localhost:${MODSEC_PORT:-8080}"
echo "  - Coraza WAF + CRS v4  : http://localhost:${CORAZA_PORT:-8082}"
echo "  - Monitoring Dashboard : http://localhost:${DASHBOARD_PORT:-8085}"
echo "=========================================================="
