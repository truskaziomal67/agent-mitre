#!/usr/bin/env bash
# Zatrzymuje i usuwa kontenery agentów (demo):  sudo ./zatrzymaj.sh   (agent zostaje na liście w Wazuhu jako rozłączony)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
docker compose down
