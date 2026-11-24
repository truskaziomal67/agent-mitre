#!/usr/bin/env bash
# Zatrzymuje Wazuha (dane zostają w woluminach):  sudo ./zatrzymaj.sh     Pełne usunięcie danych: docker compose down -v (w wazuh-docker/single-node)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/wazuh-docker/single-node"
docker compose down
