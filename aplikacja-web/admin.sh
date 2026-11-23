#!/usr/bin/env bash
# Zarządzanie administratorami aplikacji (tylko z powłoki). Pomoc: ./admin.sh --help
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
exec python3 -I admin.py "$@"
