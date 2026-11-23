#!/usr/bin/env bash
# Uruchamia lokalną aplikację agenta mitre (tylko 127.0.0.1). Pierwsza instalacja: ./instaluj.sh. Konta: ./admin.sh dodaj <login>
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[ -x .venv/bin/python ] || { echo "Brak środowiska .venv. Najpierw uruchom ./instaluj.sh"; exit 1; }
exec .venv/bin/python serwer.py
