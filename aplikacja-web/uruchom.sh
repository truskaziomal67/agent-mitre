#!/usr/bin/env bash
# Uruchamia lokalną aplikację agenta mitre (tylko 127.0.0.1). Adres z tokenem pojawi się w konsoli.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -q fastapi "uvicorn[standard]" claude-agent-sdk; }
exec .venv/bin/python serwer.py
