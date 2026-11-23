#!/usr/bin/env bash
# Aktualizacja z nowej paczki z zachowaniem danych. Pomoc: ./aktualizuj.sh --help
set -euo pipefail
exec python3 -I "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/aktualizuj.py" "$@"
