#!/usr/bin/env bash
# Uruchamia incydent_raport.py (opis incydentu -> raport MITRE ATT&CK). Opcje: patrz ./incydent.sh --help
# Przykład: ./incydent.sh -f przyklady/ransomware.txt --klient "Nazwa" [--ai]
# Baza ATT&CK: domyślnie ../dane/enterprise-attack.json względem tego katalogu (zmienna MITRE_DANE nadpisuje).
set -euo pipefail
# Bez `cd`: ścieżki względne z argumentów (-f, -o, --navigator) liczą się od katalogu, z którego uruchomiono skrypt.
# Sam kod nie zależy od bieżącego katalogu (ścieżki liczy z __file__).
KATALOG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -I "$KATALOG/narzedzia/incydent_raport.py" "$@"
