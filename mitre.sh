#!/usr/bin/env bash
# Uruchamia agenta agent-mitre na opisie incydentu.
# Użycie:
#   ./mitre.sh "szyfrowanie plików, usunięte shadow copies, notatka z okupem"
#   ./mitre.sh -f opis.txt          # opis z pliku
#   echo "opis..." | ./mitre.sh     # opis ze stdin
#   ./mitre.sh -s "powershell encoded"   # tylko wyszukiwarka, bez AI
set -euo pipefail

KATALOG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$KATALOG"

uzycie() {
  sed -n '2,7p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-1}"
}

TRYB=agent
case "${1:-}" in
  -h|--help) uzycie 0 ;;
  -s) TRYB=szukaj; shift ;;
  -f)
    [[ -n "${2:-}" && -r "$2" ]] || { echo "Nie można odczytać pliku: ${2:-}" >&2; exit 1; }
    OPIS="$(cat "$2")"; shift 2 ;;
esac

if [[ -z "${OPIS:-}" ]]; then
  if [[ $# -gt 0 ]]; then
    OPIS="$*"
  elif [[ ! -t 0 ]]; then
    OPIS="$(cat)"
  else
    uzycie
  fi
fi

if [[ "$TRYB" == szukaj ]]; then
  # wyszukiwanie po opisie robi mitre-incydent-raport (BM25 + słownik PL->EN); mitre_szukaj.py ma tylko --id, --taktyka, --zapisz-pdf
  exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/incydent/incydent.sh" -n 10 "$OPIS"
fi

command -v claude >/dev/null || { echo "Brak polecenia 'claude' w PATH." >&2; exit 1; }
[[ -f dane/enterprise-attack.json ]] || { echo "Brak dane/enterprise-attack.json" >&2; exit 1; }

exec claude --agent agent-mitre -p "Objawy incydentu:
$OPIS"
