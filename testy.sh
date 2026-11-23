#!/usr/bin/env bash
# Uruchamia testy projektu.
#   ./testy.sh            # szybkie: aplikacja (jednostkowe, API, interfejs statyczny) + narzędzia (ok. 40 s, bez kosztów i bez przeglądarki)
#   ./testy.sh --e2e      # dodatkowo testy w prawdziwej przeglądarce (Playwright; ok. 25 s; wymaga: pip install -r requirements-dev.txt, playwright install chromium)
# Testy integracyjne na prawdziwym agencie KOSZTUJĄ i nie wchodzą do tego skryptu:
#   aplikacja-web/.venv/bin/python aplikacja-web/testy/integracyjne/sprawdz_piaskownice.py [--ai]
#   aplikacja-web/.venv/bin/python aplikacja-web/testy/integracyjne/pelny_audyt.py
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
PY=aplikacja-web/.venv/bin/python
[ -x "$PY" ] || PY=python3
blad=0
echo "== aplikacja: testy jednostkowe, API i statyczne =="
"$PY" -m unittest discover -s aplikacja-web/testy 2>&1 | tail -n 4
[ "${PIPESTATUS[0]}" -eq 0 ] || blad=1
echo "== narzędzia: wzorce wyników =="
python3 -I testy/uruchom_testy.py 2>&1 | tail -n 3
[ "${PIPESTATUS[0]}" -eq 0 ] || blad=1
if [ "${1:-}" = "--e2e" ]; then
  echo "== przeglądarka (Playwright) =="
  "$PY" -m unittest discover -s aplikacja-web/testy/e2e 2>&1 | tail -n 4
  [ "${PIPESTATUS[0]}" -eq 0 ] || blad=1
fi
[ "$blad" -eq 0 ] && echo "WSZYSTKO OK" || echo "SĄ BŁĘDY"
exit "$blad"
