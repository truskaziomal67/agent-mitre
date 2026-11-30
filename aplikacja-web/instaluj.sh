#!/usr/bin/env bash
# Instalacja aplikacji agenta mitre na TWOIM komputerze. Aplikacja używa Twojego konta Claude (nie ma wspólnych poświadczeń).
#   ./instaluj.sh                 # pełna instalacja (pakiety, bazy, konto administratora)
#   ./instaluj.sh --bez-danych    # pomiń pobieranie baz ATT&CK/CAPEC/CWE/D3FEND/KEV (ok. 85 MB)
#   ./instaluj.sh --bez-konta     # pomiń zakładanie konta administratora
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BEZ_DANYCH=0; BEZ_KONTA=0
for a in "$@"; do case "$a" in --bez-danych) BEZ_DANYCH=1;; --bez-konta) BEZ_KONTA=1;; *) echo "Nieznana opcja: $a"; exit 2;; esac; done

echo "== 1/5 Sprawdzam system =="
if ! python3 sprawdz_srodowisko.py --system; then
  echo; echo "Zainstaluj brakujące elementy (podpowiedzi powyżej) i uruchom ./instaluj.sh ponownie."; exit 1
fi

echo; echo "== 2/5 Środowisko Pythona i pakiety =="
[ -d .venv ] || python3 -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
if [ -f requirements.lock ] && .venv/bin/python -m pip install --quiet -r requirements.lock 2>/dev/null; then echo "gotowe (dokładnie przetestowane wersje z requirements.lock)"
else .venv/bin/python -m pip install --quiet -r requirements.txt && echo "gotowe (wersje z requirements.txt; lock nie pasuje do tego Pythona)"; fi

echo; echo "== 3/5 Bazy wiedzy (MITRE ATT&CK, CAPEC, CWE, D3FEND, CISA KEV) =="
if [ "$BEZ_DANYCH" = 1 ]; then echo "pominięto (--bez-danych)"
elif [ -f ../dane/enterprise-attack.json ] && [ -f ../dane/capec.xml ] && [ -f ../dane/cwe.xml ] && [ -f ../dane/d3fend.json ] && [ -f ../dane/cisa-kev.json ]; then echo "już pobrane"
else (cd .. && python3 -I narzedzia/baza_wiedzy.py --aktualizuj); fi

echo; echo "== 4/5 Konto administratora =="
if [ "$BEZ_KONTA" = 1 ]; then echo "pominięto (--bez-konta)"
elif python3 -I -c "import sys; sys.path.insert(0,'.'); from aplikacja.magazyn import baza; sys.exit(0 if baza.liczba_adminow() else 1)"; then echo "konto już istnieje (./admin.sh lista)"
else
  read -r -p "Login administratora (małe litery, cyfry, . - _): " LOGIN
  ./admin.sh dodaj "$LOGIN"
fi

echo; echo "== 5/5 Podsumowanie =="
python3 sprawdz_srodowisko.py --pelne || { echo; echo "Coś jeszcze wymaga uwagi (patrz wyżej)."; exit 1; }
echo; echo "Gotowe. Uruchom aplikację:  ./uruchom.sh   a potem otwórz http://127.0.0.1:8765/"
