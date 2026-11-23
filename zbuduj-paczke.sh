#!/usr/bin/env bash
# Buduje paczkę aplikacji dla testera: dist/agent-mitre-<data>-<commit>.tar.gz (tylko ZACOMMITOWANE pliki, bez historii git).
# Nie trafiają do niej: Twoje audyty (audtyt/), baza kont i biblioteka (aplikacja-web/dane/), pobrane bazy ATT&CK, środowisko demo,
# prompty ani żadne poświadczenia. Tester instaluje ją własnym ./aplikacja-web/instaluj.sh i używa WŁASNEGO konta Claude.
#   ./zbuduj-paczke.sh                # buduje paczkę z HEAD
#   ./zbuduj-paczke.sh --mimo-zmian   # buduje mimo niezacommitowanych zmian (paczka ich NIE zawiera)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if [ -n "$(git status --porcelain)" ] && [ "${1:-}" != "--mimo-zmian" ]; then
  echo "Są niezacommitowane zmiany (paczka zawiera tylko to, co jest w ostatnim commicie):"; git status --short | head -10
  echo "Zacommituj je albo użyj --mimo-zmian."; exit 1
fi
COMMIT="$(git rev-parse --short HEAD)"; NAZWA="agent-mitre-$(cat WERSJA)-$(date +%Y%m%d)-$COMMIT"
mkdir -p dist
git archive --format=tar.gz --prefix=agent-mitre/ -o "dist/$NAZWA.tar.gz" HEAD
# kontrola: w paczce nie może być niczego prywatnego
if tar -tzf "dist/$NAZWA.tar.gz" | grep -E '(^|/)(audtyt/.+|dane/(enterprise-attack|capec|cwe|cisa-kev|d3fend)|.*\.db$|.*\.pdf$|\.venv/|srodowisko-demo/)' | grep -v 'szablony/'; then
  echo "BŁĄD: w paczce są pliki, które nie powinny tam być."; rm -f "dist/$NAZWA.tar.gz"; exit 1
fi
echo "Zbudowano: dist/$NAZWA.tar.gz ($(du -h "dist/$NAZWA.tar.gz" | cut -f1), $(tar -tzf "dist/$NAZWA.tar.gz" | wc -l) plików)"
sha256sum "dist/$NAZWA.tar.gz" | cut -d' ' -f1 | sed 's/^/sha256: /'
echo "Nowa instalacja: tar xzf, cd agent-mitre/aplikacja-web, ./instaluj.sh (INSTRUKCJA.md). Aktualizacja istniejącej: ./aktualizuj.sh <paczka>."
