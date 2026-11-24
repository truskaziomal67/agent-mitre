#!/usr/bin/env bash
# Pobiera oficjalny zestaw wazuh-docker (single-node) w stałej wersji i przypina wszystkie porty do 127.0.0.1. Bez sudo:  ./przygotuj.sh
# Panel będzie pod https://127.0.0.1:8443, Indexer pod https://127.0.0.1:9200. Oryginalny plik zostaje jako docker-compose.yml.orig.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
WERSJA=v4.14.10
[ -d wazuh-docker ] || git clone -q --depth 1 --branch "$WERSJA" https://github.com/wazuh/wazuh-docker.git wazuh-docker
cd wazuh-docker/single-node
[ -f docker-compose.yml.orig ] || cp docker-compose.yml docker-compose.yml.orig
python3 -I - <<'PY'
from pathlib import Path
p = Path("docker-compose.yml"); t = p.read_text()
for stary, nowy in (('      - "1514:1514"', '      - "127.0.0.1:1514:1514"'), ('      - "1515:1515"', '      - "127.0.0.1:1515:1515"'),
                    ('      - "514:514/udp"', '      - "127.0.0.1:514:514/udp"'), ('      - "55000:55000"', '      - "127.0.0.1:55000:55000"'),
                    ('      - "9200:9200"', '      - "127.0.0.1:9200:9200"'), ('      - 443:5601', '      - "127.0.0.1:8443:5601"')):
    if stary in t:
        t = t.replace(stary, nowy)
    elif nowy not in t:
        raise SystemExit(f"Nieoczekiwany układ docker-compose.yml (brak: {stary.strip()}); sprawdź wersję zestawu.")
p.write_text(t)
print("porty przypięte do 127.0.0.1")
PY
echo "Gotowe. Teraz uruchom (z sudo): sudo ./uruchom.sh"
