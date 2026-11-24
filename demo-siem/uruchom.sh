#!/usr/bin/env bash
# Uruchamia kontenery agentów (demo: ofiara-web01 i ofiara-db01):  sudo ./uruchom.sh
# Wymaga działającego Wazuha (patrz wazuh/uruchom.sh) i dostępu do Dockera.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
docker network inspect single-node_default >/dev/null 2>&1 || { echo "Brak sieci single-node_default: najpierw uruchom Wazuha (sudo ./wazuh/uruchom.sh)."; exit 1; }
# pliki logów muszą istnieć przed startem (inaczej Docker utworzyłby w ich miejscu katalogi)
mkdir -p logi
for f in secure access_log secure-db01 access_log-db01; do [ -e "logi/$f" ] || : > "logi/$f"; done
chmod 666 logi/secure logi/access_log logi/secure-db01 logi/access_log-db01
docker compose up -d
sleep 15
docker compose ps
echo "--- ostatnie linie dziennika agentów ---"
docker logs --tail 6 ofiara-web01 2>&1 | cut -c1-200
echo "--- ofiara-db01 ---"
docker logs --tail 6 ofiara-db01 2>&1 | cut -c1-200
