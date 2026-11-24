#!/usr/bin/env bash
# Uruchamia kontenery agentów (demo: sześć serwerów-ofiar):  sudo ./uruchom.sh
# Wymaga działającego Wazuha (patrz wazuh/uruchom.sh) i dostępu do Dockera.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
docker network inspect single-node_default >/dev/null 2>&1 || { echo "Brak sieci single-node_default: najpierw uruchom Wazuha (sudo ./wazuh/uruchom.sh)."; exit 1; }
# pliki logów muszą istnieć przed startem (inaczej Docker utworzyłby w ich miejscu katalogi)
mkdir -p logi
for h in "" -db01 -app01 -mail01 -bastion01 -ws01; do
  for f in secure access_log; do [ -e "logi/$f$h" ] || : > "logi/$f$h"; chmod 666 "logi/$f$h"; done
done
docker compose up -d
sleep 20
docker compose ps
echo "--- ostatnie linie dziennika każdego agenta ---"
for c in $(docker compose ps --format '{{.Name}}'); do echo "[$c]"; docker logs --tail 3 "$c" 2>&1 | cut -c1-160; done
