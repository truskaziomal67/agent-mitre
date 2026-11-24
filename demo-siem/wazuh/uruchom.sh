#!/usr/bin/env bash
# Generuje certyfikaty (raz) i uruchamia Wazuh single-node:  sudo ./uruchom.sh   (najpierw ./przygotuj.sh)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[ -d wazuh-docker/single-node ] || { echo "Najpierw uruchom ./przygotuj.sh"; exit 1; }
cd wazuh-docker/single-node
if [ ! -f config/wazuh_indexer_ssl_certs/root-ca.pem ]; then
  echo "== generowanie certyfikatów =="
  docker compose -f generate-indexer-certs.yml run --rm generator
fi
echo "== start Wazuha (pierwsze pobranie obrazów może potrwać kilka minut) =="
docker compose up -d
docker compose ps
echo "Panel: https://127.0.0.1:8443 (certyfikat samopodpisany). Indexer wstaje 1-3 minuty: https://127.0.0.1:9200"
