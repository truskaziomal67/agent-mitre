#!/usr/bin/env bash
# Zatrzymuje i usuwa kontenery agentów (demo):  sudo ./zatrzymaj.sh   (agenty zostają na liście w Wazuh jako rozłączone;
# po ponownym uruchomieniu nowe kontenery rejestrują się od nowa, więc stare wpisy mogą blokować tę samą nazwę do godziny)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
docker compose down
