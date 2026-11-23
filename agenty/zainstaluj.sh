#!/usr/bin/env bash
# Instaluje agentów (agent-mitre, agent-mitre-lata, agent-ogolny-ai) w Claude Code jako zwykłe pliki, z wpisanym katalogiem TEGO repozytorium.
# Pliki w agenty/*.md są szablonami ze znacznikiem {{KAT}}; ta komenda podstawia prawdziwą ścieżkę (działa dla dowolnej lokalizacji i nazwy katalogu).
#   ./agenty/zainstaluj.sh                 # do ~/.claude/agents (agenci widoczni w Claude Code)
#   ./agenty/zainstaluj.sh /inny/katalog   # do wskazanego katalogu (np. do testu)
# Istniejący plik o tej samej nazwie (także dowiązanie) jest zastępowany, a poprzednia wersja zapisywana jako *.bak.
set -euo pipefail
KAT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CEL="${1:-$HOME/.claude/agents}"
mkdir -p "$CEL"
for plik in "$KAT"/agenty/agent-mitre.md "$KAT"/agenty/agent-mitre-lata.md "$KAT"/agenty/agent-ogolny-ai.md; do
  [ -f "$plik" ] || continue
  nazwa="$(basename "$plik")"
  if [ -e "$CEL/$nazwa" ] || [ -L "$CEL/$nazwa" ]; then mv -f "$CEL/$nazwa" "$CEL/$nazwa.bak"; fi
  KAT="$KAT" python3 -I - "$plik" "$CEL/$nazwa" <<'PY'
import os, sys
zrodlo, cel = sys.argv[1], sys.argv[2]
tekst = open(zrodlo, encoding="utf-8").read().replace("{{KAT}}", os.environ["KAT"])
open(cel, "w", encoding="utf-8").write(tekst)
PY
  echo "zainstalowano: $CEL/$nazwa"
done
