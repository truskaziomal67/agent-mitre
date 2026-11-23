#!/usr/bin/env bash
# Usługa systemowa UŻYTKOWNIKA (systemd --user): aplikacja startuje sama po zalogowaniu i wstaje po awarii. Bez uprawnień administratora.
#   ./zainstaluj-usluge.sh              # tylko zapisuje plik usługi i pokazuje, jak ją włączyć (nic nie uruchamia)
#   ./zainstaluj-usluge.sh --wlacz      # zapisuje, włącza autostart i uruchamia usługę
#   ./zainstaluj-usluge.sh --usun       # zatrzymuje i usuwa usługę
#   ./zainstaluj-usluge.sh --plik-do KATALOG   # tylko zapisuje plik usługi do wskazanego katalogu (np. do sprawdzenia)
# Start bez logowania do sesji (np. po restarcie serwera domowego): jednorazowo `sudo loginctl enable-linger $USER`.
set -euo pipefail
KAT_APP="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAZWA="agent-mitre.service"
CEL="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
TRYB="zapisz"
case "${1:-}" in --wlacz) TRYB="wlacz";; --usun) TRYB="usun";; --plik-do) CEL="${2:?podaj katalog}"; TRYB="plik";; "") ;; *) echo "Nieznana opcja: $1"; exit 2;; esac

if [ "$TRYB" = "usun" ]; then
  systemctl --user disable --now "$NAZWA" 2>/dev/null || true
  rm -f "$CEL/$NAZWA"; systemctl --user daemon-reload; echo "Usługa usunięta."; exit 0
fi
[ -x "$KAT_APP/.venv/bin/python" ] || { echo "Brak środowiska .venv. Najpierw uruchom ./instaluj.sh"; exit 1; }
SCIEZKA_CLAUDE="$(command -v claude || true)"
[ -n "$SCIEZKA_CLAUDE" ] || { echo "Nie znaleziono polecenia claude (Claude Code) w PATH."; exit 1; }
mkdir -p "$CEL"
cat > "$CEL/$NAZWA" <<UNIT
[Unit]
Description=Agent mitre (lokalna aplikacja webowa, tylko 127.0.0.1)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$KAT_APP
ExecStart=$KAT_APP/.venv/bin/python $KAT_APP/serwer.py
# Claude Code (polecenie claude) musi być w PATH usługi; logowanie Claude bierze się z konta użytkownika, który uruchamia usługę
Environment=PATH=$(dirname "$SCIEZKA_CLAUDE"):/usr/local/bin:/usr/bin:/bin
Environment=PYTHONUNBUFFERED=1
Restart=on-failure
RestartSec=5
# ochrona: usługa nie zdobywa dodatkowych uprawnień i nie widzi pamięci współdzielonej systemu
NoNewPrivileges=true
PrivateTmp=false

[Install]
WantedBy=default.target
UNIT
echo "Zapisano: $CEL/$NAZWA"
if [ "$TRYB" = "wlacz" ]; then
  systemctl --user daemon-reload && systemctl --user enable --now "$NAZWA"
  sleep 3; systemctl --user --no-pager status "$NAZWA" | head -6
  echo "Logi: journalctl --user -u agent-mitre -f   | Zatrzymanie: systemctl --user stop agent-mitre   | Usunięcie: ./zainstaluj-usluge.sh --usun"
elif [ "$TRYB" = "zapisz" ]; then
  echo "Aby włączyć autostart i uruchomić: ./zainstaluj-usluge.sh --wlacz   (albo: systemctl --user daemon-reload && systemctl --user enable --now agent-mitre)"
  echo "Uwaga: usługa używa portu ${MITRE_PORT:-8765}; zatrzymaj najpierw ręcznie uruchomiony serwer."
fi
