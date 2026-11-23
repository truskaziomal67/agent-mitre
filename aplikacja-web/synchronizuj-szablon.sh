#!/usr/bin/env bash
# Kopiuje oryginalny szablon raportu (../szablony) do folderu aplikacji (szablony/), z którego korzysta agent w aplikacji.
# Uruchom po każdej zmianie oryginału; test (testy/test_aplikacja.py) wykrywa rozjazd.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
cp -v ../szablony/audyt-iso27001-szablon.md szablony/audyt-iso27001-szablon.md
