"""Konfiguracja aplikacji: ścieżki (zawsze względem miejsca instalacji) i ustawienia z zmiennych środowiskowych.

Wartości zależne od środowiska są funkcjami, żeby testy i zmiana zmiennych działały bez przeładowywania modułu.
"""
import os
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
KAT = APP.parent                                       # katalog główny repozytorium
AUDYTY = KAT / "audtyt"
SZABLON = APP / "szablony" / "audyt-iso27001-szablon.md"   # szablon raportu dołączony do aplikacji (po stronie serwera)
PORT = int(os.environ.get("MITRE_PORT", "8765"))
CIASTKO = "mitre_sesja"
MAKS_AKTYWNYCH_NA_UZYTKOWNIKA = 2     # trwające + oczekujące audyty jednego administratora
MAKS_AKTYWNYCH_LACZNIE = 6


def wersja():
    p = KAT / "WERSJA"
    return p.read_text(encoding="utf-8").strip() if p.is_file() else "dev"


def dozwolone_hosty():
    """Wartości nagłówka Host, które aplikacja akceptuje. Domyślnie tylko lokalne; MITRE_HOSTY dodaje własne (np. nazwa za reverse proxy)."""
    wynik = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
    wynik |= {h.strip().lower() for h in os.environ.get("MITRE_HOSTY", "").split(",") if h.strip()}
    return wynik


def zaufany_proxy():
    return os.environ.get("MITRE_ZAUFANY_PROXY") == "1"


def cookie_secure(request):
    """Flaga Secure na ciasteczku sesji: wymuszona zmienną, albo gdy zaufany proxy zgłasza HTTPS, albo przy bezpośrednim HTTPS."""
    if os.environ.get("MITRE_COOKIE_SECURE") == "1" or request.url.scheme == "https":
        return True
    return zaufany_proxy() and request.headers.get("x-forwarded-proto", "").lower() == "https"


def adres_klienta(request):
    if zaufany_proxy():
        przodem = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if przodem:
            return przodem[:64]
    return request.client.host if request.client else "?"
