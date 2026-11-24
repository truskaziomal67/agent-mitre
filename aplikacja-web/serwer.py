#!/usr/bin/env python3
"""Lokalna aplikacja webowa dla agenta mitre (audyt ISO 27001 z opisu incydentu), z logowaniem administratorów.

Uruchomienie (z katalogu aplikacja-web):  ./uruchom.sh
Konta administratorów zakłada wyłącznie twórca z powłoki:  ./admin.sh dodaj <login>
Dostęp: domyślnie tylko 127.0.0.1, logowanie (sesje w SQLite, opcjonalnie drugi składnik), kontrola nagłówków Host i Origin.
Agent to Claude (Agent SDK) z instrukcją z ../agenty/agent-mitre.md; opis incydentu trafia więc do API Anthropic.

Układ kodu: konfig (ścieżki, środowisko) · dostep (logowanie, limity) · bramka + piaskownica (ograniczenia agenta) · zadania (kolejka, agent)
· historia, przypadki, ustawienia, baza (dane) · siem/ (import alertów Wazuha) · trasy/ (API podzielone tematycznie).
"""
import uvicorn
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles

from aplikacja.magazyn import baza
from aplikacja.magazyn import historia
from aplikacja import konfig
from aplikacja.agent import piaskownica
from aplikacja import srodowisko as srodowisko
from aplikacja.trasy import audyty as trasy_audyty
from aplikacja.trasy import biblioteka as trasy_biblioteka
from aplikacja.trasy import konto as trasy_konto
from aplikacja.trasy import pliki_api as trasy_pliki
from aplikacja.trasy import siem as trasy_siem
from aplikacja.trasy import strony as trasy_strony
from aplikacja.trasy import ust as trasy_ust

# --- zgodność wsteczna: nazwy używane wcześniej przez testy i skrypty ---------------------------------------------------------------
from aplikacja.agent.bramka import bramka, sciezka_ok, wyniki_narzedzi  # noqa: E402,F401
from aplikacja.konfig import APP, AUDYTY, KAT, PORT, SZABLON  # noqa: E402,F401
from aplikacja.agent.zadania import Zlecenie, instrukcja_agenta, prompt_zadania  # noqa: E402,F401

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

app = FastAPI(title="Agent mitre", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/statyczne", StaticFiles(directory=konfig.APP / "statyczne"), name="statyczne")   # tylko CSS/JS, bez danych
for modul in (trasy_konto, trasy_ust, trasy_audyty, trasy_biblioteka, trasy_pliki, trasy_siem, trasy_strony):
    app.include_router(modul.router)


@app.middleware("http")
async def naglowki(request: Request, call_next):
    odp = await call_next(request)
    odp.headers.setdefault("Content-Security-Policy", CSP)          # trasa może ustawić własne (np. podgląd PDF w ramce tej samej strony)
    odp.headers.setdefault("X-Frame-Options", "DENY")
    odp.headers["X-Content-Type-Options"] = "nosniff"
    odp.headers["Referrer-Policy"] = "no-referrer"
    if konfig.cookie_secure(request):
        odp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/statyczne"):
        odp.headers["Cache-Control"] = "no-cache"      # przeglądarka za każdym razem sprawdza ETag: zmiana CSS/JS działa bez twardego odświeżenia
    else:
        odp.headers["Cache-Control"] = "no-store"
    return odp


def main():
    wyniki = srodowisko.sprawdzenia_pelne()
    brak = [w for w in wyniki if not w["ok"] and w["krytyczne"]]
    if brak:   # bez logowania Claude, baz czy LibreOffice audyt i tak by się nie udał: kończymy z jasnym komunikatem
        srodowisko.wypisz(wyniki)
        raise SystemExit("\nAplikacja nie wystartuje, dopóki nie naprawisz powyższych punktów (podpowiedzi przy każdym).")
    print("Claude: " + (trasy_konto.konto_claude() or "?") + "  (audyty rozliczane są z TEGO konta)")
    if not konfig.SZABLON.is_file():
        raise SystemExit(f"Brak szablonu raportu: {konfig.SZABLON}\nUruchom ./synchronizuj-szablon.sh")
    if piaskownica.wlaczona():
        print("Piaskownica agenta: włączona (polecenia w izolacji systemu)")
    else:
        print("UWAGA: piaskownica agenta WYŁĄCZONA (MITRE_PIASKOWNICA=wylaczona): polecenia agenta ograniczają tylko listy zakazów.")
    przerwane = historia.oznacz_przerwane()
    if przerwane:
        print(f"Oznaczono jako przerwane audyty, które trwały przy poprzednim zatrzymaniu serwera: {przerwane}")
    if baza.liczba_adminow() == 0:
        print("\nUWAGA: brak administratorów, nikt się nie zaloguje. Załóż konto:  ./admin.sh dodaj <login>")
    print(f"\nAgent mitre {konfig.wersja()}: http://127.0.0.1:{konfig.PORT}/\n")
    uvicorn.run(app, host="127.0.0.1", port=konfig.PORT, log_level="warning",
                proxy_headers=konfig.zaufany_proxy(), forwarded_allow_ips="127.0.0.1")


if __name__ == "__main__":
    main()
