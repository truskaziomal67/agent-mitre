"""Kontrola dostępu: źródło żądania (Host/Origin), wymagane logowanie i ograniczanie liczby zapytań."""
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request

from aplikacja.magazyn import baza
from aplikacja import konfig


def sprawdz_zrodlo(request: Request):
    hosty = konfig.dozwolone_hosty()
    if request.headers.get("host", "").lower() not in hosty:
        raise HTTPException(403, "Niedozwolony host")
    origin = request.headers.get("origin")
    if origin and urlparse(origin).netloc.lower() not in hosty:
        raise HTTPException(403, "Niedozwolone źródło")


def token_sesji(request: Request):
    return request.cookies.get(konfig.CIASTKO)


def admin_lub_none(request: Request):
    sprawdz_zrodlo(request)
    return baza.admin_z_sesji(token_sesji(request))


def wymagaj_admina(request: Request):
    admin = admin_lub_none(request)
    if not admin:
        raise HTTPException(401, "Wymagane logowanie")
    return admin


# --- ograniczanie liczby zapytań (w pamięci, na administratora; chroni przed pętlą w skrypcie i przypadkowym kosztem) --------------
_OKNA = defaultdict(deque)
_BLOKADA = threading.Lock()


def zresetuj_limity():
    with _BLOKADA:
        _OKNA.clear()


def limit(nazwa, maks, okno_s):
    """Zależność FastAPI: najwyżej `maks` zapytań `nazwa` na administratora w oknie `okno_s` sekund, inaczej 429 z Retry-After."""
    def zaleznosc(admin=Depends(wymagaj_admina)):
        teraz = time.time()
        with _BLOKADA:
            okno = _OKNA[(nazwa, admin["id"])]
            while okno and teraz - okno[0] > okno_s:
                okno.popleft()
            if len(okno) >= maks:
                czekaj = max(1, int(okno_s - (teraz - okno[0])) + 1)
                raise HTTPException(429, f"Za dużo zapytań. Spróbuj ponownie za {czekaj} s.", headers={"Retry-After": str(czekaj)})
            okno.append(teraz)
        return admin
    return zaleznosc
