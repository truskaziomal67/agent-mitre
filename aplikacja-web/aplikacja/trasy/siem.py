"""Import z SIEM (Wazuh): alerty z pliku lub z Wazuh Indexera i opis incydentu z alertów (z maskowaniem). Tylko odczyt z SIEM.

Dziennik zdarzeń dostaje wyłącznie źródło i liczby, nigdy treści alertów.
"""
import asyncio
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated
from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from aplikacja import dostep
from aplikacja.magazyn import baza
from aplikacja.siem import opis as siem_opis
from aplikacja.siem import wazuh

router = APIRouter()
ID_TECHNIKI = r"^T\d{4}(\.\d{3})?$"
FORMAT_CZASU = "%Y-%m-%dT%H:%M"
MAKS_ZAKRES = timedelta(days=7)
MAKS_ALERTOW_OPISU = 500


class TechnikaIn(BaseModel):
    id: str = Field(pattern=ID_TECHNIKI)
    nazwa: str = Field(default="", max_length=200)
    taktyka: str = Field(default="", max_length=200)


class AlertIn(BaseModel):
    """Znormalizowany alert odesłany przez klienta: dane niezaufane, więc pełna walidacja długości i formatów."""
    id: str = Field(default="", max_length=100)
    czas: str = Field(max_length=40)
    host: str | None = Field(default=None, max_length=200)
    waga: int = Field(default=0, ge=0, le=15)
    opis: str = Field(default="", max_length=500)
    grupy: list[Annotated[str, Field(max_length=100)]] = Field(default_factory=list, max_length=30)
    techniki: list[TechnikaIn] = Field(default_factory=list, max_length=30)
    dane: dict[str, Annotated[str, Field(max_length=200)]] = Field(default_factory=dict)
    log: str = Field(default="", max_length=300)

    @field_validator("czas")
    @classmethod
    def _czas(cls, v):
        if wazuh._czas(v) is None:
            raise ValueError("czas musi być w formacie ISO-8601")
        return wazuh._czas(v).isoformat(timespec="seconds")

    @field_validator("dane")
    @classmethod
    def _dane(cls, v):
        nieznane = set(v) - set(wazuh.POLA_DANYCH)
        if nieznane:
            raise ValueError("nieobsługiwane pola danych: " + ", ".join(sorted(nieznane))[:200])
        return v


class OpisIn(BaseModel):
    alerty: list[AlertIn] = Field(min_length=1, max_length=MAKS_ALERTOW_OPISU)
    maskuj: bool = True


class ZapytanieWazuh(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    od: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")
    do_: str = Field(alias="do", pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")
    host: str | None = Field(default=None, max_length=200)
    min_waga: int = Field(default=7, ge=0, le=15)
    bez_sca: bool = True          # pomiń skany zgodności (grupa sca)


def _blad(e: wazuh.BladSiem):
    return HTTPException(e.kod, e.komunikat)


@router.post("/api/siem/plik")
async def z_pliku(request: Request, admin=Depends(dostep.limit("siem_plik", 30, 600))):
    """Surowe ciało = plik z alertami (alerts.json/NDJSON, tablica JSON, odpowiedź OpenSearch); nazwa w nagłówku X-Nazwa-Pliku."""
    nazwa = Path(unquote(request.headers.get("x-nazwa-pliku", ""))[:200]).name or "plik"
    za_duzy = HTTPException(413, f"Plik jest za duży (max {wazuh.MAKS_BAJTOW // (1024 * 1024)} MB).")
    dl = request.headers.get("content-length")
    if dl and dl.isdigit() and int(dl) > wazuh.MAKS_BAJTOW:
        raise za_duzy
    dane = bytearray()
    async for kawalek in request.stream():
        dane += kawalek
        if len(dane) > wazuh.MAKS_BAJTOW:
            raise za_duzy
    try:
        wynik = await asyncio.to_thread(wazuh.parsuj_plik, bytes(dane))
    except wazuh.BladSiem as e:
        raise _blad(e) from None
    baza.zapisz_zdarzenie(admin, "siem_import", f"źródło=plik; alertów={len(wynik['alerty'])}; pominięto={wynik['pominieto']}; "
                                                f"ucięto={'tak' if wynik['ucieto'] else 'nie'}")
    return {"zrodlo": "plik", "nazwa": nazwa, **wynik}


@router.get("/api/siem/wazuh/stan")
async def stan_wazuh(admin=Depends(dostep.wymagaj_admina)):
    return wazuh.stan()


@router.post("/api/siem/wazuh/alerty")
async def z_wazuha(z: ZapytanieWazuh, admin=Depends(dostep.limit("siem_wazuh", 30, 600))):
    """Alerty z Wazuh Indexera w zakresie czasu lokalnego serwera (maks. 7 dni), waga >= min_waga, opcjonalnie jeden host."""
    if not wazuh.konfiguracja():
        raise HTTPException(503, "Wazuh Indexer nie jest skonfigurowany na serwerze (zmienne MITRE_WAZUH_URL, MITRE_WAZUH_UZYTKOWNIK, "
                                 "MITRE_WAZUH_HASLO). Możesz wczytać alerty z pliku.")
    try:
        od = datetime.strptime(z.od, FORMAT_CZASU).astimezone()      # czas lokalny serwera
        do = datetime.strptime(z.do_, FORMAT_CZASU).astimezone()
    except ValueError:
        raise HTTPException(422, "Nieprawidłowa data (oczekiwany format RRRR-MM-DDTGG:MM).") from None
    if do <= od:
        raise HTTPException(422, "Koniec zakresu musi być późniejszy niż początek.")
    if do - od > MAKS_ZAKRES:
        raise HTTPException(422, "Zakres czasu może obejmować najwyżej 7 dni.")
    host = (z.host or "").strip() or None
    try:
        wynik = await asyncio.to_thread(wazuh.pobierz_alerty, od, do, host, z.min_waga, z.bez_sca)
    except wazuh.BladSiem as e:
        raise _blad(e) from None
    baza.zapisz_zdarzenie(admin, "siem_import", f"źródło=wazuh; alertów={len(wynik['alerty'])}; ucięto={'tak' if wynik['ucieto'] else 'nie'}")
    return {"zrodlo": "wazuh", **wynik}


@router.post("/api/siem/opis")
async def opis(dane: OpisIn, admin=Depends(dostep.limit("siem_opis", 60, 600))):
    """Opis incydentu z alertów (chronologicznie), techniki wskazane przez SIEM i statystyka maskowania."""
    wynik = await asyncio.to_thread(siem_opis.zbuduj, [a.model_dump() for a in dane.alerty], dane.maskuj)
    baza.zapisz_zdarzenie(admin, "siem_opis", f"alertów={len(dane.alerty)}; maskowanie={'tak' if dane.maskuj else 'nie'}; "
                                              f"znaków={len(wynik['opis'])}")
    return wynik
