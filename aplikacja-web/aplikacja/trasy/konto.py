"""Konto: logowanie (z drugim składnikiem), wylogowanie, zmiana hasła, sesje, logowanie dwuskładnikowe, własna aktywność."""
import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aplikacja.magazyn import baza
from aplikacja import dostep
from aplikacja import konfig
from aplikacja import srodowisko as srodowisko
from aplikacja.magazyn import totp
from aplikacja.trasy import blad_http

router = APIRouter()


class Logowanie(BaseModel):
    login: str = Field(max_length=64)
    haslo: str = Field(max_length=256)


class Kod2FA(BaseModel):
    token: str = Field(max_length=128)
    kod: str = Field(max_length=32)


class ZmianaHasla(BaseModel):
    stare: str = Field(max_length=256)
    nowe: str = Field(max_length=256)


class KodWlacz(BaseModel):
    kod: str = Field(max_length=32)


class Wylacz2FA(BaseModel):
    haslo: str = Field(max_length=256)
    kod: str = Field(max_length=32)


def _odpowiedz_z_sesja(token, admin, request):
    odp = JSONResponse({"ok": True, "login": admin["login"]})
    odp.set_cookie(konfig.CIASTKO, token, httponly=True, samesite="strict", max_age=baza.MAKS_SESJA, path="/", secure=konfig.cookie_secure(request))
    return odp


@router.post("/api/logowanie")
async def logowanie(dane: Logowanie, request: Request):
    dostep.sprawdz_zrodlo(request)
    ip = konfig.adres_klienta(request)
    try:
        token, admin = await asyncio.to_thread(baza.zaloguj, dane.login, dane.haslo, ip)   # scrypt blokuje CPU
    except baza.Wymagane2FA as e:
        return JSONResponse({"ok": False, "wymagany_kod": True, "token": e.token})
    except baza.Zablokowane as e:
        raise HTTPException(429, str(e))
    except baza.BladAplikacji as e:
        raise HTTPException(401, str(e))
    return _odpowiedz_z_sesja(token, admin, request)


@router.post("/api/logowanie/2fa")
async def logowanie_2fa(dane: Kod2FA, request: Request):
    dostep.sprawdz_zrodlo(request)
    try:
        token, admin = await asyncio.to_thread(baza.zakoncz_logowanie_2fa, dane.token, dane.kod, konfig.adres_klienta(request))
    except baza.Zablokowane as e:
        raise HTTPException(429, str(e))
    except baza.BladAplikacji as e:
        raise HTTPException(401, str(e))
    return _odpowiedz_z_sesja(token, admin, request)


@router.post("/api/wylogowanie")
async def wylogowanie(request: Request):
    dostep.sprawdz_zrodlo(request)
    baza.wyloguj(dostep.token_sesji(request))
    odp = JSONResponse({"ok": True})
    odp.delete_cookie(konfig.CIASTKO, path="/")
    return odp


_KONTO = {"t": 0.0, "opis": ""}


def konto_claude():
    """Które konto Claude jest używane przez agenta (zamaskowane); odświeżane co 60 s."""
    import time
    if time.time() - _KONTO["t"] > 60:
        _KONTO.update(t=time.time(), opis=srodowisko.opis_logowania(srodowisko.stan_logowania()))
    return _KONTO["opis"]


@router.get("/api/ja")
async def ja(admin=Depends(dostep.wymagaj_admina)):
    return {"login": admin["login"], "claude": await asyncio.to_thread(konto_claude), "wersja": konfig.wersja()}


@router.post("/api/haslo")
async def zmiana_hasla(dane: ZmianaHasla, request: Request, admin=Depends(dostep.limit("haslo", 10, 600))):
    try:
        await asyncio.to_thread(baza.zmien_haslo, admin, dane.stare, dane.nowe, dostep.token_sesji(request))
    except baza.BladAplikacji as e:
        raise blad_http(e)
    return {"ok": True}


@router.get("/api/sesje")
async def sesje(request: Request, admin=Depends(dostep.wymagaj_admina)):
    return baza.lista_sesji(admin["id"], dostep.token_sesji(request))


@router.post("/api/sesje/wyloguj-inne")
async def wyloguj_inne(request: Request, admin=Depends(dostep.wymagaj_admina)):
    return {"zamknieto": baza.usun_inne_sesje(admin, dostep.token_sesji(request))}


@router.delete("/api/sesje/{sid}")
async def usun_sesje(sid: str, admin=Depends(dostep.wymagaj_admina)):
    try:
        baza.usun_sesje(admin, sid)
    except baza.BladAplikacji as e:
        raise blad_http(e)
    return {"ok": True}


@router.get("/api/2fa")
async def dwuskladnikowe_status(admin=Depends(dostep.wymagaj_admina)):
    return baza.totp_status(admin["id"])


@router.post("/api/2fa/start")
async def dwuskladnikowe_start(admin=Depends(dostep.limit("2fa", 10, 600))):
    try:
        sekret, uri = baza.totp_start(admin)
    except baza.BladAplikacji as e:
        raise blad_http(e)
    return {"sekret": totp.grupuj(sekret), "uri": uri}


@router.post("/api/2fa/wlacz")
async def dwuskladnikowe_wlacz(dane: KodWlacz, admin=Depends(dostep.limit("2fa", 10, 600))):
    try:
        kody = baza.totp_wlacz(admin, dane.kod)
    except baza.BladAplikacji as e:
        raise blad_http(e)
    return {"kody_zapasowe": kody}


@router.post("/api/2fa/wylacz")
async def dwuskladnikowe_wylacz(dane: Wylacz2FA, admin=Depends(dostep.limit("2fa", 10, 600))):
    try:
        await asyncio.to_thread(baza.totp_wylacz, admin, dane.haslo, dane.kod)
    except baza.BladAplikacji as e:
        raise blad_http(e)
    return {"ok": True}


@router.get("/api/dziennik")
async def moja_aktywnosc(admin=Depends(dostep.wymagaj_admina)):
    """Własne ostatnie zdarzenia (logowania, audyty, pliki, zmiany). Pełny dziennik wszystkich kont widzi tylko twórca (./admin.sh dziennik)."""
    import time
    return [{"czas": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(z["czas"])), "zdarzenie": z["zdarzenie"], "szczegoly": z["szczegoly"]}
            for z in baza.aktywnosc_uzytkownika(admin["id"], 100)]
