"""Ustawienia użytkownika (wygląd i domyślne opcje audytu)."""
from fastapi import APIRouter, Depends, HTTPException

from aplikacja.magazyn import baza
from aplikacja import dostep
from aplikacja.magazyn import ustawienia

router = APIRouter()


@router.get("/api/ustawienia")
async def ustawienia_pobierz(admin=Depends(dostep.wymagaj_admina)):
    return {"ustawienia": ustawienia.pobierz(admin["id"]), "opis": ustawienia.opis_dla_interfejsu()}


@router.put("/api/ustawienia")
async def ustawienia_zapisz(zmiany: dict, admin=Depends(dostep.wymagaj_admina)):
    try:
        return {"ustawienia": ustawienia.zapisz(admin, zmiany)}
    except baza.BladAplikacji as e:
        raise HTTPException(422, str(e))


@router.delete("/api/ustawienia")
async def ustawienia_resetuj(admin=Depends(dostep.wymagaj_admina)):
    return {"ustawienia": ustawienia.resetuj(admin)}
