"""Wczytywanie pliku z opisem incydentu (zawartość trafia do pola tekstowego, plik nie jest zapisywany)."""
import asyncio
from pathlib import Path
from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Request

from aplikacja.magazyn import baza
from aplikacja import dostep
from aplikacja.dokumenty import pliki

router = APIRouter()


@router.post("/api/plik")
async def wczytaj_plik(request: Request, admin=Depends(dostep.limit("plik", 40, 600))):
    """Surowe ciało żądania = zawartość pliku; nazwa w nagłówku X-Nazwa-Pliku (bez multipart, bez dodatkowych zależności)."""
    nazwa = unquote(request.headers.get("x-nazwa-pliku", ""))[:200] or "plik"
    dl = request.headers.get("content-length")
    if dl and dl.isdigit() and int(dl) > pliki.MAKS_BAJTOW:
        raise HTTPException(413, f"Plik jest za duży (max {pliki.MAKS_BAJTOW // (1024 * 1024)} MB).")
    dane = bytearray()
    async for kawalek in request.stream():
        dane += kawalek
        if len(dane) > pliki.MAKS_BAJTOW:
            raise HTTPException(413, f"Plik jest za duży (max {pliki.MAKS_BAJTOW // (1024 * 1024)} MB).")
    try:
        tekst, n = await asyncio.to_thread(pliki.wyciagnij, nazwa, bytes(dane))
    except pliki.BladPliku as e:
        raise HTTPException(e.kod, e.komunikat)
    baza.zapisz_zdarzenie(admin, "plik_wczytany", f"{Path(nazwa).name}; bajtów={len(dane)}; znaków={n}")
    return {"nazwa": Path(nazwa).name, "tekst": tekst, "znakow": n}
