"""Biblioteka przypadków: lista, podgląd, dodawanie, zmiana i usuwanie własnych wpisów, załączniki PDF, sprawdzanie technik."""
import asyncio

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from aplikacja.magazyn import baza
from aplikacja import dostep
from aplikacja.dokumenty import pliki
from aplikacja.magazyn import przypadki
from aplikacja.trasy import blad_http

router = APIRouter()


class PrzypadekIn(BaseModel):
    tytul: str = Field(max_length=200)
    opis: str = Field(max_length=pliki.MAKS_ZNAKOW + 1000)
    techniki: list[str] = Field(max_length=100)
    zanonimizowane: bool = False
    pdf_b64: str | None = Field(default=None, max_length=7_200_000)
    usun_pdf: bool = False     # tylko przy zmianie: skasuj istniejący załącznik


class TechnikiIn(BaseModel):
    techniki: list[str] = Field(max_length=100)


def blad_przypadku(e):
    if isinstance(e, (baza.BrakUprawnien, baza.NieIstnieje)):
        raise blad_http(e)
    return JSONResponse({"detail": str(e), "wykryto": getattr(e, "wykryto", [])}, status_code=422)


def _dla_uzytkownika(p, admin):
    p = dict(p)
    p["moj"] = p.pop("autor_id", None) == admin["id"]
    return p


@router.get("/api/przypadki")
async def lista(admin=Depends(dostep.wymagaj_admina)):
    return [_dla_uzytkownika(p, admin) for p in przypadki.lista()]


@router.post("/api/przypadki")
async def dodaj(dane: PrzypadekIn, admin=Depends(dostep.limit("przypadki", 40, 600))):
    try:
        pid = await asyncio.to_thread(przypadki.dodaj, admin, dane.tytul, dane.opis, dane.techniki, dane.zanonimizowane, dane.pdf_b64)
    except baza.BladAplikacji as e:
        return blad_przypadku(e)
    return {"id": pid}


@router.post("/api/techniki/sprawdz")
async def techniki_sprawdz(dane: TechnikiIn, admin=Depends(dostep.wymagaj_admina)):
    try:
        return przypadki.sprawdz_techniki(dane.techniki)
    except baza.BladAplikacji as e:
        return blad_przypadku(e)


@router.get("/api/przypadki/{pid}")
async def jeden(pid: int, admin=Depends(dostep.wymagaj_admina)):
    p = przypadki.pobierz(pid)
    if not p:
        raise HTTPException(404, "Nie ma takiego przypadku")
    return _dla_uzytkownika(p, admin)


@router.put("/api/przypadki/{pid}")
async def zmien(pid: int, dane: PrzypadekIn, admin=Depends(dostep.limit("przypadki", 40, 600))):
    try:
        await asyncio.to_thread(przypadki.zmien, admin, pid, dane.tytul, dane.opis, dane.techniki, dane.zanonimizowane, dane.pdf_b64, dane.usun_pdf)
    except baza.BladAplikacji as e:
        return blad_przypadku(e)
    return {"id": pid}


@router.delete("/api/przypadki/{pid}")
async def usun(pid: int, admin=Depends(dostep.wymagaj_admina)):
    try:
        przypadki.usun_wlasny(admin, pid)
    except baza.BladAplikacji as e:
        raise blad_http(e)
    return {"ok": True}


@router.get("/api/przypadki/{pid}/pdf")
async def pdf(pid: int, admin=Depends(dostep.wymagaj_admina)):
    w = przypadki.pobierz_pdf(pid)
    if not w:
        raise HTTPException(404, "Ten przypadek nie ma załącznika PDF")
    baza.zapisz_zdarzenie(admin, "przypadek_pdf_pobrany", f"id={pid}")
    return Response(w[0], media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="przypadek-{pid}.pdf"'})
