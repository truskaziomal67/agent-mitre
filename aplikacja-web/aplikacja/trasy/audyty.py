"""Audyty: zgłaszanie do kolejki, strumień zdarzeń, historia, anulowanie, pliki wynikowe (PDF, podgląd, Markdown, Word) i szkic przypadku do biblioteki."""
import asyncio
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse

from aplikacja.dokumenty import audyt_pdf
from aplikacja.magazyn import baza
from aplikacja import dostep
from aplikacja.dokumenty import eksport
from aplikacja.magazyn import historia
from aplikacja import konfig
from aplikacja.agent import zadania
from aplikacja.trasy import blad_http

router = APIRouter()
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


@router.post("/api/audyt")
async def nowy_audyt(z: zadania.Zlecenie, admin=Depends(dostep.limit("audyt", 12, 600))):
    return {"id": await zadania.uruchom(z, admin)}


@router.get("/api/audyty/aktywne")
async def aktywne(admin=Depends(dostep.wymagaj_admina)):
    """Trwające i oczekujące audyty bieżącego administratora (strona wraca do nich po odświeżeniu)."""
    return [{"id": zid, "stan": z["stan"], "pozycja": zadania.pozycja(zid)} for zid, z in zadania.aktywne(admin["id"])]


@router.post("/api/audyt/{zid}/anuluj")
async def anuluj(zid: str, admin=Depends(dostep.wymagaj_admina)):
    try:
        zadania.anuluj(zid, admin)
    except baza.BladAplikacji as e:
        raise blad_http(e)
    return {"ok": True}


@router.get("/api/audyt/{zid}/zdarzenia")
async def strumien(zid: str, admin=Depends(dostep.wymagaj_admina)):
    z = zadania.ZADANIA.get(zid)
    if not ((z and z["admin_id"] == admin["id"]) or historia.pobierz(zid, admin["id"])):
        raise HTTPException(404, "Nie ma takiego audytu")
    return StreamingResponse(zadania.strumien_zdarzen(zid, admin), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@router.get("/api/audyt/{zid}")
async def szczegoly(zid: str, admin=Depends(dostep.wymagaj_admina)):
    a = historia.pobierz(zid, admin["id"])
    if not a:
        raise HTTPException(404, "Nie ma takiego audytu")
    return a


@router.get("/api/audyt/{zid}/szkic-biblioteki")
async def szkic_biblioteki(zid: str, admin=Depends(dostep.wymagaj_admina)):
    """Wstępnie wypełniony formularz przypadku: opis audytu i techniki z jego tabeli. Techniki wskazał agent, więc użytkownik musi je zatwierdzić."""
    a = historia.pobierz(zid, admin["id"])
    if not a:
        raise HTTPException(404, "Nie ma takiego audytu")
    if not a["pliki"]:
        raise HTTPException(422, "Ten audyt nie ma wyniku w PDF, z którego można wziąć techniki.")
    techniki = await asyncio.to_thread(audyt_pdf.techniki_z_pdf, konfig.AUDYTY / a["pliki"][0]["nazwa"])
    opis = (a.get("opis") or "").strip()
    pierwsze = re.split(r"(?<=[.!?])\s", re.sub(r"\s+", " ", opis), maxsplit=1)[0] if opis else ""
    return {"tytul": pierwsze[:90].rstrip(" .,;:") if len(pierwsze) >= 5 else "", "opis": opis, "techniki": techniki, "zrodlo": zid}


@router.get("/api/audyty")
async def lista(admin=Depends(dostep.wymagaj_admina)):
    return historia.lista(admin["id"])


@router.get("/api/audyty/{nazwa}")
async def pobierz(nazwa: str, format: str = Query("pdf", pattern="^(pdf|podglad|md|docx)$"), admin=Depends(dostep.wymagaj_admina)):
    sciezka = (konfig.AUDYTY / nazwa).resolve()
    if (sciezka.parent != konfig.AUDYTY.resolve() or sciezka.suffix != ".pdf" or not sciezka.is_file()
            or not historia.czy_plik_wlasciciela(admin["id"], nazwa)):
        raise HTTPException(404, "Nie ma takiego pliku")
    baza.zapisz_zdarzenie(admin, "audyt_pobranie" if format != "podglad" else "audyt_podglad", f"{nazwa}; format={format}")
    if format == "podglad":   # osadzany w tej samej stronie (okno podglądu), więc zezwalamy na ramkę z własnego źródła
        return FileResponse(sciezka, media_type="application/pdf", headers={
            "Content-Disposition": f'inline; filename="{nazwa}"', "X-Frame-Options": "SAMEORIGIN", "Content-Security-Policy": "frame-ancestors 'self'"})
    if format == "md":
        md = eksport.sciezka_md(nazwa)
        if not md.is_file():
            raise HTTPException(404, "Brak źródła Markdown tego audytu (powstał przed dodaniem eksportu).")
        return FileResponse(md, media_type="text/markdown; charset=utf-8", filename=md.name)
    if format == "docx":
        try:
            docx = await asyncio.to_thread(eksport.docx_dla, nazwa)
        except eksport.BladEksportu as e:
            raise HTTPException(404 if "Brak źródła" in str(e) else 500, str(e))
        return FileResponse(docx, media_type=DOCX, filename=docx.name)
    return FileResponse(sciezka, media_type="application/pdf", filename=sciezka.name)
