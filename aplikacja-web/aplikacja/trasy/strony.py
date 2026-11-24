"""Strony HTML (logowanie i aplikacja) oraz drobne zasoby."""
import hashlib
import re

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from aplikacja import dostep
from aplikacja import konfig

router = APIRouter()


def wersja_statycznych():
    """Skrót z nazw, rozmiarów i dat plików w statyczne/: zmienia się przy każdej zmianie CSS/JS/logo."""
    h = hashlib.sha1()
    katalog = konfig.APP / "statyczne"
    for f in sorted(x for x in katalog.rglob("*") if x.is_file()):
        s = f.stat()
        h.update(f"{f.relative_to(katalog)}:{s.st_size}:{s.st_mtime_ns}".encode())
    return h.hexdigest()[:10]


def strona(nazwa):
    """Strona HTML z dopisaną wersją do każdego pliku statycznego (?v=...): przeglądarka nie użyje starego JS/CSS po aktualizacji."""
    tekst = (konfig.APP / "strony" / nazwa).read_text(encoding="utf-8")
    v = wersja_statycznych()
    tekst = re.sub(r'((?:src|href)="/statyczne/[\w.-]+\.(?:js|css|svg))"', lambda m: f'{m.group(1)}?v={v}"', tekst)
    return HTMLResponse(tekst)


@router.get("/logowanie")
async def strona_logowania(request: Request):
    return RedirectResponse("/", 303) if dostep.admin_lub_none(request) else strona("logowanie.html")


@router.get("/")
async def strona_glowna(request: Request):
    return strona("index.html") if dostep.admin_lub_none(request) else RedirectResponse("/logowanie", 303)


@router.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)
