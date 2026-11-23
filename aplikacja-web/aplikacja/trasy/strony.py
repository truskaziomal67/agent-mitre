"""Strony HTML (logowanie i aplikacja) oraz drobne zasoby."""
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from aplikacja import dostep
from aplikacja import konfig

router = APIRouter()


def strona(nazwa):
    return HTMLResponse((konfig.APP / "strony" / nazwa).read_text(encoding="utf-8"))


@router.get("/logowanie")
async def strona_logowania(request: Request):
    return RedirectResponse("/", 303) if dostep.admin_lub_none(request) else strona("logowanie.html")


@router.get("/")
async def strona_glowna(request: Request):
    return strona("index.html") if dostep.admin_lub_none(request) else RedirectResponse("/logowanie", 303)


@router.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)
