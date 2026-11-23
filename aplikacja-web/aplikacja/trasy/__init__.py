"""Trasy HTTP aplikacji, podzielone tematycznie. Wspólne mapowanie błędów aplikacji na odpowiedzi HTTP."""
from fastapi import HTTPException

from aplikacja.magazyn import baza


def blad_http(e):
    if isinstance(e, baza.Zablokowane):
        return HTTPException(429, str(e))
    if isinstance(e, baza.BrakUprawnien):
        return HTTPException(403, str(e))
    if isinstance(e, baza.NieIstnieje):
        return HTTPException(404, str(e))
    return HTTPException(422, str(e))
