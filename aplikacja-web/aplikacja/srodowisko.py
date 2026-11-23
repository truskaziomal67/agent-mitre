#!/usr/bin/env python3
"""Sprawdza, czy komputer ma wszystko, czego potrzebuje aplikacja agenta mitre. Tylko biblioteka standardowa (działa przed instalacją).

  python3 sprawdz_srodowisko.py --system   # programy w systemie (Python, Claude Code, LibreOffice, pdftotext) i logowanie Claude
  python3 sprawdz_srodowisko.py --pelne    # dodatkowo pakiety z .venv, pobrane bazy, szablon, konto administratora
Kod wyjścia: 0 = wszystko krytyczne jest, 1 = czegoś brakuje.

Ważne: aplikacja używa konta Claude zalogowanego NA TYM komputerze (przez `claude`). Nie ma żadnych wspólnych poświadczeń.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
KAT = APP.parent
DANE = KAT / "dane"
DANE_WYMAGANE = ["enterprise-attack.json", "capec.xml", "cwe.xml", "d3fend.json", "cisa-kev.json"]
MIN_PYTHON = (3, 10)


def pozycja(ok, nazwa, szczegol="", podpowiedz="", krytyczne=True):
    return {"ok": ok, "nazwa": nazwa, "szczegol": szczegol, "podpowiedz": podpowiedz, "krytyczne": krytyczne}


def _uruchom(cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def zamaskuj_email(email):
    if not email or "@" not in email:
        return ""
    l, d = email.split("@", 1)
    return f"{l[:1]}***@{d}"


def stan_logowania():
    """Wynik `claude auth status` jako słownik albo None (brak claude / błąd)."""
    if not shutil.which("claude"):
        return None
    p = _uruchom(["claude", "auth", "status"])
    if not p:
        return None
    try:
        return json.loads(p.stdout)
    except ValueError:
        return None


def opis_logowania(stan):
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "używany będzie klucz API z ANTHROPIC_API_KEY (rozliczenie za tokeny na koncie tego klucza)"
    if stan and stan.get("loggedIn"):
        konto = zamaskuj_email(stan.get("email", ""))
        plan = stan.get("subscriptionType") or stan.get("planTier") or "?"
        return f"zalogowano metodą {stan.get('authMethod', '?')}, plan: {plan}" + (f", konto: {konto}" if konto else "")
    return ""


def sprawdzenia_systemowe():
    wyniki = []
    v = sys.version_info
    wyniki.append(pozycja(v >= MIN_PYTHON, "Python", f"{v.major}.{v.minor}.{v.micro}",
                          f"Potrzebny Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} lub nowszy (python.org / menedżer pakietów systemu)."))
    claude = shutil.which("claude")
    p = _uruchom(["claude", "--version"]) if claude else None
    wyniki.append(pozycja(bool(claude), "Claude Code (polecenie `claude`)", (p.stdout.strip() if p else ""),
                          "Zainstaluj Claude Code: https://code.claude.com/docs/en/setup"))
    stan = stan_logowania() if claude else None
    opis = opis_logowania(stan)
    wyniki.append(pozycja(bool(opis), "Logowanie do Claude (Twoje własne konto)", opis,
                          "Zaloguj się własnym kontem: `claude auth login` (abonament) albo ustaw własny ANTHROPIC_API_KEY."))
    office = shutil.which("libreoffice") or shutil.which("soffice")
    wyniki.append(pozycja(bool(office), "LibreOffice (zamiana audytu na PDF)", office or "",
                          "Linux: `sudo apt install libreoffice-writer`; macOS: `brew install --cask libreoffice`."))
    wyniki.append(pozycja(bool(shutil.which("pdftotext")), "pdftotext (odczyt plików PDF)", shutil.which("pdftotext") or "",
                          "Linux: `sudo apt install poppler-utils`; macOS: `brew install poppler`."))
    if os.environ.get("MITRE_PIASKOWNICA", "").strip().lower() == "wylaczona":
        wyniki.append(pozycja(True, "Piaskownica agenta", "WYŁĄCZONA zmienną MITRE_PIASKOWNICA (polecenia agenta chroni tylko lista zakazów)", krytyczne=False))
    else:
        ok = sys.platform == "darwin" or bool(shutil.which("bwrap") and shutil.which("socat"))
        wyniki.append(pozycja(ok, "Piaskownica agenta (izolacja poleceń: bubblewrap + socat)", "dostępna" if ok else "",
                              "Linux: `sudo apt install bubblewrap socat` (macOS ma izolację wbudowaną). Świadome wyłączenie, niezalecane: MITRE_PIASKOWNICA=wylaczona."))
    return wyniki


def sprawdzenia_pelne():
    wyniki = sprawdzenia_systemowe()
    venv_py = APP / ".venv" / "bin" / "python"
    if venv_py.exists():
        p = _uruchom([str(venv_py), "-c", "import fastapi, uvicorn, claude_agent_sdk"], timeout=60)
        wyniki.append(pozycja(bool(p and p.returncode == 0), "Pakiety Pythona w .venv", "fastapi, uvicorn, claude-agent-sdk",
                              "Uruchom ./instaluj.sh"))
    else:
        wyniki.append(pozycja(False, "Środowisko .venv", "", "Uruchom ./instaluj.sh"))
    brak = [f for f in DANE_WYMAGANE if not (DANE / f).exists()]
    wyniki.append(pozycja(not brak, "Bazy ATT&CK, CAPEC, CWE, D3FEND, KEV (dane/)", ("brak: " + ", ".join(brak)) if brak else "komplet",
                          "Pobierz: `python3 -I narzedzia/baza_wiedzy.py --aktualizuj` w katalogu głównym repozytorium (lub ./instaluj.sh)."))
    iso = [f for f in ("iso27001-2022-zalacznik-a.md", "aspekty-bezpieczenstwa.md") if not (DANE / f).exists()]
    wyniki.append(pozycja(not iso, "Dane ISO 27001 (dane/*.md)", ("brak: " + ", ".join(iso)) if iso else "komplet", "Przywróć pliki z repozytorium."))
    szablon = APP / "szablony" / "audyt-iso27001-szablon.md"
    wyniki.append(pozycja(szablon.is_file(), "Szablon raportu", str(szablon.relative_to(KAT)) if szablon.is_file() else "", "Uruchom ./synchronizuj-szablon.sh"))
    incydent = KAT / "incydent" / "incydent.sh"
    wyniki.append(pozycja(incydent.is_file(), "Moduł mapowania incydentu (incydent/)", "", "Przywróć katalog incydent/ z repozytorium."))
    try:
        sys.path.insert(0, str(APP))
        from aplikacja.magazyn import baza
        n = baza.liczba_adminow()
        wyniki.append(pozycja(n > 0, "Konto administratora", f"aktywnych: {n}", "Załóż: ./admin.sh dodaj <login>", krytyczne=False))
    except Exception as e:  # noqa: BLE001 - diagnostyka
        wyniki.append(pozycja(False, "Baza kont", f"{type(e).__name__}: {e}", "", krytyczne=False))
    return wyniki


def wypisz(wyniki):
    for w in wyniki:
        znak = "OK " if w["ok"] else ("BRAK" if w["krytyczne"] else "UWAGA")
        print(f"[{znak:<5}] {w['nazwa']}" + (f": {w['szczegol']}" if w["szczegol"] else ""))
        if not w["ok"] and w["podpowiedz"]:
            print(f"         -> {w['podpowiedz']}")
    return all(w["ok"] or not w["krytyczne"] for w in wyniki)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--system", action="store_true")
    a.add_argument("--pelne", action="store_true")
    o = a.parse_args()
    if not (o.system or o.pelne):
        a.print_help()
        return 2
    return 0 if wypisz(sprawdzenia_pelne() if o.pelne else sprawdzenia_systemowe()) else 1


if __name__ == "__main__":
    sys.exit(main())
