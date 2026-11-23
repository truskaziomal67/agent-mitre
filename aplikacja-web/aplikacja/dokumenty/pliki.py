"""Wyciąganie tekstu z plików z opisem incydentu (.txt, .md, .log, .docx, .pdf). Bez nowych zależności.

Pliki nie są zapisywane na stałe: tekst trafia do pola opisu, gdzie użytkownik może go jeszcze poprawić.
Pliki traktujemy jako niezaufane: lista rozszerzeń + sprawdzenie sygnatury, limity rozmiaru, brak parsera XML dla .docx
(wyrażenia regularne, więc bez rozwijania encji), pdftotext z limitem czasu i stron.
"""
import html
import io
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

MAKS_BAJTOW = 2 * 1024 * 1024
MAKS_XML = 20 * 1024 * 1024      # po rozpakowaniu (ochrona przed bombą zip)
MAKS_ZNAKOW = 20000
ROZSZERZENIA = {".txt", ".md", ".log", ".docx", ".pdf"}


class BladPliku(Exception):
    def __init__(self, komunikat, kod=400):
        super().__init__(komunikat)
        self.komunikat, self.kod = komunikat, kod


def _tekst_zwykly(dane):
    if b"\x00" in dane[:8192]:
        raise BladPliku("To nie wygląda na plik tekstowy (zawiera dane binarne).", 415)
    for kodowanie in ("utf-8-sig", "cp1250"):
        try:
            return dane.decode(kodowanie)
        except UnicodeDecodeError:
            continue
    raise BladPliku("Nie udało się odczytać kodowania pliku (użyj UTF-8).", 415)


def _tekst_docx(dane):
    if not dane.startswith(b"PK"):
        raise BladPliku("Plik .docx jest uszkodzony lub ma inny format.", 415)
    try:
        with zipfile.ZipFile(io.BytesIO(dane)) as z:
            info = z.getinfo("word/document.xml")
            if info.file_size > MAKS_XML:
                raise BladPliku("Dokument jest zbyt duży po rozpakowaniu.", 413)
            xml = z.read(info).decode("utf-8", errors="replace")
    except (KeyError, zipfile.BadZipFile):
        raise BladPliku("Plik .docx jest uszkodzony lub nie zawiera tekstu dokumentu.", 415)
    akapity = []
    for akapit in re.findall(r"<w:p[ >].*?</w:p>", xml, re.S):
        akapit = re.sub(r"<w:tab/>", "\t", akapit)
        akapit = re.sub(r"<w:br/>|<w:cr/>", "\n", akapit)
        # łączymy teksty (w:t), zachowując tabulatory i łamania z poprzednich podmian
        czesci = re.findall(r"<w:t(?: [^>]*)?>(.*?)</w:t>|(\t)|(\n)", akapit, re.S)
        akapity.append("".join(html.unescape(t) or tab or nl for t, tab, nl in czesci))
    return "\n".join(akapity)


def _tekst_pdf(dane):
    if not dane.startswith(b"%PDF"):
        raise BladPliku("Plik .pdf jest uszkodzony lub ma inny format.", 415)
    with tempfile.TemporaryDirectory() as katalog:
        sciezka = Path(katalog) / "wejscie.pdf"
        sciezka.write_bytes(dane)
        try:
            p = subprocess.run(["pdftotext", "-layout", "-l", "40", str(sciezka), "-"], capture_output=True, text=True,
                               timeout=30, errors="replace")
        except subprocess.TimeoutExpired:
            raise BladPliku("Odczyt PDF trwał zbyt długo.", 422)
        except FileNotFoundError:
            raise BladPliku("Na serwerze brak pdftotext, nie można odczytać PDF.", 501)
    if p.returncode != 0:
        raise BladPliku("Nie udało się odczytać PDF (uszkodzony lub zabezpieczony hasłem).", 422)
    return p.stdout


def normalizuj(tekst):
    tekst = tekst.replace("\r\n", "\n").replace("\r", "\n")
    tekst = re.sub(r"[^\S\n\t]+\n", "\n", tekst)                     # spacje na końcu wierszy
    tekst = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", tekst)  # znaki sterujące
    tekst = re.sub(r"\n{3,}", "\n\n", tekst)
    return tekst.strip()


def wyciagnij(nazwa, dane):
    """-> (tekst, liczba_znaków). Błędy: BladPliku (z kodem HTTP)."""
    rozszerzenie = Path(nazwa).suffix.lower()
    if rozszerzenie not in ROZSZERZENIA:
        raise BladPliku("Dozwolone formaty: " + ", ".join(sorted(ROZSZERZENIA)) + ".", 415)
    if not dane:
        raise BladPliku("Plik jest pusty.", 400)
    if len(dane) > MAKS_BAJTOW:
        raise BladPliku(f"Plik jest za duży (max {MAKS_BAJTOW // (1024 * 1024)} MB).", 413)
    if rozszerzenie == ".docx":
        tekst = _tekst_docx(dane)
    elif rozszerzenie == ".pdf":
        tekst = _tekst_pdf(dane)
    else:
        tekst = _tekst_zwykly(dane)
    tekst = normalizuj(tekst)
    if not tekst:
        raise BladPliku("Nie znaleziono tekstu w pliku (np. PDF będący skanem bez warstwy tekstowej).", 422)
    if len(tekst) > MAKS_ZNAKOW:
        raise BladPliku(f"Opis ma {len(tekst)} znaków, a limit to {MAKS_ZNAKOW}. Skróć plik do istotnych fragmentów.", 413)
    return tekst, len(tekst)
