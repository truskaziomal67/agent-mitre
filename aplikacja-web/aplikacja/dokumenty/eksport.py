"""Eksport gotowego audytu: źródło Markdown (zapisywane obok PDF przez generator) i Word (docx, na żądanie przez LibreOffice, z pamięcią podręczną)."""
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from aplikacja import konfig

_BLOKADA = threading.Lock()   # generator HTML ma stan globalny, a LibreOffice nie lubi równoległych konwersji z tym samym profilem


class BladEksportu(Exception):
    pass


def sciezka_md(nazwa_pdf):
    return (konfig.AUDYTY / nazwa_pdf).with_suffix(".md")


def sciezka_docx(nazwa_pdf):
    return (konfig.AUDYTY / nazwa_pdf).with_suffix(".docx")


def docx_dla(nazwa_pdf):
    md = sciezka_md(nazwa_pdf)
    if not md.is_file():
        raise BladEksportu("Brak źródła Markdown tego audytu (powstał przed dodaniem eksportu), więc nie można utworzyć pliku Word.")
    cel = sciezka_docx(nazwa_pdf)
    if cel.is_file() and cel.stat().st_mtime >= md.stat().st_mtime:
        return cel
    with _BLOKADA:
        if str(konfig.KAT / "narzedzia") not in sys.path:
            sys.path.insert(0, str(konfig.KAT / "narzedzia"))
        import mitre_szukaj
        with tempfile.TemporaryDirectory() as tmp:
            html = Path(tmp) / "audyt.html"
            html.write_text(mitre_szukaj.to_html(md.read_text(encoding="utf-8")), encoding="utf-8")
            try:
                subprocess.run(["libreoffice", "--headless", "--infilter=HTML (StarWriter)", "--convert-to", "docx:MS Word 2007 XML",
                                "--outdir", tmp, str(html)], check=True, capture_output=True, timeout=180)
            except (subprocess.SubprocessError, OSError) as e:
                raise BladEksportu(f"Nie udało się utworzyć pliku Word: {e}")
            wynik = Path(tmp) / "audyt.docx"
            if not wynik.is_file():
                raise BladEksportu("LibreOffice nie utworzył pliku Word.")
            shutil.move(str(wynik), cel)
    return cel
