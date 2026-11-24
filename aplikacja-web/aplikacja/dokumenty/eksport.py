"""Pliki wynikowe audytu poza PDF: plik Word (.docx) tworzy generator razem z PDF; aplikacja tylko go wydaje (źródło Markdown nie jest zapisywane)."""
from aplikacja import konfig


class BladEksportu(Exception):
    pass


def sciezka_docx(nazwa_pdf):
    return (konfig.AUDYTY / nazwa_pdf).with_suffix(".docx")


def docx_dla(nazwa_pdf):
    cel = sciezka_docx(nazwa_pdf)
    if not cel.is_file():
        raise BladEksportu("Brak pliku Word tego audytu (powstał przed dodaniem pliku Word albo jego utworzenie się nie udało).")
    return cel
