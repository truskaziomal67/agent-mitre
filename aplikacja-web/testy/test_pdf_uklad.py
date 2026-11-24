#!/usr/bin/env python3
"""Układ PDF audytu: nagłówek sekcji i zdanie wprowadzające nie zostają same na dole strony, gdy tabela przechodzi na następną.

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest testy.test_pdf_uklad -v
"""
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP.parent / "narzedzia"))
import mitre_szukaj  # noqa: E402

PELNE = shutil.which("libreoffice") and shutil.which("pdftotext")


class TestTrzymajZTabela(unittest.TestCase):
    """Przekształcenie XML-a ODT: bez LibreOffice, szybkie."""
    XML = ('<office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Heading_20_1"/>'
           '</office:automatic-styles><office:text>'
           '<text:h text:style-name="Heading_20_2" text:outline-level="2">Sekcja</text:h>'
           '<text:p text:style-name="Text_20_body">Pierwsze zdanie.</text:p>'
           '<text:p text:style-name="Text_20_body">Drugie zdanie.</text:p>'
           '<table:table table:name="Table1" table:style-name="Table1"></table:table>'
           '<text:p text:style-name="Text_20_body">Po tabeli.</text:p></office:text>')

    def test_akapity_przed_tabela_dostaja_keep_with_next(self):
        xml, style = mitre_szukaj.trzymaj_z_tabela(self.XML)
        self.assertIn('<text:p text:style-name="KeepNext_Text_20_body">Drugie zdanie.</text:p><table:table', xml)
        self.assertIn('<text:p text:style-name="KeepNext_Text_20_body">Pierwsze zdanie.</text:p>', xml)     # łańcuch długości 2
        self.assertIn('<text:h text:style-name="Heading_20_2" text:outline-level="2">Sekcja</text:h>', xml)   # nagłówek ma to już w swoim stylu
        self.assertIn('<text:p text:style-name="Text_20_body">Po tabeli.</text:p>', xml)                      # akapit PO tabeli bez zmian
        self.assertIn('style:name="KeepNext_Text_20_body"', style)
        self.assertIn('style:parent-style-name="Text_20_body"', style)
        self.assertIn('fo:keep-with-next="always"', style)

    def test_nagłówek_bezposrednio_przed_tabela_i_style_wlasne(self):
        xml = ('<office:automatic-styles><style:style style:name="P7" style:family="paragraph" style:parent-style-name="Text_20_body"/>'
               '</office:automatic-styles><office:text><text:h text:style-name="Heading_20_2" text:outline-level="2">Sekcja</text:h>'
               '<table:table table:name="T"></table:table><text:p text:style-name="P7">x</text:p><table:table table:name="U"></table:table></office:text>')
        wynik, style = mitre_szukaj.trzymaj_z_tabela(xml)
        self.assertIn('<text:h text:style-name="KeepNext_Heading_20_2" text:outline-level="2">Sekcja</text:h><table:table', wynik)
        self.assertIn('<text:p text:style-name="P7">x</text:p>', wynik)          # styl własny dokumentu zostaje (bez rodzica do dziedziczenia)
        self.assertNotIn("KeepNext_P7", style)

    def test_bez_tabel_nic_sie_nie_zmienia(self):
        xml = '<office:automatic-styles></office:automatic-styles><text:p text:style-name="Text_20_body">a</text:p><text:p text:style-name="Text_20_body">b</text:p>'
        wynik, style = mitre_szukaj.trzymaj_z_tabela(xml)
        self.assertEqual((wynik, style), (xml, ""))


@unittest.skipUnless(PELNE, "brak LibreOffice lub pdftotext")
class TestUkladPdf(unittest.TestCase):
    def test_naglowek_jest_na_stronie_z_poczatkiem_tabeli(self):
        md = ["# Audyt testowy układu\n"]
        for i in range(1, 15):
            md.append(f"## {i}. Sekcja numer {i}\n")
            md.append(f"Krótkie wprowadzenie do sekcji {i}, po którym następuje tabela ustaleń.\n")
            md.append("| ID | Ustalenie | Dowód | Działanie |\n|---|---|---|---|")
            for r in range(1, 7 + (i % 4)):
                md.append(f"| U{i}.{r} | Ustalenie {i}.{r}: brak wymaganej kontroli dostępu do zasobu | Cytat z opisu, numer {r} | Wdrożyć mechanizm i zweryfikować |")
            md.append("")
            for k in range(3 + (i * 7) % 17):          # akapity różnej długości przesuwają nagłówki w różne miejsca strony
                md.append(f"Akapit wypełniający {i}-{k}: opis okoliczności zdarzenia, który zajmuje jedną lub dwie linie.\n")
        with tempfile.TemporaryDirectory() as tmp:
            stare_wejscie, stare_wyjscie = sys.stdin, mitre_szukaj.OUT
            try:
                sys.stdin, mitre_szukaj.OUT = io.StringIO("\n".join(md)), tmp
                mitre_szukaj.zapisz_pdf("uklad-test")
            finally:
                sys.stdin, mitre_szukaj.OUT = stare_wejscie, stare_wyjscie
            pdf = next(Path(tmp).glob("*.pdf"))
            self.assertTrue(pdf.with_suffix(".docx").is_file(), "obok PDF powstaje plik Word")
            self.assertFalse(pdf.with_suffix(".md").exists(), "źródło .md nie jest zapisywane")
            strony = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, text=True).stdout.split("\f")[:-1]
        self.assertGreater(len(strony), 5, "dokument powinien zająć kilka stron")
        oddzielone = []
        for i in range(1, 15):
            nr = next(n for n, s in enumerate(strony, 1) if f"{i}. Sekcja numer {i}" in s)
            if f"U{i}.1" not in strony[nr - 1]:
                oddzielone.append((i, nr))
        self.assertEqual(oddzielone, [], f"nagłówek bez początku tabeli na tej samej stronie (sekcja, strona): {oddzielone}")


if __name__ == "__main__":
    unittest.main()
