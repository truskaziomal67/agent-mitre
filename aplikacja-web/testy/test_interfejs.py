#!/usr/bin/env python3
"""Statyczne testy interfejsu (bez przeglądarki): składnia skryptów, identyfikatory, kolejność ładowania, brak kodu inline.
Zachowanie w prawdziwej przeglądarce sprawdzają testy testy/e2e (Playwright)."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
STAT = APP / "statyczne"
INDEX = (APP / "strony" / "index.html").read_text(encoding="utf-8")
LOGOWANIE = (APP / "strony" / "logowanie.html").read_text(encoding="utf-8")
SKRYPTY_APP = ["wspolne", "audyt", "siem", "biblioteka", "ustawienia", "app"]


def idy(html):
    return set(re.findall(r'\sid="([^"]+)"', html))


class TestSkrypty(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "brak node")
    def test_skladnia_wszystkich_skryptow(self):
        for plik in sorted(STAT.glob("*.js")):
            p = subprocess.run(["node", "--check", str(plik)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, f"{plik.name}: {p.stderr}")

    def test_index_laduje_skrypty_w_kolejnosci_wspolne_pierwsze_app_ostatni(self):
        kolejnosc = re.findall(r'<script src="/statyczne/([a-z]+)\.js"></script>', INDEX)
        self.assertEqual([k for k in kolejnosc if k in SKRYPTY_APP], SKRYPTY_APP)
        self.assertEqual(kolejnosc[0], "motyw")                     # wygląd przed malowaniem
        for nazwa in SKRYPTY_APP:
            self.assertTrue((STAT / f"{nazwa}.js").is_file(), nazwa)

    def test_kazdy_identyfikator_uzyty_w_skrypcie_istnieje_w_html(self):
        for nazwa in SKRYPTY_APP:
            js = (STAT / f"{nazwa}.js").read_text(encoding="utf-8")
            uzyte = set(re.findall(r'\$\("([^"]+)"\)', js))
            self.assertEqual(sorted(uzyte - idy(INDEX)), [], f"{nazwa}.js używa id, których nie ma w index.html")
        js = (STAT / "logowanie.js").read_text(encoding="utf-8")
        self.assertEqual(sorted(set(re.findall(r'\$\("([^"]+)"\)', js)) - idy(LOGOWANIE)), [])

    def test_identyfikatory_w_html_sa_unikalne(self):
        for html in (INDEX, LOGOWANIE):
            lista = re.findall(r'\sid="([^"]+)"', html)
            self.assertEqual(len(lista), len(set(lista)), [i for i in set(lista) if lista.count(i) > 1])

    def test_brak_kodu_inline_i_atrybutow_zdarzen(self):
        for html in (INDEX, LOGOWANIE):
            self.assertNotRegex(html.lower(), r"<script(?![^>]*\ssrc=)")
            self.assertNotRegex(html.lower(), r"\son[a-z]+\s*=")
            self.assertNotIn(" style=", html.lower())
            self.assertNotIn("javascript:", html.lower())
        for plik in STAT.glob("*.js"):
            js = plik.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\beval\s*\(|new Function\(|document\.write\(", js), f"{plik.name}: zakazana konstrukcja (eval/new Function/document.write)")

    def test_innerhtml_tylko_z_escapowanym_markdownem(self):
        """Dane z serwera (opisy, wyniki agenta) nie mogą trafiać do innerHTML inaczej niż przez markdown() (escapuje HTML)."""
        for plik in STAT.glob("*.js"):
            for linia in plik.read_text(encoding="utf-8").splitlines():
                if "innerHTML" in linia and "=" in linia.split("innerHTML", 1)[1][:3]:
                    self.assertTrue("markdown(" in linia or re.search(r'innerHTML\s*=\s*"[^"+]*";?\s*$', linia) or re.search(r"innerHTML\s*=\s*\"\"", linia),
                                    f"{plik.name}: niebezpieczne przypisanie innerHTML: {linia.strip()}")

    def test_markdown_escapuje_html(self):
        """Funkcja markdown() przed dodaniem znaczników escapuje <, >, & i cudzysłowy."""
        js = (STAT / "wspolne.js").read_text(encoding="utf-8")
        self.assertIn('.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")', js)

    def test_dialogi_i_przyciski_maja_dostepne_nazwy(self):
        for dialog in re.findall(r"<dialog [^>]*>", INDEX):
            self.assertIn("aria-labelledby", dialog)
        self.assertIn('title="Podgląd audytu w PDF"', INDEX)                  # ramka z podglądem ma nazwę
        for pole in ("opis", "b-tytul", "b-opis", "b-techniki", "b-pdf", "login", "haslo", "kod"):
            self.assertTrue(re.search(rf'for="{pole}"', INDEX + LOGOWANIE), f"pole {pole} nie ma etykiety")


if __name__ == "__main__":
    unittest.main()
