#!/usr/bin/env python3
"""Ochrona przed SQL injection: ładunki ataku w logowaniu oraz test pilnujący kodu (każde zapytanie ma być parametryzowane).

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest testy.test_sqli -v
"""
import ast
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))
TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("MITRE_BAZA", str(Path(TMP.name) / "test-sqli.db"))

from aplikacja import dostep  # noqa: E402
from aplikacja.magazyn import baza  # noqa: E402
from aplikacja.magazyn import historia  # noqa: E402
import serwer  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

HASLO = "Silne-Haslo-123"
ADRES = "http://127.0.0.1:8765"
LADUNKI = ["' OR '1'='1", "' OR 1=1--", "admin1'--", "admin1' --", "admin1\" OR \"\"=\"", "' UNION SELECT 1,2,3--",
           "'; DROP TABLE administratorzy;--", "\"; DROP TABLE sesje;--", "admin1');--", "' OR ''='", "%' OR '%'='", "\\' OR 1=1 #",
           "1; SELECT sqlite_version()--", "admin1\x00' OR '1'='1"]
TABELE = ("administratorzy", "sesje", "proby_logowania", "przypadki", "ustawienia", "audyty", "dziennik")


def klient():
    return TestClient(serwer.app, base_url=ADRES, follow_redirects=False)


def liczby_wierszy():
    with sqlite3.connect(baza.SCIEZKA) as c:
        return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABELE}   # nazwy tabel ze stałej listy powyżej


class TestLadunkiWLogowaniu(unittest.TestCase):
    def setUp(self):
        assert Path(tempfile.gettempdir()) in baza.SCIEZKA.parents, "odmawiam pracy na prawdziwej bazie"
        if baza.SCIEZKA.exists():
            baza.SCIEZKA.unlink()
        dostep.zresetuj_limity()
        baza.dodaj_admina("admin1", HASLO)
        baza.dodaj_admina("admin2", HASLO)

    def test_ladunki_jako_login_i_haslo_nie_loguja(self):
        for ladunek in LADUNKI:
            for dane in ({"login": ladunek, "haslo": ladunek}, {"login": ladunek, "haslo": HASLO}, {"login": "admin1", "haslo": ladunek}):
                dostep.zresetuj_limity()
                r = klient().post("/api/logowanie", json=dane)
                self.assertIn(r.status_code, (401, 422, 423, 429), f"{dane!r} -> {r.status_code}")   # nigdy 200; 423/429: blokada po wielu próbach
                self.assertNotIn("set-cookie", {k.lower() for k in r.headers}, f"sesja dla ładunku {dane!r}")

    def test_ladunki_nie_zmieniaja_ani_nie_usuwaja_danych(self):
        przed = liczby_wierszy()
        self.assertEqual((przed["administratorzy"], przed["sesje"]), (2, 0))
        for ladunek in LADUNKI:
            dostep.zresetuj_limity()
            klient().post("/api/logowanie", json={"login": ladunek, "haslo": ladunek})
        po = liczby_wierszy()
        self.assertEqual({t: po[t] for t in TABELE if t not in ("proby_logowania", "dziennik")},
                         {t: przed[t] for t in TABELE if t not in ("proby_logowania", "dziennik")}, "ładunek zmienił dane")
        self.assertEqual(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).status_code, 200)   # prawdziwe konto działa

    def test_ladunek_jest_zapisany_jako_zwykly_tekst(self):
        """Dowód parametryzacji: ciąg ataku ląduje w tabeli prób dosłownie (jako dana), a nie jest wykonywany."""
        ladunek = "' OR 1=1--"
        klient().post("/api/logowanie", json={"login": ladunek, "haslo": "x"})
        with sqlite3.connect(baza.SCIEZKA) as c:
            zapisane = [r[0] for r in c.execute("SELECT login FROM proby_logowania WHERE udane=0")]
        self.assertIn(ladunek.lower(), zapisane)      # aplikacja normalizuje login do małych liter, poza tym zapis jest dosłowny

    def test_dziwne_typy_pol_daja_blad_walidacji_a_nie_500(self):
        for dane in ({"login": {"$ne": ""}, "haslo": HASLO}, {"login": ["admin1"], "haslo": HASLO}, {"login": "admin1", "haslo": None},
                     {"login": 1, "haslo": 2}, {"login": "a" * 5000, "haslo": HASLO}, {}):
            dostep.zresetuj_limity()
            r = klient().post("/api/logowanie", json=dane)
            self.assertIn(r.status_code, (401, 422), f"{str(dane)[:60]} -> {r.status_code}")

    def test_blokada_po_nieudanych_probach_dziala_tez_dla_ladunku(self):
        for _ in range(8):
            dostep.zresetuj_limity()
            r = klient().post("/api/logowanie", json={"login": "admin1' --", "haslo": "zle"})
        self.assertIn(r.status_code, (401, 423, 429))
        self.assertNotEqual(r.status_code, 200)


class TestAnalizaKodu(unittest.TestCase):
    """Każde wywołanie execute/executemany/executescript ma dostać stały ciąg znaków; wartości idą wyłącznie przez parametry (?)."""
    METODY = {"execute", "executemany", "executescript"}
    # jedyne dopuszczone wyjątki (każdy sprawdzany osobnym testem poniżej): nazwy kolumn z białej listy / stałych w kodzie
    WYJATKI = {("aplikacja/magazyn/historia.py", "ustaw_stan"), ("aplikacja/magazyn/baza.py", "_migruj")}

    @classmethod
    def nieliteralne(cls, zrodlo, plik):
        """-> lista (plik, funkcja, linia) wywołań, w których pierwszy argument nie jest stałym ciągiem."""
        drzewo, wynik = ast.parse(zrodlo), []

        def odwiedz(wezel, funkcja):
            for dziecko in ast.iter_child_nodes(wezel):
                nazwa = dziecko.name if isinstance(dziecko, (ast.FunctionDef, ast.AsyncFunctionDef)) else funkcja
                if (isinstance(dziecko, ast.Call) and isinstance(dziecko.func, ast.Attribute) and dziecko.func.attr in cls.METODY and dziecko.args):
                    arg = dziecko.args[0]
                    stala = isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                    schemat = plik.endswith("baza.py") and isinstance(arg, ast.Name) and arg.id == "SCHEMAT" and dziecko.func.attr == "executescript"
                    if not (stala or schemat):
                        wynik.append((plik, funkcja, dziecko.lineno))
                odwiedz(dziecko, nazwa)

        odwiedz(drzewo, "<modul>")
        return wynik

    def test_skaner_wykrywa_zle_wzorce(self):
        zle = ("def f(c, x):\n    c.execute(f\"SELECT * FROM t WHERE a='{x}'\")\n"
               "def g(c, x):\n    c.execute(\"SELECT * FROM t WHERE a='\" + x + \"'\")\n"
               "def h(c, x):\n    c.execute(\"SELECT * FROM t WHERE a='%s'\" % x)\n"
               "def i(c, x):\n    c.execute(\"SELECT {}\".format(x))\n"
               "def j(c, x):\n    c.executescript(x)\n")
        self.assertEqual([w[1] for w in self.nieliteralne(zle, "x.py")], ["f", "g", "h", "i", "j"])
        dobre = "def f(c, x):\n    c.execute('SELECT * FROM t WHERE a=?', (x,))\n    c.execute('SELECT 1 '\n              'FROM t')\n"
        self.assertEqual(self.nieliteralne(dobre, "x.py"), [])

    def test_w_kodzie_aplikacji_nie_ma_skladanego_sql(self):
        pliki = sorted(APP.joinpath("aplikacja").rglob("*.py")) + [APP / n for n in ("serwer.py", "admin.py", "sprawdz_srodowisko.py")]
        znalezione = []
        for p in pliki:
            wzgledna = p.relative_to(APP).as_posix()
            znalezione += self.nieliteralne(p.read_text(encoding="utf-8"), wzgledna)
        nowe = [w for w in znalezione if (w[0], w[1]) not in self.WYJATKI]
        self.assertEqual(nowe, [], "SQL składany tekstem (podatny na SQL injection): użyj parametrów ?, a nazw kolumn tylko z białej listy: " + str(nowe))

    def test_wyjatki_nadal_istnieja_i_sa_potrzebne(self):
        """Jeśli wyjątek zniknie z kodu, usuń go też z listy WYJATKI (lista nie może rosnąć bez przeglądu)."""
        faktyczne = set()
        for plik, _ in self.WYJATKI:
            faktyczne |= {(w[0], w[1]) for w in self.nieliteralne((APP / plik).read_text(encoding="utf-8"), plik)}
        self.assertEqual(faktyczne, self.WYJATKI)

    def test_ustaw_stan_odrzuca_nieznane_kolumny(self):
        for zla in ("blad=1; DROP TABLE audyty; --", "id", "x", "wynik, stan", "wynik=1 WHERE 1=1; --"):
            with self.assertRaises(ValueError, msg=zla):
                historia.ustaw_stan("id-testowe", "gotowe", **{zla: 1})

    def test_migracja_uzywa_tylko_stalych_nazw_kolumn(self):
        for kolumna, typ in baza.KOLUMNY_ADMINA.items():
            self.assertRegex(kolumna, r"^[a-z_]+$")
            self.assertRegex(typ, r"^[A-Z ]+( NOT NULL)?( DEFAULT (0|'\[\]'))?$")


if __name__ == "__main__":
    unittest.main()
