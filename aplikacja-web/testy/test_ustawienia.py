#!/usr/bin/env python3
"""Testy ustawień użytkownika: walidacja, zapis per administrator, API oraz spójność z CSS/JS (wszystkie opcje mają style, kontrast akcentów).

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest discover -s testy -v
Baza jest tymczasowa; testy odmawiają pracy na prawdziwej bazie.
"""
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))
TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("MITRE_BAZA", str(Path(TMP.name) / "test-ustawienia.db"))

from aplikacja.magazyn import baza  # noqa: E402
from aplikacja import dostep  # noqa: E402
import serwer  # noqa: E402
from aplikacja.magazyn import ustawienia  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

HASLO = "Silne-Haslo-123"
BAZA = "http://127.0.0.1:8765"
CSS = (APP / "statyczne" / "styl.css").read_text(encoding="utf-8")


def czysta_baza():
    assert Path(tempfile.gettempdir()) in baza.SCIEZKA.parents, f"odmawiam pracy na bazie spoza katalogu tymczasowego: {baza.SCIEZKA}"
    if baza.SCIEZKA.exists():
        baza.SCIEZKA.unlink()
    dostep.zresetuj_limity()


class Podstawa(unittest.TestCase):
    def setUp(self):
        czysta_baza()
        baza.dodaj_admina("admin1", HASLO)
        baza.dodaj_admina("admin2", HASLO)
        with baza.polacz() as c:
            self.a1 = dict(c.execute("SELECT id, login FROM administratorzy WHERE login='admin1'").fetchone())
            self.a2 = dict(c.execute("SELECT id, login FROM administratorzy WHERE login='admin2'").fetchone())


class TestModul(Podstawa):
    def test_domyslne_wartosci(self):
        u = ustawienia.pobierz(self.a1["id"])
        self.assertEqual(u, ustawienia.domyslne())
        self.assertEqual((u["motyw"], u["akcent"], u["rozmiar"]), ("automatyczny", "granatowy", "normalny"))
        self.assertIs(u["domyslnie_biblioteka"], True)
        self.assertIs(u["szczegoly_agenta"], False)

    def test_zapis_czesciowy_i_trwalosc(self):
        u = ustawienia.zapisz(self.a1, {"motyw": "ciemny", "domyslnie_biblioteka": False})
        self.assertEqual((u["motyw"], u["akcent"], u["domyslnie_biblioteka"]), ("ciemny", "granatowy", False))
        ustawienia.zapisz(self.a1, {"akcent": "zielony"})
        u2 = ustawienia.pobierz(self.a1["id"])
        self.assertEqual((u2["motyw"], u2["akcent"], u2["domyslnie_biblioteka"]), ("ciemny", "zielony", False))   # poprzednie zachowane

    def test_odrzuca_zle_klucze_i_wartosci(self):
        for zle in ({"nie_ma": "x"}, {"motyw": "fioletowy"}, {"motyw": 5}, {"akcent": ""}, {"szczegoly_agenta": "true"},
                    {"szczegoly_agenta": 1}, {"motyw": ["ciemny"]}, {}, None, "ciemny", ["motyw"], {"motyw": None}):
            with self.assertRaises(ustawienia.BladUstawien, msg=repr(zle)):
                ustawienia.zapisz(self.a1, zle)
        self.assertEqual(ustawienia.pobierz(self.a1["id"]), ustawienia.domyslne())

    def test_wszystko_albo_nic(self):
        with self.assertRaises(ustawienia.BladUstawien):
            ustawienia.zapisz(self.a1, {"motyw": "ciemny", "akcent": "niema"})
        self.assertEqual(ustawienia.pobierz(self.a1["id"])["motyw"], "automatyczny")      # poprawna część też nie została zapisana

    def test_izolacja_miedzy_uzytkownikami(self):
        ustawienia.zapisz(self.a1, {"motyw": "ciemny", "rozmiar": "duzy"})
        self.assertEqual(ustawienia.pobierz(self.a2["id"]), ustawienia.domyslne())
        ustawienia.zapisz(self.a2, {"motyw": "jasny"})
        self.assertEqual(ustawienia.pobierz(self.a1["id"])["motyw"], "ciemny")

    def test_reset_i_dziennik(self):
        ustawienia.zapisz(self.a1, {"motyw": "ciemny"})
        self.assertEqual(ustawienia.resetuj(self.a1), ustawienia.domyslne())
        self.assertEqual(ustawienia.pobierz(self.a1["id"]), ustawienia.domyslne())
        zd = {z["zdarzenie"] for z in baza.ostatnie_zdarzenia(10)}
        self.assertTrue({"ustawienia_zmienione", "ustawienia_przywrocone"} <= zd)

    def test_usuniecie_konta_kasuje_ustawienia(self):
        ustawienia.zapisz(self.a1, {"motyw": "ciemny"})
        baza.usun_admina("admin1")
        with baza.polacz() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM ustawienia WHERE admin_id=?", (self.a1["id"],)).fetchone()[0], 0)

    def test_zapisana_wartosc_ktora_przestala_byc_dozwolona_jest_ignorowana(self):
        with baza.polacz() as c:
            c.execute("INSERT INTO ustawienia(admin_id, klucz, wartosc) VALUES (?,?,?)", (self.a1["id"], "akcent", "usuniety-kolor"))
            c.execute("INSERT INTO ustawienia(admin_id, klucz, wartosc) VALUES (?,?,?)", (self.a1["id"], "stary_klucz", "x"))
        u = ustawienia.pobierz(self.a1["id"])
        self.assertEqual(u["akcent"], "granatowy")
        self.assertNotIn("stary_klucz", u)


class TestAPI(Podstawa):
    def klient(self, login="admin1"):
        k = TestClient(serwer.app, base_url=BAZA, follow_redirects=False)
        if login:
            self.assertEqual(k.post("/api/logowanie", json={"login": login, "haslo": HASLO}).status_code, 200)
        return k

    def test_wymaga_logowania(self):
        k = self.klient(login=None)
        for metoda in ("get", "put", "delete"):
            r = getattr(k, metoda)("/api/ustawienia")
            self.assertEqual(r.status_code, 401, metoda)

    def test_pobranie_zawiera_wartosci_i_opis_formularza(self):
        d = self.klient().get("/api/ustawienia").json()
        self.assertEqual(d["ustawienia"], ustawienia.domyslne())
        klucze = {o["klucz"] for o in d["opis"]}
        self.assertEqual(klucze, set(ustawienia.SCHEMAT))
        akcent = next(o for o in d["opis"] if o["klucz"] == "akcent")
        self.assertTrue(akcent["probki"])
        self.assertIn("zielony", [w["id"] for w in akcent["wartosci"]])

    def test_zapis_trwa_miedzy_sesjami_i_nie_wplywa_na_innych(self):
        k1 = self.klient("admin1")
        r = k1.put("/api/ustawienia", json={"motyw": "ciemny", "akcent": "fioletowy"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["ustawienia"]["akcent"], "fioletowy")
        nowa_sesja = self.klient("admin1")              # inna przeglądarka/urządzenie
        self.assertEqual(nowa_sesja.get("/api/ustawienia").json()["ustawienia"]["motyw"], "ciemny")
        self.assertEqual(self.klient("admin2").get("/api/ustawienia").json()["ustawienia"]["motyw"], "automatyczny")

    def test_bledne_dane_dostaja_422_i_nic_nie_zapisuja(self):
        k = self.klient()
        for zle in ({"motyw": "neonowy"}, {"nie_ma": 1}, {"szczegoly_agenta": "tak"}, {}):
            self.assertEqual(k.put("/api/ustawienia", json=zle).status_code, 422, zle)
        self.assertEqual(k.put("/api/ustawienia", json=["motyw"]).status_code, 422)
        self.assertEqual(k.get("/api/ustawienia").json()["ustawienia"], ustawienia.domyslne())

    def test_obcy_origin_odrzucony(self):
        k = self.klient()
        r = k.put("/api/ustawienia", json={"motyw": "ciemny"}, headers={"Origin": "http://evil.com"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(k.get("/api/ustawienia").json()["ustawienia"]["motyw"], "automatyczny")

    def test_reset(self):
        k = self.klient()
        k.put("/api/ustawienia", json={"rozmiar": "bardzo-duzy"})
        self.assertEqual(k.delete("/api/ustawienia").json()["ustawienia"], ustawienia.domyslne())
        self.assertEqual(k.get("/api/ustawienia").json()["ustawienia"]["rozmiar"], "normalny")


# --- spójność schematu z CSS i JS ---------------------------------------------------------------------------------------
def luminancja(h):
    h = h.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def kontrast(a, b):
    la, lb = sorted((luminancja(a), luminancja(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def zmienna(blok, nazwa):
    m = re.search(rf"{re.escape(nazwa)}:\s*(#[0-9a-fA-F]{{3,6}})", blok)
    return m.group(1) if m else None


class TestSpojnosc(unittest.TestCase):
    def test_kazda_wartosc_stylowego_ustawienia_ma_regule_css(self):
        for klucz, o in ustawienia.SCHEMAT.items():
            if not o.get("styl"):
                continue
            for wartosc, _ in o["wartosci"]:
                if wartosc == o["domyslne"] or wartosc == "automatyczny":
                    continue
                self.assertTrue(re.search(rf'\[data-{klucz}="{re.escape(wartosc)}"\]', CSS), f"brak reguły CSS dla {klucz}={wartosc}")

    def test_probki_akcentu_maja_style(self):
        for wartosc, _ in ustawienia.SCHEMAT["akcent"]["wartosci"]:
            self.assertTrue(re.search(rf'\.probka\[data-probka="{wartosc}"\]', CSS), f"brak próbki koloru: {wartosc}")

    def test_motyw_js_zgodny_ze_schematem(self):
        js = (APP / "statyczne" / "motyw.js").read_text(encoding="utf-8")
        obiekt = re.search(r"var DOZWOLONE = \{(.*?)\n  \};", js, re.S).group(1)
        z_js = {k: re.findall(r'"([a-z-]+)"', v) for k, v in re.findall(r"(\w+):\s*\[(.*?)\]", obiekt, re.S)}
        z_schematu = {k: [w for w, _ in o["wartosci"]] for k, o in ustawienia.SCHEMAT.items() if o.get("styl")}
        self.assertEqual(z_js, z_schematu)

    def test_ustawienia_js_zna_te_same_klucze_stylowe(self):
        js = (APP / "statyczne" / "ustawienia.js").read_text(encoding="utf-8")
        stylowe = re.search(r"const STYLOWE = \[(.*?)\];", js).group(1)
        self.assertEqual(re.findall(r'"(\w+)"', stylowe), [k for k, o in ustawienia.SCHEMAT.items() if o.get("styl")])

    def test_kontrast_akcentow_w_obu_motywach(self):
        glowny = re.search(r":root \{(.*?)\n\}", CSS, re.S).group(1)
        ciemny = re.search(r':root\[data-motyw="ciemny"\] \{(.*?)\n\}', CSS, re.S).group(1)
        jasne = {"karta": zmienna(glowny, "--karta") or "#fff", "tlo": zmienna(glowny, "--tlo")}
        ciemne = {"karta": zmienna(ciemny, "--karta"), "tlo": zmienna(ciemny, "--tlo")}
        akcenty = {"granatowy": (zmienna(glowny, "--a-j"), zmienna(glowny, "--a-c"))}
        for m in re.finditer(r':root\[data-akcent="(\w+)"\]\s*\{\s*--a-j:\s*(#\w+);\s*--a-c:\s*(#\w+);', CSS):
            akcenty[m.group(1)] = (m.group(2), m.group(3))
        self.assertEqual(set(akcenty), {w for w, _ in ustawienia.SCHEMAT["akcent"]["wartosci"]})
        for nazwa, (j, c) in akcenty.items():
            for tlo in jasne.values():
                self.assertGreaterEqual(kontrast(j, tlo), 4.5, f"{nazwa} jasny na {tlo}")
            for tlo in ciemne.values():
                self.assertGreaterEqual(kontrast(c, tlo), 4.5, f"{nazwa} ciemny na {tlo}")

    def test_tekst_pomocniczy_czytelny_w_obu_motywach(self):
        glowny = re.search(r":root \{(.*?)\n\}", CSS, re.S).group(1)
        ciemny = re.search(r':root\[data-motyw="ciemny"\] \{(.*?)\n\}', CSS, re.S).group(1)
        for blok in (glowny, ciemny):
            karta = zmienna(blok, "--karta") or "#fff"
            for nazwa in ("--tekst", "--przy", "--ok", "--zle"):
                self.assertGreaterEqual(kontrast(zmienna(blok, nazwa), karta), 4.5, f"{nazwa} na {karta}")

    def test_motyw_wymuszony_dziala_w_obie_strony(self):
        # jasny wymuszony przy ciemnym systemie: blok dark ma wykluczenie; ciemny wymuszony przy jasnym: osobna reguła
        self.assertIn(':root:not([data-motyw="jasny"])', CSS)
        self.assertIn(':root[data-motyw="ciemny"]', CSS)
        self.assertIn("color-scheme: dark", CSS)

    def test_strony_laduja_motyw_przed_arkuszem_stylow(self):
        for nazwa in ("index.html", "logowanie.html"):
            html = (APP / "strony" / nazwa).read_text(encoding="utf-8")
            self.assertLess(html.index("/statyczne/motyw.js"), html.index("/statyczne/styl.css"), nazwa)
        index = (APP / "strony" / "index.html").read_text(encoding="utf-8")
        for id_ in ("nav-ustawienia", "widok-ustawienia", "ust-formularz", "ust-reset", "ust-status"):
            self.assertIn(f'id="{id_}"', index)
        self.assertNotIn("style=", index.lower())


if __name__ == "__main__":
    unittest.main()
