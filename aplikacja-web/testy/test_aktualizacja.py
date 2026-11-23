#!/usr/bin/env python3
"""Testy skryptu aktualizacji (aktualizuj.py) na sztucznych paczkach: dane użytkownika muszą przetrwać, a archiwum musi być bezpieczne."""
import io
import json
import os
import socket
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

APP = Path(__file__).resolve().parent.parent
KAT = APP.parent
sys.path.insert(0, str(KAT))

import aktualizuj as ak  # noqa: E402


def paczka(sciezka, pliki, korzen="agent-mitre", dodatkowe=None):
    """Tworzy archiwum .tar.gz z {względna ścieżka: zawartość}. dodatkowe: lista gotowych TarInfo (np. link)."""
    with tarfile.open(sciezka, "w:gz") as tar:
        for rel, tresc in pliki.items():
            dane = tresc.encode("utf-8") if isinstance(tresc, str) else tresc
            info = tarfile.TarInfo(f"{korzen}/{rel}")
            info.size = len(dane)
            info.mode = 0o755 if rel.endswith(".sh") else 0o644
            tar.addfile(info, io.BytesIO(dane))
        for info in dodatkowe or []:
            tar.addfile(info)
    return sciezka


A = {"WERSJA": "1.0.0\n", "CHANGELOG.md": "# Dziennik\n\n## 1.0.0\nPierwsza.\n", "aplikacja-web/serwer.py": "wersja = 'A'\n",
     "aplikacja-web/requirements.txt": "fastapi\n", "narzedzia/a.py": "a = 1\n", "narzedzia/b.py": "b = 1\n", "dane/iso.md": "ISO A\n",
     "uruchom.sh": "#!/bin/sh\n"}
B = {"WERSJA": "1.1.0\n", "CHANGELOG.md": "# Dziennik\n\n## 1.1.0\nDruga.\n\n## 1.0.0\nPierwsza.\n", "aplikacja-web/serwer.py": "wersja = 'B'\n",
     "aplikacja-web/requirements.txt": "fastapi\n", "narzedzia/a.py": "a = 2\n", "narzedzia/c.py": "c = 1\n", "dane/iso.md": "ISO B\n", "uruchom.sh": "#!/bin/sh\n"}
C = dict(B, **{"WERSJA": "1.2.0\n", "narzedzia/a.py": "a = 3\n"})
C.pop("narzedzia/c.py")


class Podstawa(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        self.inst = self.t / "instalacja"
        paczka(self.t / "A.tar.gz", A)
        ak.rozpakuj(self.t / "A.tar.gz", self.t / "rozp")
        (self.t / "rozp" / ak.KORZEN).rename(self.inst)
        self.pa, self.pb, self.pc = self.t / "A.tar.gz", paczka(self.t / "B.tar.gz", B), paczka(self.t / "C.tar.gz", C)
        # dane użytkownika, które aktualizacja ma zostawić w spokoju
        self.dane = {
            "audtyt/moj-audyt.pdf": "PDF użytkownika", "dane/enterprise-attack.json": "{\"pobrane\": true}", "dane/cache-d3fend/x.json": "{}",
            "incydent/cache/tlumaczenia.json": "{}", "incydent/raporty/klient/raport.md": "dane klienta", "testy/zbior-oceny/biblioteka-7.json": "{\"opis\": \"x\"}",
            "aplikacja-web/.venv/bin/python": "#!/bin/sh\n", "aplikacja-web/__pycache__/serwer.pyc": "bin", "dist/stara-paczka.tar.gz": "x"}
        for rel, tresc in self.dane.items():
            p = self.inst / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(tresc, encoding="utf-8")
        self.db = self.inst / "aplikacja-web" / "dane" / "aplikacja.db"
        self.db.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(self.db)
        c.execute("CREATE TABLE administratorzy (id INTEGER PRIMARY KEY, login TEXT)")
        c.execute("INSERT INTO administratorzy(login) VALUES ('kacper')")
        c.commit()
        c.close()
        os.chmod(self.db, 0o600)
        self.srodowisko = mock.patch.dict(os.environ, {"MITRE_BAZA": str(self.db), "MITRE_PORT": "59999"})
        self.srodowisko.start()
        self.komunikaty = []

    def tearDown(self):
        self.srodowisko.stop()
        self.tmp.cleanup()

    def aktualizuj(self, archiwum, **kw):
        return ak.aktualizuj(self.inst, archiwum, bez_pip=True, wyjscie=self.komunikaty.append, **kw)

    def tresc(self, rel):
        return (self.inst / rel).read_text(encoding="utf-8")

    def sprawdz_dane_uzytkownika(self):
        for rel, tresc in self.dane.items():
            self.assertEqual(self.tresc(rel), tresc, f"dane użytkownika zmienione lub usunięte: {rel}")
        c = sqlite3.connect(self.db)
        self.assertEqual(c.execute("SELECT login FROM administratorzy").fetchall(), [("kacper",)])
        c.close()


class TestAktualizacja(Podstawa):
    def test_kod_sie_aktualizuje_a_dane_uzytkownika_zostaja(self):
        wynik = self.aktualizuj(self.pb)
        self.assertEqual((wynik["wersja_stara"], wynik["wersja_nowa"]), ("1.0.0", "1.1.0"))
        self.assertEqual(self.tresc("WERSJA").strip(), "1.1.0")
        self.assertEqual(self.tresc("aplikacja-web/serwer.py"), "wersja = 'B'\n")
        self.assertEqual(self.tresc("narzedzia/a.py"), "a = 2\n")
        self.assertEqual(self.tresc("dane/iso.md"), "ISO B\n")
        self.assertTrue((self.inst / "narzedzia" / "c.py").is_file())                       # nowy plik
        self.assertTrue(os.access(self.inst / "uruchom.sh", os.X_OK))                       # bit wykonywalności zachowany
        self.sprawdz_dane_uzytkownika()

    def test_kopia_bazy_i_kopie_zmienionych_plikow(self):
        (self.inst / "narzedzia" / "a.py").write_text("a = 'ręczna zmiana użytkownika'\n", encoding="utf-8")
        wynik = self.aktualizuj(self.pb)
        kopia = Path(wynik["kopia_bazy"])
        self.assertTrue(kopia.is_file())
        c = sqlite3.connect(kopia)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM administratorzy").fetchone()[0], 1)
        c.close()
        kopie = list((self.inst / ak.KOPIE).glob("*/narzedzia/a.py"))
        self.assertEqual(len(kopie), 1, "ręcznie zmieniony plik musi zostać zachowany w kopii")
        self.assertIn("ręczna zmiana", kopie[0].read_text(encoding="utf-8"))

    def test_usuwanie_plikow_tylko_wedlug_listy_z_poprzedniej_aktualizacji(self):
        self.aktualizuj(self.pb)
        self.assertTrue((self.inst / "narzedzia" / "b.py").is_file(), "bez listy z poprzedniej aktualizacji nic nie wolno usuwać")
        self.assertTrue(any("pierwsza aktualizacja" in m for m in self.komunikaty))
        (self.inst / "narzedzia" / "moj-skrypt.py").write_text("x = 1\n", encoding="utf-8")        # plik użytkownika, którego nigdy nie było w paczce
        wynik = self.aktualizuj(self.pc)
        self.assertEqual(wynik["usuniete"], ["narzedzia/c.py"])                                   # c.py zniknął z paczki C i był w manifeście B
        self.assertFalse((self.inst / "narzedzia" / "c.py").exists())
        self.assertTrue((self.inst / "narzedzia" / "moj-skrypt.py").is_file())                    # własnych plików nie ruszamy
        self.assertTrue((self.inst / "narzedzia" / "b.py").is_file())                              # b.py nie był w manifeście B (to plik z dawnej wersji)
        self.sprawdz_dane_uzytkownika()
        manifest = json.loads((self.inst / ak.MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(manifest["wersja"], "1.2.0")
        self.assertNotIn("audtyt/moj-audyt.pdf", manifest["pliki"])

    def test_tryb_probny_niczego_nie_zmienia(self):
        przed = {p.relative_to(self.inst): p.read_bytes() for p in self.inst.rglob("*") if p.is_file()}
        wynik = self.aktualizuj(self.pb, sucho=True)
        self.assertTrue(wynik["sucho"])
        self.assertIn("narzedzia/a.py", wynik["zmienione"])
        po = {p.relative_to(self.inst): p.read_bytes() for p in self.inst.rglob("*") if p.is_file()}
        self.assertEqual(przed, po)
        self.assertFalse(list((self.inst / "aplikacja-web" / "dane").glob("kopie*")))

    def test_ta_sama_i_starsza_wersja_wymagaja_wymus(self):
        self.aktualizuj(self.pb)
        with self.assertRaisesRegex(ak.BladAktualizacji, "Masz już wersję"):
            self.aktualizuj(self.pb)
        with self.assertRaisesRegex(ak.BladAktualizacji, "starsza"):
            self.aktualizuj(self.pa)
        self.aktualizuj(self.pa, wymus=True)
        self.assertEqual(self.tresc("WERSJA").strip(), "1.0.0")
        self.sprawdz_dane_uzytkownika()

    def test_odmowa_gdy_serwer_dziala(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            port = s.getsockname()[1]
            with self.assertRaisesRegex(ak.BladAktualizacji, "Serwer działa"):
                ak.aktualizuj(self.inst, self.pb, bez_pip=True, port=port, wyjscie=self.komunikaty.append)
        self.assertEqual(self.tresc("WERSJA").strip(), "1.0.0")       # nic nie zmienione

    def test_aktualizacja_ze_zlamanym_manifestem_nie_psuje_instalacji(self):
        (self.inst / ak.MANIFEST).write_text("to nie jest json", encoding="utf-8")
        self.aktualizuj(self.pb)
        self.assertEqual(self.tresc("WERSJA").strip(), "1.1.0")
        self.sprawdz_dane_uzytkownika()


class TestBezpieczenstwoArchiwum(Podstawa):
    def _odmowa(self, archiwum, fragment):
        with self.assertRaisesRegex(ak.BladAktualizacji, fragment):
            self.aktualizuj(archiwum)
        self.assertEqual(self.tresc("WERSJA").strip(), "1.0.0")
        self.sprawdz_dane_uzytkownika()

    def test_sciezki_spoza_katalogu_i_bezwzgledne(self):
        for zla in ("../evil.py", "agent-mitre/../../evil.py", "/etc/passwd"):
            arch = self.t / "zla.tar.gz"
            with tarfile.open(arch, "w:gz") as tar:
                for rel, tresc in B.items():
                    info = tarfile.TarInfo(f"{ak.KORZEN}/{rel}")
                    info.size = len(tresc)
                    tar.addfile(info, io.BytesIO(tresc.encode()))
                info = tarfile.TarInfo(zla)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
            self._odmowa(arch, "niedozwoloną ścieżkę")
            self.assertFalse((self.t / "evil.py").exists())

    def test_linki_symboliczne_i_twarde(self):
        for typ in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            link = tarfile.TarInfo(f"{ak.KORZEN}/narzedzia/link")
            link.type, link.linkname = typ, "/etc/passwd"
            self._odmowa(paczka(self.t / "link.tar.gz", B, dodatkowe=[link]), "niedozwolony element")

    def test_inna_struktura_i_brak_wersji(self):
        self._odmowa(paczka(self.t / "inny.tar.gz", B, korzen="cos-innego"), "niedozwoloną ścieżkę")
        bez_wersji = {k: v for k, v in B.items() if k != "WERSJA"}
        self._odmowa(paczka(self.t / "bw.tar.gz", bez_wersji), "brak WERSJA")
        bez_serwera = {k: v for k, v in B.items() if k != "aplikacja-web/serwer.py"}
        self._odmowa(paczka(self.t / "bs.tar.gz", bez_serwera), "brak aplikacja-web/serwer.py")
        zla_wersja = dict(B, WERSJA="1.1.0; rm -rf /\n")
        self._odmowa(paczka(self.t / "zw.tar.gz", zla_wersja), "Niepoprawny numer wersji")

    def test_nieczytelne_archiwum(self):
        smiec = self.t / "smiec.tar.gz"
        smiec.write_bytes(b"to nie jest archiwum")
        self._odmowa(smiec, "Nie można odczytać archiwum")
        self._odmowa(self.t / "nie-ma.tar.gz", "Nie można odczytać archiwum")


class TestZachowywanie(unittest.TestCase):
    def test_lista_zachowywanych_sciezek(self):
        for chronione in ("audtyt/x.pdf", "audtyt", "aplikacja-web/dane/aplikacja.db", "aplikacja-web/dane/kopie/a.db", "aplikacja-web/.venv/bin/python",
                          "dane/enterprise-attack.json", "dane/cache-d3fend/a.json", "incydent/raporty/k/r.md", "testy/zbior-oceny/biblioteka-3.json",
                          "narzedzia/__pycache__/x.pyc", ".git/config", ".aktualizacja-kopia/a/b", ak.MANIFEST):
            self.assertTrue(ak.zachowane(chronione), chronione)
        for aktualizowane in ("aplikacja-web/serwer.py", "narzedzia/mitre_szukaj.py", "dane/iso27001-2022-zalacznik-a.md", "testy/zbior-oceny/bec.json",
                              "WERSJA", "CHANGELOG.md", "aplikacja-web/statyczne/styl.css"):
            self.assertFalse(ak.zachowane(aktualizowane), aktualizowane)

    def test_paczka_z_prawdziwego_repozytorium_nie_zawiera_danych_uzytkownika(self):
        """Gdyby zbuduj-paczke.sh kiedyś dołączył prywatne dane, aktualizacja i tak ich nie nadpisze, ale paczka nie powinna ich mieć."""
        gitignore = (KAT / ".gitignore").read_text(encoding="utf-8")
        for fragment in ("audtyt/*.pdf", "aplikacja-web/dane/", "dane/.agent-tmp/"):
            self.assertIn(fragment, gitignore)


if __name__ == "__main__":
    unittest.main()
