#!/usr/bin/env python3
"""Testy przenośności: aplikacja ma działać z dowolnego katalogu i na cudzym komputerze, bez zaszytych ścieżek ani wspólnych poświadczeń.

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest discover -s testy -v
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))
TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("MITRE_BAZA", str(Path(TMP.name) / "test-przenosnosc.db"))

from aplikacja import konfig  # noqa: E402
import serwer  # noqa: E402
from aplikacja import srodowisko as sr  # noqa: E402

KAT = APP.parent


class TestBrakZaszytychSciezek(unittest.TestCase):
    ZAKAZANE = re.compile(r"/home/[a-z][\w.-]*|claude/programowanie|Documents/\"?ko[lł]o|koło cyber")
    POMIN_KATALOGI = {".git", ".venv", "__pycache__", "dane", "audtyt", "dist", "wzorce", "node_modules"}
    POMIN_PLIKI = {"ZRODLO.md"}      # opis pochodzenia kodu
    # fikcyjne konta w symulowanych logach demo SIEM (wiersze sudo/useradd zawierają katalogi domowe); każda inna ścieżka /home/... nadal jest błędem
    DOZWOLONE = {"demo-siem/symulacja.sh": {"/home/deploy", "/home/svc_backup", "/home/jan.kowalski", "/home/helpdesk"}}

    def test_zadne_pliki_kodu_nie_zawieraja_sciezek_autora(self):
        trafienia = []
        for sciezka in KAT.rglob("*"):
            if not sciezka.is_file() or sciezka.suffix in {".pdf", ".db", ".png", ".zip", ".gz", ".pyc"}:
                continue
            if self.POMIN_KATALOGI & set(sciezka.relative_to(KAT).parts) or sciezka.name in self.POMIN_PLIKI:
                continue
            if sciezka.name == "test_przenosnosc.py":
                continue
            try:
                tekst = sciezka.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            wzgledna = str(sciezka.relative_to(KAT))
            for m in self.ZAKAZANE.finditer(tekst):
                if m.group(0) in self.DOZWOLONE.get(wzgledna, ()):
                    continue
                trafienia.append(f"{wzgledna}: {m.group(0)}")
        self.assertEqual(trafienia, [], "zaszyte ścieżki: " + "; ".join(trafienia[:8]))

    def test_modul_incydent_uzywa_bazy_wzglednie(self):
        zrodlo = (KAT / "incydent" / "narzedzia" / "incydent_raport.py").read_text(encoding="utf-8")
        self.assertIn('parents[2] / "dane"', zrodlo)
        self.assertNotIn("Path.home()", zrodlo.split("DANE =", 1)[1].split("\n", 1)[0])


class TestInstrukcjaAgenta(unittest.TestCase):
    def test_znacznik_kat_jest_podstawiany_takze_dla_sciezki_ze_spacjami_i_polskimi_znakami(self):
        with tempfile.TemporaryDirectory() as t:
            kat = Path(t) / "mój katalog ąę" / "agent mitre"
            (kat / "agenty").mkdir(parents=True)
            shutil.copy(KAT / "agenty" / "agent-mitre.md", kat / "agenty" / "agent-mitre.md")
            with mock.patch.object(konfig, "KAT", kat):
                tekst = serwer.instrukcja_agenta()
            self.assertNotIn("{{KAT}}", tekst)
            self.assertIn(f'cd "{kat}"', tekst)                       # katalog w cudzysłowie: spacje nie psują poleceń
            self.assertIn(f'"{kat}/incydent/incydent.sh"', tekst)
            self.assertNotIn("kacper", tekst)

    def test_oryginalny_plik_agenta_jest_szablonem(self):
        tekst = (KAT / "agenty" / "agent-mitre.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(tekst.count("{{KAT}}"), 5)
        self.assertNotRegex(tekst, r'cd ~|cd /home')


class TestBramkaWielePlatform(unittest.TestCase):
    def test_wyniki_narzedzi_wedlug_katalogu_instalacji(self):
        with mock.patch.object(konfig, "KAT", Path("/tmp/inny kat/agent mitre")):
            slug = re.sub(r"[^A-Za-z0-9]", "-", "/tmp/inny kat/agent mitre")
            baza = Path.home() / ".claude" / "projects"
            self.assertTrue(serwer.wyniki_narzedzi(str(baza / slug / "sesja" / "tool-results" / "x.txt")))
            self.assertFalse(serwer.wyniki_narzedzi(str(baza / "-inny-projekt" / "sesja" / "tool-results" / "x.txt")))
            self.assertFalse(serwer.wyniki_narzedzi(str(baza / slug / "sesja" / "pamiec" / "x.txt")))
            self.assertFalse(serwer.wyniki_narzedzi(str(Path.home() / ".claude" / ".credentials.json")))


class TestSprawdzanieSrodowiska(unittest.TestCase):
    def test_maskowanie_i_opis_logowania(self):
        self.assertEqual(sr.zamaskuj_email("jan.kowalski@firma.pl"), "j***@firma.pl")
        self.assertEqual(sr.zamaskuj_email("zly"), "")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            opis = sr.opis_logowania({"loggedIn": True, "authMethod": "claude.ai", "subscriptionType": "pro", "email": "jan@x.pl"})
            self.assertIn("claude.ai", opis)
            self.assertIn("j***@x.pl", opis)
            self.assertNotIn("jan@x.pl", opis)
            self.assertEqual(sr.opis_logowania({"loggedIn": False}), "")
            self.assertEqual(sr.opis_logowania(None), "")
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-ant-test"}):
            self.assertIn("klucz API", sr.opis_logowania(None))
            self.assertNotIn("sk-ant-test", sr.opis_logowania(None))     # klucza nigdy nie wypisujemy

    def test_brak_claude_to_krytyczny_brak_z_podpowiedzia(self):
        with mock.patch("shutil.which", return_value=None):
            wyniki = {w["nazwa"]: w for w in sr.sprawdzenia_systemowe()}
        claude = wyniki["Claude Code (polecenie `claude`)"]
        self.assertFalse(claude["ok"])
        self.assertTrue(claude["krytyczne"])
        self.assertIn("claude.com", claude["podpowiedz"])
        with mock.patch("sys.stdout", new_callable=__import__("io").StringIO):
            self.assertFalse(sr.wypisz([claude]))

    def test_brak_logowania_blokuje(self):
        with mock.patch.object(sr, "stan_logowania", return_value={"loggedIn": False}), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            w = {x["nazwa"]: x for x in sr.sprawdzenia_systemowe()}["Logowanie do Claude (Twoje własne konto)"]
        self.assertFalse(w["ok"])
        self.assertIn("claude auth login", w["podpowiedz"])


class TestSkrypty(unittest.TestCase):
    def test_skladnia_skryptow_powloki(self):
        for skrypt in ("aplikacja-web/instaluj.sh", "aplikacja-web/uruchom.sh", "aplikacja-web/admin.sh", "agenty/zainstaluj.sh", "mitre.sh"):
            p = subprocess.run(["bash", "-n", str(KAT / skrypt)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, f"{skrypt}: {p.stderr}")

    def test_instalator_agentow_podstawia_katalog_i_robi_kopie_zapasowa(self):
        with tempfile.TemporaryDirectory() as t:
            cel = Path(t) / "agents"
            cel.mkdir()
            (cel / "agent-mitre.md").symlink_to("/nie/istnieje/stary.md")     # zepsute dowiązanie po zmianie nazwy katalogu
            p = subprocess.run([str(KAT / "agenty" / "zainstaluj.sh"), str(cel)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            tekst = (cel / "agent-mitre.md").read_text(encoding="utf-8")
            self.assertFalse((cel / "agent-mitre.md").is_symlink())
            self.assertNotIn("{{KAT}}", tekst)
            self.assertIn(str(KAT), tekst)
            self.assertTrue((cel / "agent-mitre.md.bak").is_symlink())        # poprzednia wersja zachowana


if __name__ == "__main__":
    unittest.main()
