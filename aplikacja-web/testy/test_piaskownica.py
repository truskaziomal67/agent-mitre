#!/usr/bin/env python3
"""Testy konfiguracji piaskownicy agenta (bez uruchamiania agenta). Działanie izolacji w prawdziwym agencie sprawdza testy/integracyjne/sprawdz_piaskownice.py."""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))

import konfig  # noqa: E402
import piaskownica  # noqa: E402


class TestUstawieniaPiaskownicy(unittest.TestCase):
    def test_zasady_bezpieczenstwa_zawsze_wlaczone(self):
        for ai in (False, True):
            u = piaskownica.ustawienia(ai)
            self.assertIs(u["enabled"], True)
            self.assertIs(u["failIfUnavailable"], True, "bez tego brak bubblewrap oznaczałby ciche uruchomienie bez izolacji")
            self.assertIs(u["allowUnsandboxedCommands"], False, "agent nie może sam wyłączyć piaskownicy")
            self.assertIs(u["autoAllowBashIfSandboxed"], False, "polecenia mają nadal przechodzić przez bramkę")

    def test_odczyt_bez_poswiadczen_i_bazy_hasel(self):
        zakaz = piaskownica.ustawienia(False)["filesystem"]["denyRead"]
        for oczekiwane in ("~/.ssh", "~/.aws", "~/.gnupg", "~/.claude", "~/.claude.json", str(konfig.APP / "dane"), str(konfig.APP / ".venv")):
            self.assertIn(oczekiwane, zakaz)
        z_ai = piaskownica.ustawienia(True)["filesystem"]
        self.assertNotIn("~/.claude", z_ai["denyRead"])           # `claude -p` przy --ai potrzebuje własnego logowania
        self.assertIn("~/.claude", z_ai["allowWrite"])
        self.assertNotIn("~/.claude", piaskownica.ustawienia(False)["filesystem"]["allowWrite"])

    def test_zapis_tylko_w_audtyt_i_dane(self):
        zapis = piaskownica.zakaz_zapisu()
        glowne = {Path(p).name for p in zapis if Path(p).parent == konfig.KAT}
        for chronione in ("aplikacja-web", "narzedzia", "incydent", "agenty", "szablony", "testy"):
            self.assertIn(chronione, glowne)
        for dozwolone in ("audtyt", "dane"):
            self.assertNotIn(dozwolone, glowne, f"{dozwolone}/ musi pozostać zapisywalny (wyniki, odświeżanie baz)")
        self.assertTrue(any(p.endswith("iso27001-2022-zalacznik-a.md") for p in zapis))     # dane wiedzy ISO są tylko do odczytu
        self.assertIn("~/.config/libreoffice", piaskownica.ustawienia(False)["filesystem"]["allowWrite"])

    def test_siec_tylko_do_zrodel_danych(self):
        domeny = piaskownica.ustawienia(False)["network"]["allowedDomains"]
        self.assertEqual(set(domeny), set(piaskownica.DOMENY_DANYCH))
        self.assertNotIn("api.anthropic.com", domeny)
        self.assertIn("api.anthropic.com", piaskownica.ustawienia(True)["network"]["allowedDomains"])
        for d in domeny:
            self.assertNotIn("*", d)

    def test_domeny_pokrywaja_zrodla_uzywane_przez_narzedzia(self):
        zrodlo = (konfig.KAT / "narzedzia" / "baza_wiedzy.py").read_text(encoding="utf-8")
        import re
        uzywane = {re.sub(r"https?://([^/]+).*", r"\1", u) for u in re.findall(r"https?://[A-Za-z0-9./_-]+", zrodlo)}
        self.assertTrue(uzywane <= set(piaskownica.DOMENY_DANYCH), f"narzędzia łączą się z domenami spoza listy piaskownicy: {uzywane - set(piaskownica.DOMENY_DANYCH)}")


class TestWlaczanieIDostepnosc(unittest.TestCase):
    def test_domyslnie_wlaczona_wylacza_ja_tylko_jawna_zmienna(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MITRE_PIASKOWNICA", None)
            self.assertTrue(piaskownica.wlaczona())
        for wartosc, oczek in (("wylaczona", False), ("WYLACZONA", False), ("", True), ("0", True), ("nie", True), ("wlaczona", True)):
            with mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": wartosc}):
                self.assertEqual(piaskownica.wlaczona(), oczek, wartosc)      # tylko dokładne „wylaczona”: literówka nie wyłącza zabezpieczenia

    def test_brak_narzedzi_to_blad_a_nie_cicha_praca_bez_izolacji(self):
        with mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": "wlaczona"}), mock.patch.object(piaskownica, "dostepna", return_value=False):
            with self.assertRaises(piaskownica.PiaskownicaNiedostepna) as e:
                piaskownica.wymagaj()
            self.assertIn("bubblewrap", str(e.exception))
        with mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": "wylaczona"}), mock.patch.object(piaskownica, "dostepna", return_value=False):
            piaskownica.wymagaj()          # świadomie wyłączona: bez błędu

    def test_dostepnosc_zalezy_od_bwrap_i_socat(self):
        with mock.patch.object(sys, "platform", "linux"):
            with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/" + n):
                self.assertTrue(piaskownica.dostepna())
            with mock.patch("shutil.which", side_effect=lambda n: None if n == "socat" else "/usr/bin/" + n):
                self.assertFalse(piaskownica.dostepna())
            with mock.patch("shutil.which", return_value=None):
                self.assertFalse(piaskownica.dostepna())
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertTrue(piaskownica.dostepna())          # macOS: wbudowany Seatbelt


if __name__ == "__main__":
    unittest.main()
