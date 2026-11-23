#!/usr/bin/env python3
"""Testy konfiguracji piaskownicy agenta (bez uruchamiania agenta). Działanie izolacji w prawdziwym agencie sprawdza testy/integracyjne/sprawdz_piaskownice.py."""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))

from aplikacja import konfig  # noqa: E402
from aplikacja.agent import piaskownica  # noqa: E402


class TestUstawieniaPiaskownicy(unittest.TestCase):
    def test_zasady_bezpieczenstwa_zawsze_wlaczone(self):
        for ai in (False, True):
            u = piaskownica.ustawienia(ai)
            self.assertIs(u["enabled"], True)
            self.assertIs(u["failIfUnavailable"], True, "bez tego brak bubblewrap oznaczałby ciche uruchomienie bez izolacji")
            self.assertIs(u["allowUnsandboxedCommands"], False, "agent nie może sam wyłączyć piaskownicy")
            self.assertIs(u["autoAllowBashIfSandboxed"], False, "polecenia mają nadal przechodzić przez bramkę")

    def test_odczyt_domyslnie_zakazany_poza_repozytorium(self):
        u = piaskownica.ustawienia(False)["filesystem"]
        for oczekiwane in ("~", "/tmp", str(konfig.APP / "dane"), str(konfig.APP / ".venv"), "/run/user", "/run/dbus", "/var/run/docker.sock"):
            self.assertIn(oczekiwane, u["denyRead"])
        for dozwolone in (str(konfig.KAT), str(piaskownica.KATALOG_TMP), "~/.config/libreoffice"):
            self.assertIn(dozwolone, u["allowRead"])
        for logowanie in piaskownica.LOGOWANIE_CLAUDE:
            self.assertNotIn(logowanie, u["allowRead"], "logowanie Claude jest odblokowane tylko przy zgodzie na --ai")
        self.assertNotIn("~/.claude", u["allowWrite"])

    def test_zgoda_na_ai_odblokowuje_tylko_logowanie_claude(self):
        zwykle, z_ai = piaskownica.ustawienia(False)["filesystem"], piaskownica.ustawienia(True)["filesystem"]
        for logowanie in piaskownica.LOGOWANIE_CLAUDE:
            self.assertIn(logowanie, z_ai["allowRead"])
        self.assertIn("~/.claude", z_ai["allowWrite"])
        self.assertEqual(zwykle["denyRead"], z_ai["denyRead"])              # reszta zakazów identyczna
        self.assertEqual(zwykle["denyWrite"], z_ai["denyWrite"])

    def test_zapis_tylko_w_audtyt_i_dane(self):
        zapis = piaskownica.zakaz_zapisu()
        glowne = {Path(p).name for p in zapis if Path(p).parent == konfig.KAT}
        for chronione in ("aplikacja-web", "narzedzia", "incydent", "agenty", "szablony", "testy"):
            self.assertIn(chronione, glowne)
        for dozwolone in ("audtyt", "dane"):
            self.assertNotIn(dozwolone, glowne, f"{dozwolone}/ musi pozostać zapisywalny (wyniki, odświeżanie baz)")
        self.assertTrue(any(p.endswith("iso27001-2022-zalacznik-a.md") for p in zapis))     # dane wiedzy ISO są tylko do odczytu
        self.assertIn("~/.config/libreoffice", piaskownica.ustawienia(False)["filesystem"]["allowWrite"])

    def test_siec_tylko_do_zrodel_danych_a_gniazda_unix_ukryte(self):
        siec = piaskownica.ustawienia(False)["network"]
        self.assertEqual(set(siec["allowedDomains"]), set(piaskownica.DOMENY_DANYCH))
        self.assertNotIn("api.anthropic.com", siec["allowedDomains"])
        self.assertIn("api.anthropic.com", piaskownica.ustawienia(True)["network"]["allowedDomains"])
        for d in siec["allowedDomains"]:
            self.assertNotIn("*", d)
        # gniazda Unix muszą być dozwolone (filtr apply-seccomp nie działa w zagnieżdżonej przestrzeni nazw), więc ich katalogi są ukryte
        self.assertIs(siec["allowAllUnixSockets"], True)
        for katalog in piaskownica.KATALOGI_Z_GNIAZDAMI:
            self.assertIn(katalog, piaskownica.ustawienia(False)["filesystem"]["denyRead"])

    def test_srodowisko_agenta_odcina_gniazda_i_ustawia_prywatny_tmp(self):
        env = piaskownica.srodowisko_agenta()
        for zmienna in ("SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "GPG_AGENT_INFO", "DOCKER_HOST"):
            self.assertEqual(env[zmienna], "")
        self.assertEqual(env["TMPDIR"], str(piaskownica.KATALOG_TMP))
        self.assertEqual(piaskownica.KATALOG_TMP.parent, konfig.KAT / "dane")

    def test_prywatny_katalog_tymczasowy_jest_tworzony_i_czyszczony(self):
        import tempfile
        import time
        with tempfile.TemporaryDirectory() as t, mock.patch.object(piaskownica, "KATALOG_TMP", Path(t) / "tmp-agenta"):
            piaskownica.przygotuj()
            katalog = piaskownica.KATALOG_TMP
            self.assertEqual(oct(katalog.stat().st_mode & 0o777), "0o700")
            stary, nowy = katalog / "stary.txt", katalog / "nowy.txt"
            podkatalog = katalog / "stary-katalog"
            podkatalog.mkdir()
            (podkatalog / "x").write_text("x")
            for f in (stary, nowy):
                f.write_text("x")
            dawno = time.time() - 2 * 86400
            for f in (stary, podkatalog):
                os.utime(f, (dawno, dawno))
            piaskownica.przygotuj()
            self.assertFalse(stary.exists() or podkatalog.exists())
            self.assertTrue(nowy.exists())

    def test_domeny_pokrywaja_zrodla_uzywane_przez_narzedzia(self):
        zrodlo = (konfig.KAT / "narzedzia" / "baza_wiedzy.py").read_text(encoding="utf-8")
        import re
        uzywane = {re.sub(r"https?://([^/]+).*", r"\1", u) for u in re.findall(r"https?://[A-Za-z0-9./_-]+", zrodlo)}
        self.assertTrue(uzywane <= set(piaskownica.DOMENY_DANYCH), f"narzędzia łączą się z domenami spoza listy piaskownicy: {uzywane - set(piaskownica.DOMENY_DANYCH)}")


class TestBramkaZPrywatnymTmp(unittest.TestCase):
    def test_sciezki_dozwolone_zaleza_od_piaskownicy(self):
        from aplikacja.agent import bramka
        with mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": "wlaczona"}):
            dozwolone = bramka.dozwolone_sciezki()
            self.assertIn(piaskownica.KATALOG_TMP.resolve(), dozwolone)
            self.assertNotIn(Path("/tmp").resolve(), dozwolone)               # hostowy /tmp (gniazda, cudze pliki) niedostępny dla narzędzia Read
            self.assertFalse(bramka.sciezka_ok("/tmp/jakis-plik"))
        with mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": "wylaczona"}):
            self.assertIn(Path("/tmp").resolve(), bramka.dozwolone_sciezki())    # bez piaskownicy agent używa systemowego /tmp
            self.assertTrue(bramka.sciezka_ok("/tmp/jakis-plik"))

    def test_rm_tylko_dla_jednoznacznie_wskazanych_plikow_tymczasowych(self):
        import asyncio
        from aplikacja.agent import bramka

        def decyzja(cmd):
            return type(asyncio.run(bramka.bramka("Bash", {"command": cmd}, None))).__name__
        import shlex
        tmp = shlex.quote(str(piaskownica.KATALOG_TMP))      # agent cytuje ścieżki, więc ścieżki ze spacjami są poprawne
        for dozwolone in ('rm "$TMPDIR/plik.md"', "rm ${TMPDIR}/a", f"rm {tmp}/x", "rm /tmp/x", 'rm -f "$TMPDIR"/a "$TMPDIR"/b',
                          "cd /tmp && rm -f /tmp/a.txt", f"rm -rf {tmp}/claude-1000/lo"):
            self.assertEqual(decyzja(dozwolone), "PermissionResultAllow", dozwolone)
        for zabronione in ("rm -rf ~/Documents", f"rm {shlex.quote(str(konfig.KAT))}/audtyt/cos.pdf", "rm audtyt/x.pdf",
                           "rm -rf ~/Documents; echo /tmp",                       # „/tmp” gdzieś w poleceniu nie uprawnia do usuwania czegokolwiek
                           "rm /tmp/../etc/passwd", 'rm "$TMPDIR"/../../x', "rm /tmp/x ~/y", "cd /tmp && rm ~/x", "cd /tmp && rm -f *.tmp",
                           "rm", "rm -rf /", 'echo "/tmp" && rm -rf $HOME/x', "ls /tmp | xargs rm"):
            self.assertEqual(decyzja(zabronione), "PermissionResultDeny", zabronione)
        self.assertEqual(decyzja("echo format dysku; ls /tmp"), "PermissionResultAllow")        # brak rm: bez zmian
        self.assertEqual(decyzja("pdftotext -layout plik.pdf -"), "PermissionResultAllow")       # słowo „rm” jako część innego (np. „format”)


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
