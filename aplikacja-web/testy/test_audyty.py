#!/usr/bin/env python3
"""Testy systemu audytów (kolejka, anulowanie, historia, własność, limity, eksport) na SZTUCZNYM agentem: bez kosztów i bez sieci.

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest discover -s testy -v
"""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))
sys.path.insert(0, str(APP / "testy"))
TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("MITRE_BAZA", str(Path(TMP.name) / "test-audyty.db"))

from aplikacja.dokumenty import audyt_pdf  # noqa: E402
from aplikacja.magazyn import baza  # noqa: E402
from aplikacja import dostep  # noqa: E402
from aplikacja.magazyn import historia  # noqa: E402
from aplikacja import konfig  # noqa: E402
from aplikacja.agent import piaskownica  # noqa: E402
import serwer  # noqa: E402
from aplikacja.magazyn import ustawienia  # noqa: E402
from aplikacja.agent import zadania  # noqa: E402
from pomoc import sztuczny_agent  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

HASLO = "Silne-Haslo-123"
BAZA = "http://127.0.0.1:8765"
OPIS = ("Pracownik księgowości otworzył załącznik w wiadomości e-mail podszywającej się pod fakturę. Po uruchomieniu makra zainstalowano trojana, "
        "który wykradł hasła z przeglądarki. Atakujący użył ich do logowania w poczcie firmowej.")


class Podstawa(unittest.TestCase):
    def setUp(self):
        assert Path(tempfile.gettempdir()) in baza.SCIEZKA.parents, "odmawiam pracy na prawdziwej bazie"
        if baza.SCIEZKA.exists():
            baza.SCIEZKA.unlink()
        dostep.zresetuj_limity()
        zadania.ZADANIA.clear()
        zadania.KOLEJKA.clear()
        baza.dodaj_admina("admin1", HASLO)
        baza.dodaj_admina("admin2", HASLO)
        self.audyty = tempfile.TemporaryDirectory()
        self.stosy = [mock.patch.object(konfig, "AUDYTY", Path(self.audyty.name)),
                      mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": "wylaczona"})]
        for s in self.stosy:
            s.start()

    def tearDown(self):
        for s in reversed(self.stosy):
            s.stop()
        self.audyty.cleanup()

    def zaloguj(self, k, login="admin1"):
        self.assertEqual(k.post("/api/logowanie", json={"login": login, "haslo": HASLO}).status_code, 200)

    def czekaj(self, k, zid, do=("gotowe", "błąd", "bez-pdf", "anulowany", "limit-kosztu", "limit-tur", "przerwany"), limit=15):
        koniec = time.time() + limit
        while time.time() < koniec:
            a = k.get(f"/api/audyt/{zid}").json()
            if a["stan"] in do:
                return a
            time.sleep(0.05)
        self.fail(f"audyt {zid} nie osiągnął stanu końcowego: {a['stan']}")

    def zlec(self, k, **kw):
        return k.post("/api/audyt", json={"opis": OPIS, "uzyj_biblioteki": False, **kw})


def klient():
    return TestClient(serwer.app, base_url=BAZA, follow_redirects=False)


class TestPrzebiegIHistoria(Podstawa):
    def test_pelny_przebieg_i_zapis_w_historii(self):
        with mock.patch.object(zadania, "query", sztuczny_agent()), klient() as k:
            self.zaloguj(k)
            zid = self.zlec(k).json()["id"]
            a = self.czekaj(k, zid)
        self.assertEqual((a["stan"], a["koszt"], a["tury"], a["wynik"]), ("gotowe", 0.12, 2, "Gotowe: audyt zapisany"))
        self.assertEqual(len(a["pliki"]), 1)
        self.assertEqual(a["opis"], OPIS)
        typy = [z["typ"] for z in a["zdarzenia"]]
        self.assertEqual(typy[-1], "koniec")
        self.assertIn("narzedzie", typy)
        self.assertEqual(a["opcje"]["model"], "sonnet")

    def test_stany_koncowe(self):
        przypadki = [({"pdf": False}, "bez-pdf"), ({"pdf": False, "wyjatek": RuntimeError("awaria CLI")}, "błąd"),
                     ({"pdf": False, "podtyp": "error_max_budget_usd", "blad": True}, "limit-kosztu"),
                     ({"pdf": False, "podtyp": "error_max_turns", "blad": True}, "limit-tur"),
                     ({"pdf": False, "podtyp": "error_during_execution", "blad": True}, "błąd")]
        with klient() as k:
            self.zaloguj(k)
            for argumenty, oczekiwany in przypadki:
                with mock.patch.object(zadania, "query", sztuczny_agent(**argumenty)):
                    a = self.czekaj(k, self.zlec(k).json()["id"])
                self.assertEqual(a["stan"], oczekiwany, argumenty)
                if oczekiwany == "limit-kosztu":
                    self.assertIn("limit kosztu", a["blad"].lower())
                if oczekiwany == "błąd" and "wyjatek" in argumenty:
                    self.assertIn("awaria CLI", a["blad"])

    def test_opcje_agenta_z_ustawien_uzytkownika(self):
        przechwycone = []
        with mock.patch.object(zadania, "query", sztuczny_agent(przechwyc=przechwycone)), klient() as k:
            self.zaloguj(k)
            self.assertEqual(k.put("/api/ustawienia", json={"model": "opus", "limit_kosztu": "2"}).status_code, 200)
            self.czekaj(k, self.zlec(k).json()["id"])
            self.assertEqual(k.put("/api/ustawienia", json={"model": "sonnet", "limit_kosztu": "brak"}).status_code, 200)
            self.czekaj(k, self.zlec(k).json()["id"])
        o1, o2 = przechwycone[0]["options"], przechwycone[1]["options"]
        self.assertEqual((o1.model, o1.max_budget_usd), ("opus", 2.0))
        self.assertEqual((o2.model, o2.max_budget_usd), ("sonnet", None))
        self.assertIsNone(o1.sandbox)                      # piaskownica wyłączona zmienną w tym teście

    def test_piaskownica_wlaczona_jest_przekazana_agentowi_a_jej_brak_blokuje(self):
        przechwycone = []
        with mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": "wlaczona"}), klient() as k:
            self.zaloguj(k)
            with mock.patch.object(piaskownica, "dostepna", return_value=True), mock.patch.object(zadania, "query", sztuczny_agent(przechwyc=przechwycone)):
                self.czekaj(k, self.zlec(k).json()["id"])
                sb = przechwycone[0]["options"].sandbox
                self.assertTrue(sb["enabled"] and sb["failIfUnavailable"] and sb["allowUnsandboxedCommands"] is False)
                self.assertNotIn("api.anthropic.com", sb["network"]["allowedDomains"])
                self.czekaj(k, self.zlec(k, zgoda_ai=True).json()["id"])
                self.assertIn("api.anthropic.com", przechwycone[1]["options"].sandbox["network"]["allowedDomains"])
            with mock.patch.object(piaskownica, "dostepna", return_value=False):
                r = self.zlec(k)
                self.assertEqual(r.status_code, 503)           # błąd zamiast cichej pracy bez izolacji
                self.assertIn("bubblewrap", r.json()["detail"])
            self.assertEqual(len(k.get("/api/audyty").json()), 2)    # odrzucone zlecenie nie zostawiło wpisu


class TestWlasnoscIDostep(Podstawa):
    def test_audyty_sa_prywatne(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(md=True)), klient() as k1, klient() as k2:
            self.zaloguj(k1, "admin1")
            self.zaloguj(k2, "admin2")
            zid = self.zlec(k1).json()["id"]
            a = self.czekaj(k1, zid)
            nazwa = a["pliki"][0]["nazwa"]
            self.assertEqual(len(k1.get("/api/audyty").json()), 1)
            self.assertEqual(k2.get("/api/audyty").json(), [])
            for url in (f"/api/audyt/{zid}", f"/api/audyt/{zid}/zdarzenia", f"/api/audyty/{nazwa}", f"/api/audyty/{nazwa}?format=md",
                        f"/api/audyty/{nazwa}?format=podglad", f"/api/audyt/{zid}/szkic-biblioteki"):
                self.assertEqual(k2.get(url).status_code, 404, url)       # 404, nie 403: nie zdradzamy istnienia cudzych audytów
            self.assertEqual(k2.post(f"/api/audyt/{zid}/anuluj").status_code, 404)
            self.assertEqual(k1.get(f"/api/audyty/{nazwa}").status_code, 200)
            self.assertEqual(k1.get(f"/api/audyty/{nazwa}?format=md").status_code, 200)

    def test_bez_logowania_wszystko_zamkniete(self):
        with klient() as k:
            for metoda, url in (("get", "/api/audyty"), ("get", "/api/audyty/aktywne"), ("get", "/api/audyt/abc"), ("post", "/api/audyt/abc/anuluj"),
                                ("get", "/api/audyt/abc/zdarzenia"), ("get", "/api/audyt/abc/szkic-biblioteki"), ("get", "/api/audyty/x.pdf")):
                self.assertEqual(getattr(k, metoda)(url).status_code, 401, url)

    def test_podglad_pdf_mozna_osadzic_tylko_w_tej_samej_stronie(self):
        with mock.patch.object(zadania, "query", sztuczny_agent()), klient() as k:
            self.zaloguj(k)
            nazwa = self.czekaj(k, self.zlec(k).json()["id"])["pliki"][0]["nazwa"]
            podglad = k.get(f"/api/audyty/{nazwa}?format=podglad")
            pobranie = k.get(f"/api/audyty/{nazwa}")
        self.assertEqual(podglad.headers["x-frame-options"], "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", podglad.headers["content-security-policy"])
        self.assertTrue(podglad.headers["content-disposition"].startswith("inline"))
        self.assertEqual(pobranie.headers["x-frame-options"], "DENY")              # zwykłe odpowiedzi nadal bez ramek
        self.assertIn("frame-ancestors 'none'", pobranie.headers["content-security-policy"])
        self.assertTrue(pobranie.headers["content-disposition"].startswith("attachment"))

    def test_pobieranie_wymaga_poprawnego_formatu_i_nazwy(self):
        with klient() as k:
            self.zaloguj(k)
            self.assertEqual(k.get("/api/audyty/x.pdf?format=exe").status_code, 422)
            self.assertEqual(k.get("/api/audyty/..%2Fcokolwiek.pdf").status_code, 404)
            self.assertEqual(k.get("/api/audyty/nie-ma.pdf").status_code, 404)

    def test_przypisanie_starych_plikow_do_konta(self):
        for n in ("2026-01-01-stary-a.pdf", "2026-01-02-stary-b.pdf"):
            (konfig.AUDYTY / n).write_bytes(b"%PDF-1.4 x")
        with klient() as k1, klient() as k2:
            self.zaloguj(k1, "admin1")
            self.zaloguj(k2, "admin2")
            self.assertEqual((k1.get("/api/audyty").json(), k2.get("/api/audyty").json()), ([], []))    # bez właściciela nie widzi ich nikt
            self.assertEqual(historia.przypisz_nieprzypisane("admin1"), 2)
            self.assertEqual(historia.przypisz_nieprzypisane("admin1"), 0)
            self.assertEqual(len(k1.get("/api/audyty").json()), 2)
            self.assertEqual(k2.get("/api/audyty").json(), [])
            self.assertEqual(k1.get("/api/audyty/2026-01-01-stary-a.pdf").status_code, 200)
            self.assertEqual(k2.get("/api/audyty/2026-01-01-stary-a.pdf").status_code, 404)
        with self.assertRaises(baza.BladAplikacji):
            historia.przypisz_nieprzypisane("nie-ma-takiego")


class TestKolejkaAnulowanieLimity(Podstawa):
    def test_kolejka_pozycje_anulowanie_i_zwolnienie_agenta(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=30)), klient() as k:
            self.zaloguj(k)
            a = self.zlec(k).json()["id"]
            b = self.zlec(k).json()["id"]
            time.sleep(0.4)
            aktywne = {x["id"]: x for x in k.get("/api/audyty/aktywne").json()}
            self.assertEqual((aktywne[a]["stan"], aktywne[a]["pozycja"]), ("działa", 0))
            self.assertEqual((aktywne[b]["stan"], aktywne[b]["pozycja"]), ("w kolejce", 1))
            self.assertTrue(any(z["typ"] == "kolejka" and z["pozycja"] == 1 for z in zadania.ZADANIA[b]["zdarzenia"]),
                            "oczekujący audyt powinien zgłosić pozycję w kolejce")
            # trzeci audyt tego samego użytkownika przekracza limit (2 w toku lub w kolejce)
            r = self.zlec(k)
            self.assertEqual(r.status_code, 429)
            self.assertIn("2 audyty", r.json()["detail"])
            # anulowanie oczekującego, potem trwającego
            self.assertEqual(k.post(f"/api/audyt/{b}/anuluj").status_code, 200)
            self.assertEqual(self.czekaj(k, b)["stan"], "anulowany")
            self.assertEqual(k.post(f"/api/audyt/{a}/anuluj").status_code, 200)
            wynik = self.czekaj(k, a)
            self.assertEqual(wynik["stan"], "anulowany")
            self.assertEqual(wynik["zdarzenia"][-1]["typ"], "koniec")              # strumień zawsze się kończy
            self.assertEqual(zadania.KOLEJKA, [])
            # agent został zwolniony: następny audyt rusza od razu
            with mock.patch.object(zadania, "query", sztuczny_agent()):
                self.assertEqual(self.czekaj(k, self.zlec(k).json()["id"])["stan"], "gotowe")
            self.assertEqual(k.post(f"/api/audyt/{a}/anuluj").status_code, 422)   # już zakończony

    def test_oczekujacy_startuje_dopiero_po_zakonczeniu_poprzedniego(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=0.6)), klient() as k:
            self.zaloguj(k)
            a, b = self.zlec(k).json()["id"], self.zlec(k).json()["id"]
            wynik_a, wynik_b = self.czekaj(k, a), self.czekaj(k, b)
        self.assertEqual((wynik_a["stan"], wynik_b["stan"]), ("gotowe", "gotowe"))
        with baza.polacz() as c:
            t = {r["id"]: (r["rozpoczeto"], r["zakonczono"]) for r in c.execute("SELECT id, rozpoczeto, zakonczono FROM audyty")}
        self.assertLessEqual(t[a][1], t[b][0] + 0.001, "dwa audyty działały jednocześnie: agent ma pracować pojedynczo")

    def test_limity_na_uzytkownika_i_lacznie(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=30)), mock.patch.object(konfig, "MAKS_AKTYWNYCH_LACZNIE", 3), \
                klient() as k1, klient() as k2:
            self.zaloguj(k1, "admin1")
            self.zaloguj(k2, "admin2")
            ids = [self.zlec(k1).json()["id"], self.zlec(k1).json()["id"]]
            self.assertEqual(self.zlec(k1).status_code, 429)                 # admin1 wyczerpał własny limit
            ids.append(self.zlec(k2).json()["id"])                           # admin2 nie jest blokowany cudzym limitem
            r = self.zlec(k2)
            self.assertEqual(r.status_code, 429)
            self.assertIn("pełna", r.json()["detail"])                       # limit łączny
            for zid in ids:
                for k in (k1, k2):
                    k.post(f"/api/audyt/{zid}/anuluj")
            time.sleep(0.5)

    def test_ograniczenie_czestotliwosci_zgloszen(self):
        with klient() as k:
            self.zaloguj(k)
            kody = [k.post("/api/audyt", json={}).status_code for _ in range(13)]
            odp = k.post("/api/audyt", json={})
        self.assertEqual(kody[:12], [422] * 12)
        self.assertEqual(odp.status_code, 429)
        self.assertIn("retry-after", odp.headers)
        with klient() as k2:
            self.zaloguj(k2, "admin2")
            self.assertEqual(k2.post("/api/audyt", json={}).status_code, 422)     # limit jest per użytkownik

    def test_przerwane_restartem_serwera(self):
        admin = {"id": 1, "login": "admin1"}
        historia.utworz(admin, "abc123", OPIS, {}, [], None)
        historia.ustaw_stan("abc123", "działa", rozpoczeto=time.time())
        self.assertEqual(historia.oznacz_przerwane(), 1)
        with klient() as k:
            self.zaloguj(k)
            a = k.get("/api/audyt/abc123").json()
        self.assertEqual(a["stan"], "przerwany")
        self.assertIn("zatrzymany", a["blad"])
        self.assertEqual(historia.oznacz_przerwane(), 0)


class TestPowrotDoAudytu(Podstawa):
    def _zdarzenia(self, k, zid):
        wynik = []
        with k.stream("GET", f"/api/audyt/{zid}/zdarzenia") as r:
            for linia in r.iter_lines():
                if linia.startswith("data: "):
                    wynik.append(json.loads(linia[6:]))
                    if wynik[-1]["typ"] == "koniec":
                        break
        return wynik

    def test_strumien_odtwarza_przebieg_od_poczatku_takze_po_restarcie(self):
        with mock.patch.object(zadania, "query", sztuczny_agent()), klient() as k:
            self.zaloguj(k)
            zid = self.zlec(k).json()["id"]
            self.czekaj(k, zid)
            z_pamieci = self._zdarzenia(k, zid)                  # ponowne podłączenie po odświeżeniu strony
            zadania.ZADANIA.clear()                              # symulacja restartu serwera
            z_bazy = self._zdarzenia(k, zid)
        self.assertEqual(z_pamieci[0]["typ"], "tekst")
        self.assertEqual(z_pamieci[-1]["typ"], "koniec")
        self.assertEqual([z["typ"] for z in z_pamieci], [z["typ"] for z in z_bazy])

    def test_aktywne_audyty_do_ponownego_podlaczenia(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=30)), klient() as k:
            self.zaloguj(k)
            self.assertEqual(k.get("/api/audyty/aktywne").json(), [])
            zid = self.zlec(k).json()["id"]
            time.sleep(0.3)
            self.assertEqual([x["id"] for x in k.get("/api/audyty/aktywne").json()], [zid])
            k.post(f"/api/audyt/{zid}/anuluj")
            self.czekaj(k, zid)
            self.assertEqual(k.get("/api/audyty/aktywne").json(), [])


class TestSzkicIEksport(Podstawa):
    def test_szkic_przypadku_z_audytu(self):
        with mock.patch.object(zadania, "query", sztuczny_agent()), klient() as k:
            self.zaloguj(k)
            zid = self.zlec(k).json()["id"]
            self.czekaj(k, zid)
            with mock.patch.object(audyt_pdf, "techniki_z_pdf", return_value=["T1566.001", "T1204.002"]):
                szkic = k.get(f"/api/audyt/{zid}/szkic-biblioteki").json()
        self.assertEqual(szkic["techniki"], ["T1566.001", "T1204.002"])
        self.assertEqual(szkic["opis"], OPIS)
        self.assertTrue(5 <= len(szkic["tytul"]) <= 90)
        self.assertTrue(szkic["tytul"].startswith("Pracownik księgowości otworzył załącznik"))
        self.assertEqual(szkic["zrodlo"], zid)

    def test_szkic_wymaga_wyniku_w_pdf(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(pdf=False)), klient() as k:
            self.zaloguj(k)
            zid = self.zlec(k).json()["id"]
            self.czekaj(k, zid)
            self.assertEqual(k.get(f"/api/audyt/{zid}/szkic-biblioteki").status_code, 422)

    @unittest.skipUnless(shutil.which("libreoffice"), "brak LibreOffice")
    def test_eksport_do_worda_i_markdown(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(md=True)), klient() as k:
            self.zaloguj(k)
            nazwa = self.czekaj(k, self.zlec(k).json()["id"])["pliki"][0]["nazwa"]
            md = k.get(f"/api/audyty/{nazwa}?format=md")
            self.assertEqual(md.status_code, 200)
            self.assertIn("# Audyt testowy", md.text)
            docx = k.get(f"/api/audyty/{nazwa}?format=docx")
            self.assertEqual(docx.status_code, 200)
            self.assertTrue(docx.content.startswith(b"PK"), "to nie jest plik docx")
            self.assertIn("wordprocessingml", docx.headers["content-type"])
            t0 = time.time()
            self.assertEqual(k.get(f"/api/audyty/{nazwa}?format=docx").status_code, 200)
            self.assertLess(time.time() - t0, 2, "drugi eksport powinien wyjść z pamięci podręcznej")

    def test_eksport_starego_audytu_bez_zrodla_markdown(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(md=False)), klient() as k:
            self.zaloguj(k)
            nazwa = self.czekaj(k, self.zlec(k).json()["id"])["pliki"][0]["nazwa"]
            for fmt in ("md", "docx"):
                r = k.get(f"/api/audyty/{nazwa}?format={fmt}")
                self.assertEqual(r.status_code, 404, fmt)
                self.assertIn("Markdown", r.json()["detail"])
            lista = k.get("/api/audyty").json()
            self.assertFalse(lista[0]["pliki"][0]["md"])


class TestWyciaganiaTechnikZPdf(unittest.TestCase):
    def test_tabela_sekcji_4_bez_prozy_pod_nia(self):
        tekst = """4. Analiza techniczna MITRE ATT&CK
Taktyka                    ID           Technika                   Dowód w opisie                             Pewność
Initial Access             T1190        Exploit Public-Facing      „do formularza wysłano SQL injection”      wysoka
Persistence                T1505.003    Web Shell                  „pojawił się plik shell.php”               wysoka

Techniki o niskiej pewności: odrzucono T1499.003 i T1055 oraz T1071 (brak oparcia).

5. Wzorce ataku, słabości i podatności (CAPEC, CWE, CVE)
T1566  CAPEC-98   wzmianka poza sekcją 4
"""
        self.assertEqual(audyt_pdf.techniki_z_tekstu(tekst), ["T1190", "T1505.003"])
        self.assertEqual(audyt_pdf.techniki_z_tekstu("brak sekcji"), [])


if __name__ == "__main__":
    unittest.main()
