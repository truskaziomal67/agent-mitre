#!/usr/bin/env python3
"""Testy w PRAWDZIWEJ przeglądarce (Chromium przez Playwright) przeciwko działającemu serwerowi, ze SZTUCZNYM agentem (bez kosztów).

Uruchomienie z katalogu aplikacja-web (wymaga: pip install -r requirements-dev.txt oraz python -m playwright install chromium):
    .venv/bin/python -m unittest discover -s testy/e2e -v
Domyślny zestaw testów (unittest discover -s testy) tych testów nie uruchamia, bo są wolniejsze i wymagają przeglądarki.
"""
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

APP = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(APP))
sys.path.insert(0, str(APP / "testy"))
TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("MITRE_BAZA", str(Path(TMP.name) / "test-e2e.db"))

try:
    from playwright.sync_api import expect, sync_playwright
    BRAK_PLAYWRIGHT = None
except ImportError as e:      # pragma: no cover
    BRAK_PLAYWRIGHT = str(e)

from aplikacja.dokumenty import audyt_pdf  # noqa: E402
from aplikacja.magazyn import baza  # noqa: E402
from aplikacja import dostep  # noqa: E402
from aplikacja import konfig  # noqa: E402
from aplikacja.magazyn import przypadki  # noqa: E402
import serwer  # noqa: E402
from aplikacja.magazyn import totp  # noqa: E402
import uvicorn  # noqa: E402
from aplikacja.agent import zadania  # noqa: E402
from pomoc import sztuczny_agent  # noqa: E402

HASLO = "Silne-Haslo-123"
OPIS = ("Pracownik księgowości otworzył załącznik w wiadomości e-mail podszywającej się pod fakturę. Po uruchomieniu makra zainstalowano trojana, "
        "który wykradł hasła z przeglądarki. Atakujący użył ich do logowania w poczcie firmowej.")
OPIS_BIB = ("Atakujący przeprowadził zgadywanie haseł do bramy VPN, która nie wymagała drugiego składnika. Po zalogowaniu przeszedł przez płaską "
            "sieć do serwerów plików i zaszyfrował udziały sieciowe, usuwając wcześniej kopie w tle.")


def wolny_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipIf(BRAK_PLAYWRIGHT, f"brak Playwright: {BRAK_PLAYWRIGHT}")
class PodstawaPrzegladarki(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert Path(tempfile.gettempdir()) in baza.SCIEZKA.parents, "odmawiam pracy na prawdziwej bazie"
        cls.port = wolny_port()
        cls.url = f"http://127.0.0.1:{cls.port}"
        cls.audyty = tempfile.TemporaryDirectory()
        cls.bazy = tempfile.TemporaryDirectory()
        cls.stosy = [mock.patch.object(konfig, "PORT", cls.port), mock.patch.object(konfig, "AUDYTY", Path(cls.audyty.name)),
                     mock.patch.dict(os.environ, {"MITRE_PIASKOWNICA": "wylaczona"})]
        for s in cls.stosy:
            s.start()
        cls.serwer = uvicorn.Server(uvicorn.Config(serwer.app, host="127.0.0.1", port=cls.port, log_level="error"))
        cls.watek = threading.Thread(target=cls.serwer.run, daemon=True)
        cls.watek.start()
        koniec = time.time() + 15
        while not cls.serwer.started and time.time() < koniec:
            time.sleep(0.05)
        assert cls.serwer.started, "serwer testowy nie wystartował"
        cls.pw = sync_playwright().start()
        cls.przegladarka = cls.pw.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.przegladarka.close()
        cls.pw.stop()
        cls.serwer.should_exit = True
        cls.watek.join(timeout=10)
        for s in reversed(cls.stosy):
            s.stop()
        cls.audyty.cleanup()
        cls.bazy.cleanup()

    def setUp(self):
        # osobna baza na każdy test: serwer może jeszcze obsługiwać żądania z poprzedniego, a usunięcie otwartej bazy kończy się błędem SQLite
        podmiana = mock.patch.object(baza, "SCIEZKA", Path(self.bazy.name) / f"{self.id()}.db")
        podmiana.start()
        self.addCleanup(podmiana.stop)
        dostep.zresetuj_limity()
        zadania.ZADANIA.clear()
        zadania.KOLEJKA.clear()
        for f in Path(self.audyty.name).glob("*"):
            f.unlink()
        baza.dodaj_admina("admin1", HASLO)
        baza.dodaj_admina("admin2", HASLO)
        self.kontekst = self.przegladarka.new_context(viewport={"width": 1280, "height": 1000}, locale="pl-PL")
        self.kontekst.set_default_timeout(8000)
        expect.set_options(timeout=8000)
        self.strona = self.kontekst.new_page()
        self.bledy = []
        self.strona.on("pageerror", lambda e: self.bledy.append(f"pageerror: {e}"))
        self.strona.on("console", lambda m: self.bledy.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
        self.strona.on("dialog", lambda d: d.accept())

    def tearDown(self):
        # żadnego błędu JavaScript ani naruszenia CSP w trakcie scenariusza (błędy sieciowe 4xx w testach negatywnych są dozwolone)
        istotne = [b for b in self.bledy if not re.search(r"Failed to load resource: the server responded with a status of 4\d\d", b)]
        self.kontekst.close()
        self.assertEqual(istotne, [], "błędy w konsoli przeglądarki")

    def zaloguj(self, login="admin1", haslo=HASLO):
        p = self.strona
        p.goto(self.url + "/logowanie")
        p.fill("#login", login)
        p.fill("#haslo", haslo)
        p.click("#zaloguj")
        p.wait_for_url(self.url + "/")
        expect(p.locator("#login")).to_have_text(login)

    def wklej_i_uruchom(self, opis=OPIS):
        p = self.strona
        p.fill("#opis", opis)
        p.click("#start")


class TestLogowanie(PodstawaPrzegladarki):
    def test_przekierowanie_bledne_dane_i_wylogowanie(self):
        p = self.strona
        p.goto(self.url + "/")
        p.wait_for_url(self.url + "/logowanie")
        p.fill("#login", "admin1")
        p.fill("#haslo", "zle-haslo")
        p.click("#zaloguj")
        expect(p.locator("#komunikat")).to_contain_text("Nieprawidłowy login lub hasło")
        self.assertEqual(p.input_value("#haslo"), "")                              # hasło wyczyszczone po błędzie
        p.fill("#haslo", HASLO)
        p.click("#zaloguj")
        p.wait_for_url(self.url + "/")
        expect(p.locator("#konto-claude")).not_to_have_text("")
        p.click("#konto-przycisk")
        p.click("#wyloguj")
        p.wait_for_url(self.url + "/logowanie")
        p.goto(self.url + "/")
        p.wait_for_url(self.url + "/logowanie")                                     # po wylogowaniu strona znów chroniona

    def test_logowanie_z_drugim_skladnikiem(self):
        sekret, _ = baza.totp_start({"id": 1, "login": "admin1"})
        with baza.polacz() as c:                                                    # włączone bez zużycia kroku czasowego
            c.execute("UPDATE administratorzy SET totp_wlaczone=1 WHERE login='admin1'")
        p = self.strona
        p.goto(self.url + "/logowanie")
        p.fill("#login", "admin1")
        p.fill("#haslo", HASLO)
        p.click("#zaloguj")
        expect(p.locator("#formularz-kod")).to_be_visible()
        expect(p.locator("#formularz")).to_be_hidden()
        p.fill("#kod", "000000")
        p.click("#zatwierdz-kod")
        expect(p.locator("#komunikat")).to_contain_text("Nieprawidłowy kod")
        self.assertEqual(p.url, self.url + "/logowanie")
        p.fill("#kod", totp.kod(sekret))
        p.click("#zatwierdz-kod")
        p.wait_for_url(self.url + "/")
        expect(p.locator("#login")).to_have_text("admin1")

    def test_wroc_do_hasla_z_kroku_kodu(self):
        baza.totp_start({"id": 1, "login": "admin1"})
        with baza.polacz() as c:
            c.execute("UPDATE administratorzy SET totp_wlaczone=1 WHERE login='admin1'")
        p = self.strona
        p.goto(self.url + "/logowanie")
        p.fill("#login", "admin1")
        p.fill("#haslo", HASLO)
        p.click("#zaloguj")
        expect(p.locator("#formularz-kod")).to_be_visible()
        p.click("#wroc")
        expect(p.locator("#formularz")).to_be_visible()
        expect(p.locator("#formularz-kod")).to_be_hidden()


class TestAudyt(PodstawaPrzegladarki):
    def test_pelny_audyt_historia_podglad_i_pobieranie(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=0.8, docx=True)):
            self.zaloguj()
            p = self.strona
            self.wklej_i_uruchom()
            expect(p.locator("#postep")).to_be_visible()
            expect(p.locator("#anuluj")).to_be_visible()                           # w trakcie pracy można anulować
            expect(p.locator("#stan")).to_contain_text("Gotowe")
            expect(p.locator("#anuluj")).to_be_hidden()
            expect(p.locator("#wynik")).to_contain_text("Gotowe: audyt zapisany")
            expect(p.locator("#start")).to_be_enabled()
            wpis = p.locator("#lista li").first
            expect(wpis).to_contain_text("Pracownik księgowości")
            expect(wpis).to_contain_text("Gotowe")
            expect(wpis).not_to_contain_text("$")                                  # koszt audytu nie jest pokazywany
            nazwa = next(Path(self.audyty.name).glob("*.pdf")).name
            pdf = wpis.get_by_role("link", name="PDF", exact=True)
            odp = p.request.get(self.url + pdf.get_attribute("href"))
            self.assertEqual((odp.status, odp.headers["content-type"]), (200, "application/pdf"))
            expect(wpis.get_by_role("link", name="Word")).to_be_visible()
            expect(wpis.get_by_role("link", name="Markdown")).to_have_count(0)           # Markdown nie jest już funkcją aplikacji
            wpis.get_by_role("button", name="Podgląd").click()
            expect(p.locator("#podglad-okno")).to_be_visible()
            expect(p.locator("#podglad-tytul")).to_have_text(nazwa)
            self.assertIn("format=podglad", p.locator("#podglad-ramka").get_attribute("src"))
            p.click("#podglad-zamknij")
            expect(p.locator("#podglad-okno")).to_be_hidden()
            wpis.get_by_role("button", name="Szczegóły").click()
            expect(p.locator("#szczegoly-okno")).to_be_visible()
            expect(p.locator("#szczegoly-tresc")).to_contain_text("Gotowe: audyt zapisany")
            p.click("#szczegoly-zamknij")

    def test_anulowanie_trwajacego_audytu(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=30)):
            self.zaloguj()
            p = self.strona
            self.wklej_i_uruchom()
            expect(p.locator("#stan")).to_contain_text("Agent pracuje")
            p.click("#anuluj")
            expect(p.locator("#stan")).to_contain_text("anulowany")
            expect(p.locator("#start")).to_be_enabled()
            expect(p.locator("#lista li").first).to_contain_text("Anulowany")

    def test_powrot_do_trwajacego_audytu_po_odswiezeniu_strony(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=30)):
            self.zaloguj()
            p = self.strona
            self.wklej_i_uruchom()
            expect(p.locator("#stan")).to_contain_text("Agent pracuje")
            p.reload()
            expect(p.locator("#postep")).to_be_visible()                           # strona sama wróciła do trwającego audytu
            expect(p.locator("#anuluj")).to_be_visible()
            expect(p.locator("#start")).to_be_disabled()
            expect(p.locator("#dziennik")).not_to_be_empty()
            p.click("#anuluj")
            expect(p.locator("#stan")).to_contain_text("anulowany")

    def test_drugi_audyt_czeka_w_kolejce_i_limit_na_uzytkownika(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=30)):
            self.zaloguj()
            p = self.strona
            self.wklej_i_uruchom()
            expect(p.locator("#stan")).to_contain_text("Agent pracuje")
            # drugi audyt zgłoszony przez API (jak z drugiej karty); trzeci przekracza limit i dostaje czytelny komunikat
            zlec = lambda: p.request.post(self.url + "/api/audyt", data=json.dumps({"opis": OPIS, "uzyj_biblioteki": False}),
                                          headers={"Content-Type": "application/json"})
            self.assertEqual(zlec().status, 200)
            trzeci = zlec()
            self.assertEqual(trzeci.status, 429)
            self.assertIn("audyty w toku", trzeci.json()["detail"])
            p.click("#anuluj")
            expect(p.locator("#stan")).to_contain_text("anulowany")
            for a in p.request.get(self.url + "/api/audyty/aktywne").json():
                p.request.post(self.url + f"/api/audyt/{a['id']}/anuluj")

    def test_wczytanie_pliku_wypelnia_opis(self):
        self.zaloguj()
        p = self.strona
        p.click("#z-plik")
        p.set_input_files("#plik", {"name": "incydent.txt", "mimeType": "text/plain", "buffer": ("Zażółć gęślą jaźń. " + OPIS).encode("utf-8")})
        expect(p.locator("#plik-info")).to_contain_text("Wczytano „incydent.txt”")
        expect(p.locator("#p-tekst")).to_be_visible()                              # po wczytaniu wracamy do pola tekstu
        self.assertTrue(p.input_value("#opis").startswith("Zażółć gęślą jaźń."))
        p.set_input_files("#plik", {"name": "zly.exe", "mimeType": "application/octet-stream", "buffer": b"MZ"})
        expect(p.locator("#plik-info")).to_contain_text("Dozwolone formaty")

    def test_za_krotki_opis_nie_uruchamia_audytu(self):
        self.zaloguj()
        p = self.strona
        p.fill("#opis", "za krótki")
        p.click("#start")
        expect(p.locator("#wskazowka")).to_contain_text("za krótki")
        expect(p.locator("#postep")).to_be_hidden()

    def test_audyty_innego_uzytkownika_sa_niewidoczne(self):
        with mock.patch.object(zadania, "query", sztuczny_agent()):
            self.zaloguj("admin1")
            self.wklej_i_uruchom()
            expect(self.strona.locator("#stan")).to_contain_text("Gotowe")
            self.strona.click("#konto-przycisk")
            self.strona.click("#wyloguj")
            self.strona.wait_for_url(self.url + "/logowanie")
            self.zaloguj("admin2")
            expect(self.strona.locator("#lista")).to_contain_text("Nie masz jeszcze audytów")


class TestBiblioteka(PodstawaPrzegladarki):
    def otworz(self):
        self.zaloguj()
        self.strona.click("#nav-biblioteka")
        expect(self.strona.locator("#widok-biblioteka")).to_be_visible()

    def wypelnij(self, tytul="Ransomware przez VPN", opis=OPIS_BIB, techniki="T1110.003, T1486", anon=True):
        p = self.strona
        p.fill("#b-tytul", tytul)
        p.fill("#b-opis", opis)
        p.fill("#b-techniki", techniki)
        if anon:
            p.check("#b-anon")

    def test_dodanie_blokada_danych_wrazliwych_edycja_i_usuniecie(self):
        self.otworz()
        p = self.strona
        # blokada PESEL: komunikat z typem danych, bez ich ujawniania
        self.wypelnij(opis=OPIS_BIB + " PESEL 44051401359")
        p.click("#b-dodaj")
        expect(p.locator("#b-blad")).to_contain_text("PESEL")
        self.assertNotIn("44051401359", p.locator("#b-blad").inner_text())
        # brak potwierdzenia anonimizacji
        self.wypelnij(anon=False)
        p.uncheck("#b-anon")
        p.click("#b-dodaj")
        expect(p.locator("#b-blad")).to_contain_text("zanonimizowany")
        # poprawne dodanie
        p.check("#b-anon")
        p.click("#b-dodaj")
        expect(p.locator("#b-info")).to_contain_text("Dodano przypadek")
        wpis = p.locator("#b-lista li").first
        expect(wpis).to_contain_text("Ransomware przez VPN")
        expect(wpis).to_contain_text("T1110.003")
        expect(wpis).to_contain_text("(Ty)")
        # edycja własnego wpisu
        wpis.get_by_role("button", name="Edytuj").click()
        expect(p.locator("#t-dodaj")).to_contain_text("Edycja przypadku")
        expect(p.locator("#b-anuluj")).to_be_visible()
        p.fill("#b-tytul", "Ransomware przez VPN (poprawiony)")
        p.check("#b-anon")
        p.click("#b-dodaj")
        expect(p.locator("#b-info")).to_contain_text("Zapisano zmiany")
        expect(p.locator("#b-lista li").first).to_contain_text("(poprawiony)")
        expect(p.locator("#t-dodaj")).to_have_text("Dodaj przypadek do biblioteki")
        # usunięcie (potwierdzenie okna dialogowego jest akceptowane przez handler)
        p.locator("#b-lista li").first.get_by_role("button", name="Usuń").click()
        expect(p.locator("#b-info")).to_contain_text("Usunięto przypadek")
        expect(p.locator("#b-lista")).to_contain_text("Biblioteka jest jeszcze pusta")

    def test_nie_ma_przyciskow_edycji_przy_cudzych_wpisach(self):
        przypadki.dodaj({"id": 2, "login": "admin2"}, "Cudzy przypadek VPN", OPIS_BIB, ["T1110.003"], True)
        self.otworz()
        wpis = self.strona.locator("#b-lista li").first
        expect(wpis).to_contain_text("Cudzy przypadek VPN")
        self.assertEqual(wpis.get_by_role("button", name="Edytuj").count(), 0)
        self.assertEqual(wpis.get_by_role("button", name="Usuń").count(), 0)

    def test_sprawdzanie_technik(self):
        self.otworz()
        p = self.strona
        p.fill("#b-techniki", "T1566.001 T9999")
        p.click("#b-sprawdz")
        expect(p.locator("#b-techniki-info")).to_contain_text("Nie ma w bazie ATT&CK")
        p.fill("#b-techniki", "T1566.001, T1204.002")
        p.click("#b-sprawdz")
        expect(p.locator("#b-techniki-info")).to_contain_text("Spearphishing Attachment")

    def test_szkic_przypadku_z_gotowego_audytu(self):
        with mock.patch.object(zadania, "query", sztuczny_agent()), \
                mock.patch.object(audyt_pdf, "techniki_z_pdf", return_value=["T1566.001", "T1204.002"]):
            self.zaloguj()
            p = self.strona
            self.wklej_i_uruchom()
            expect(p.locator("#stan")).to_contain_text("Gotowe")
            p.locator("#lista li").first.get_by_role("button", name="Do biblioteki").click()
            expect(p.locator("#widok-biblioteka")).to_be_visible()
            expect(p.locator("#b-szkic-info")).to_contain_text("Techniki wskazał agent")
            self.assertEqual(p.input_value("#b-techniki"), "T1566.001, T1204.002")
            self.assertTrue(p.input_value("#b-opis").startswith("Pracownik księgowości"))
            self.assertTrue(p.input_value("#b-tytul").startswith("Pracownik księgowości otworzył załącznik"))
            expect(p.locator("#b-techniki-info")).to_contain_text("Spearphishing Attachment")       # techniki od razu sprawdzone
            self.assertFalse(p.is_checked("#b-anon"))                                                # anonimizację potwierdza człowiek


class TestUstawieniaIKonto(PodstawaPrzegladarki):
    def otworz(self):
        self.zaloguj()
        self.strona.click("#konto-przycisk")
        self.strona.click("#nav-ustawienia")
        expect(self.strona.locator("#widok-ustawienia")).to_be_visible()

    def wybierz(self, tekst):
        """Klika całą etykietę opcji (przełącznik jest przezroczystą nakładką na kafelku, tak jak w użyciu przez człowieka)."""
        self.strona.locator("label.wybor").filter(has_text=re.compile(rf"^{re.escape(tekst)}$")).click()

    def test_wyglad_zmienia_sie_od_razu_i_zostaje_po_odswiezeniu(self):
        self.otworz()
        p = self.strona
        html = p.locator("html")
        self.wybierz("Ciemny")
        expect(html).to_have_attribute("data-motyw", "ciemny")
        self.wybierz("Zielony")
        expect(html).to_have_attribute("data-akcent", "zielony")
        self.wybierz("Bardzo duży")
        expect(html).to_have_attribute("data-rozmiar", "bardzo-duzy")
        self.assertEqual(p.evaluate("getComputedStyle(document.documentElement).fontSize"), "21px")
        self.assertEqual(p.evaluate("getComputedStyle(document.body).backgroundColor"), "rgb(18, 22, 28)")       # ciemne tło
        expect(p.locator("#ust-status")).to_contain_text("Zapisano na Twoim koncie")
        p.reload()
        expect(html).to_have_attribute("data-motyw", "ciemny")                                                    # po odświeżeniu bez migania
        expect(html).to_have_attribute("data-akcent", "zielony")
        # ustawienia idą za kontem: inna przeglądarka (nowy kontekst) po zalogowaniu dostaje te same
        inny = self.przegladarka.new_context()
        s2 = inny.new_page()
        s2.goto(self.url + "/logowanie")
        s2.fill("#login", "admin1")
        s2.fill("#haslo", HASLO)
        s2.click("#zaloguj")
        s2.wait_for_url(self.url + "/")
        expect(s2.locator("html")).to_have_attribute("data-motyw", "ciemny")
        inny.close()
        p.click("#ust-reset")
        expect(html).to_have_attribute("data-motyw", "automatyczny")
        expect(p.locator("#ust-status")).to_contain_text("Przywrócono")

    def test_motyw_automatyczny_podaza_za_systemem_a_jasny_go_nadpisuje(self):
        ciemny = self.przegladarka.new_context(color_scheme="dark")
        s = ciemny.new_page()
        s.goto(self.url + "/logowanie")
        self.assertEqual(s.evaluate("getComputedStyle(document.body).backgroundColor"), "rgb(18, 22, 28)")      # system ciemny, motyw automatyczny
        s.evaluate("localStorage.setItem('mitre-ustawienia', JSON.stringify({motyw: 'jasny'}))")
        s.reload()
        self.assertEqual(s.evaluate("getComputedStyle(document.body).backgroundColor"), "rgb(246, 247, 249)")   # jasny wymuszony mimo ciemnego systemu
        ciemny.close()

    def test_zmiana_hasla_w_interfejsie(self):
        self.otworz()
        p = self.strona
        pola = p.locator("#k-haslo input")
        pola.nth(0).fill(HASLO)
        pola.nth(1).fill("Zupelnie-Nowe-Haslo-9")
        pola.nth(2).fill("inne-powtorzenie")
        p.get_by_role("button", name="Zmień hasło").click()
        expect(p.locator("#k-haslo")).to_contain_text("Nowe hasła się różnią")
        pola.nth(2).fill("Zupelnie-Nowe-Haslo-9")
        p.get_by_role("button", name="Zmień hasło").click()
        expect(p.locator("#k-haslo")).to_contain_text("Hasło zmienione")
        p.click("#konto-przycisk")
        p.click("#wyloguj")
        p.wait_for_url(self.url + "/logowanie")
        self.zaloguj("admin1", "Zupelnie-Nowe-Haslo-9")

    def test_wlaczenie_logowania_dwuskladnikowego_w_interfejsie(self):
        self.otworz()
        p = self.strona
        p.get_by_role("button", name="Włącz logowanie dwuskładnikowe").click()
        sekret = p.locator("#k-2fa pre").first.inner_text().replace(" ", "").strip()
        self.assertGreaterEqual(len(sekret), 16)
        p.locator("#k-2fa input").fill("000000")
        p.get_by_role("button", name="Potwierdź i włącz").click()
        expect(p.locator("#k-2fa")).to_contain_text("Nieprawidłowy kod")
        p.locator("#k-2fa input").fill(totp.kod(sekret))
        p.get_by_role("button", name="Potwierdź i włącz").click()
        expect(p.locator("#k-2fa")).to_contain_text("Zobaczysz je tylko teraz")
        kody = p.locator("#k-2fa pre").inner_text().split()
        self.assertEqual(len(kody), 10)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{4}-[0-9a-f]{4}", k) for k in kody))
        p.get_by_role("button", name="Zapisałem kody").click()
        expect(p.locator("#k-2fa")).to_contain_text("Pozostało kodów zapasowych: 10")

    def test_sesje_i_aktywnosc(self):
        self.otworz()
        p = self.strona
        expect(p.locator("#k-sesje")).to_contain_text("Ta sesja")
        expect(p.locator("#k-aktywnosc")).to_have_count(1)
        p.locator("#konto summary").click()
        expect(p.locator("#k-aktywnosc")).to_contain_text("Logowanie")

    def test_ustawienia_audytu_wplywaja_na_formularz(self):
        self.otworz()
        p = self.strona
        p.locator("label.opcja", has_text="Domyślnie używaj biblioteki").click()
        expect(p.locator("#ust-status")).to_contain_text("Zapisano")
        p.click("#nav-audyt")
        p.reload()
        expect(p.locator("#uzyj-bib")).not_to_be_checked()      # ustawienia ładują się asynchronicznie po przeładowaniu


class TestWidokiINawigacja(PodstawaPrzegladarki):
    def test_nawigacja_miedzy_widokami_i_link_bezposredni(self):
        self.zaloguj()
        p = self.strona
        for przycisk, widok in (("nav-biblioteka", "widok-biblioteka"), ("nav-ustawienia", "widok-ustawienia"), ("nav-audyt", "widok-audyt")):
            if przycisk == "nav-ustawienia":
                p.click("#konto-przycisk")        # Ustawienia są w menu konta
                expect(p.locator("#konto-menu")).to_be_visible()
            p.click("#" + przycisk)
            expect(p.locator("#" + widok)).to_be_visible()
            expect(p.locator("#konto-menu")).to_be_hidden()      # wybór pozycji zamyka menu
            if przycisk == "nav-ustawienia":
                p.click("#konto-przycisk")
            expect(p.locator("#" + przycisk)).to_have_attribute("aria-current", "page")
            p.keyboard.press("Escape")
        p.goto(self.url + "/#biblioteka")
        expect(p.locator("#widok-biblioteka")).to_be_visible()
        p.goto(self.url + "/#ustawienia")
        expect(p.locator("#widok-ustawienia")).to_be_visible()

    def test_pusty_stan_historii_prowadzi_do_formularza(self):
        self.zaloguj()
        p = self.strona
        pusty = p.locator("#lista .pusty-stan")
        expect(pusty).to_contain_text("Nie masz jeszcze audytów")
        pusty.get_by_role("button", name="Zacznij od wklejenia opisu").click()
        expect(p.locator("#opis")).to_be_focused()
        p.click("#nav-biblioteka")
        expect(p.locator("#b-lista .pusty-stan")).to_contain_text("Biblioteka jest jeszcze pusta")
        p.locator("#b-lista .pusty-stan").get_by_role("button", name="Dodaj pierwszy przypadek").click()
        expect(p.locator("#b-tytul")).to_be_focused()

    def test_etapy_audytu_i_ikony_akcji(self):
        with mock.patch.object(zadania, "query", sztuczny_agent(opoznienie=0.3)):
            self.zaloguj()
            p = self.strona
            expect(p.locator("#etapy li")).to_have_count(5)
            self.wklej_i_uruchom()
            expect(p.locator("#etapy li.biezacy")).to_have_count(1)           # w trakcie: jeden bieżący etap
            expect(p.locator("#stan")).to_contain_text("Gotowe")
            expect(p.locator("#etapy li.gotowy")).to_have_count(5)             # po zakończeniu wszystkie etapy zaliczone
            wpis = p.locator("#lista li").first
            expect(wpis.locator("a", has_text="PDF").locator("svg.ikona")).to_have_count(1)
            expect(wpis.get_by_role("button", name="Podgląd").locator("svg.ikona")).to_have_count(1)

    def test_siem_alerty_z_pliku_do_opisu_i_audytu(self):
        przyklad = APP / "testy" / "dane" / "wazuh-alerty-przyklad.ndjson"
        przechwycone = []
        with mock.patch.object(zadania, "query", sztuczny_agent(przechwyc=przechwycone)), \
                mock.patch.dict(os.environ, {"MITRE_WAZUH_URL": ""}):
            self.zaloguj()
            p = self.strona
            p.click("#z-siem")
            expect(p.locator("#p-siem")).to_be_visible()
            expect(p.locator("#siem-wazuh-stan")).to_contain_text("nie jest skonfigurowany")
            expect(p.locator("#siem-z-plik")).to_be_checked()                       # bez Wazuha domyślnie plik
            expect(p.locator("#siem-pobierz")).to_be_disabled()
            p.set_input_files("#siem-plik-wejscie", str(przyklad))
            expect(p.locator("#siem-info")).to_contain_text("Wczytano 16 alertów")
            expect(p.locator("#siem-info")).to_contain_text("pominięto 2")
            expect(p.locator("#siem-lista li")).to_have_count(16)
            expect(p.locator("#siem-liczba")).to_have_text("Zaznaczono 16 z 16")
            expect(p.locator("#siem-techniki .mitre-id").first).to_be_visible()
            p.click("#siem-odznacz")
            expect(p.locator("#siem-utworz")).to_be_disabled()
            p.click("#siem-zaznacz-wszystko")
            p.click("#siem-utworz")
            expect(p.locator("#p-tekst")).to_be_visible()                           # opis trafia do zwykłego pola
            opis = p.input_value("#opis")
            self.assertIn("[IP-1]", opis)
            self.assertNotIn("203.0.113", opis)                                     # maskowanie domyślnie włączone
            self.assertIn("T1110", opis)
            expect(p.locator("#siem-notatka")).to_be_visible()
            expect(p.locator("#siem-notatka-techniki .mitre-id").first).to_be_visible()
            p.click("#start")
            expect(p.locator("#stan")).to_contain_text("Gotowe")
        prompt = str(przechwycone[0]["prompt"])
        self.assertIn("techniki_siem", prompt)
        self.assertIn("T1110.001", prompt)

    def test_siem_przelacznik_hosta_zaweza_liste(self):
        import collections, json
        przyklad = APP / "testy" / "dane" / "wazuh-alerty-przyklad.ndjson"
        hosty = collections.Counter()
        for linia in przyklad.read_text(encoding="utf-8").splitlines():
            try:
                a = json.loads(linia)
            except ValueError:
                continue
            if a.get("rule") and a.get("agent", {}).get("name"):
                hosty[a["agent"]["name"]] += 1
        self.assertGreaterEqual(len(hosty), 2, "plik przykładowy ma mieć co najmniej dwa hosty")
        host, ile = sorted(hosty.items())[0]
        self.zaloguj()
        p = self.strona
        p.click("#z-siem")
        expect(p.locator("#siem-hosty-blok")).to_be_hidden()                          # przed wczytaniem nie ma przełącznika
        p.set_input_files("#siem-plik-wejscie", str(przyklad))
        expect(p.locator("#siem-hosty-blok")).to_be_visible()
        expect(p.locator("#siem-hosty button")).to_have_count(len(hosty) + 1)         # „wszystkie” + każdy host
        expect(p.locator("#siem-lista li")).to_have_count(sum(hosty.values()))
        p.locator("#siem-hosty button", has_text=f"{host} (").click()
        expect(p.locator("#siem-lista li")).to_have_count(ile)                        # lista zawężona do jednego hosta
        expect(p.locator("#siem-liczba")).to_have_text(f"Zaznaczono {ile} z {ile}")
        expect(p.locator("#siem-hosty button.aktywny")).to_have_count(1)
        p.locator("#siem-hosty button", has_text="wszystkie (").click()
        expect(p.locator("#siem-lista li")).to_have_count(sum(hosty.values()))

    def test_siem_zakres_czasu_odswieza_sie_i_szanuje_reczna_zmiane(self):
        self.zaloguj()
        p = self.strona
        p.click("#z-siem")
        expect(p.locator("#siem-wazuh-stan")).to_contain_text("nie jest skonfigurowany")        # poczekaj na odpowiedź o stanie (przełącza źródło na „plik”)
        p.check("#siem-z-wazuh")                                                              # w teście Wazuh nie jest skonfigurowany, więc pola zakresu są domyślnie ukryte
        biezacy = p.input_value("#siem-do")
        p.evaluate("document.querySelector('#siem-do').value = '2020-01-01T00:00'")        # symulacja nieaktualnej wartości (bez zdarzenia input)
        p.click("#z-tekst")
        p.click("#z-siem")
        self.assertGreaterEqual(p.input_value("#siem-do"), biezacy)                          # zakres odświeżony przy ponownym wejściu
        self.assertNotEqual(p.input_value("#siem-do"), "2020-01-01T00:00")
        p.fill("#siem-do", "2026-11-01T12:00")                                              # ręczna zmiana (zdarzenie input)
        p.click("#z-tekst")
        p.click("#z-siem")
        self.assertEqual(p.input_value("#siem-do"), "2026-11-01T12:00")                      # nie nadpisujemy wyboru użytkownika

    def test_siem_pomija_skany_zgodnosci_domyslnie(self):
        przyklad = (APP / "testy" / "dane" / "wazuh-alerty-przyklad.ndjson").read_text(encoding="utf-8").splitlines()[0]
        sca = [przyklad.replace('"id":"5710"', f'"id":"1900{i}"').replace('"groups":["syslog","sshd","authentication_failed","invalid_login"]', '"groups":["sca"]')
               .replace('"id":"176371610017.30051"', f'"id":"sca-{i}"') for i in range(3)]
        przyklad_pelny = (APP / "testy" / "dane" / "wazuh-alerty-przyklad.ndjson").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            plik = Path(tmp) / "z-sca.ndjson"
            plik.write_text(przyklad_pelny.rstrip("\n") + "\n" + "\n".join(sca) + "\n", encoding="utf-8")
            self.zaloguj()
            p = self.strona
            p.click("#z-siem")
            expect(p.locator("#siem-bez-sca")).to_be_checked()                       # domyślnie włączone
            p.set_input_files("#siem-plik-wejscie", str(plik))
            expect(p.locator("#siem-lista li")).to_have_count(16)                    # 19 w pliku, 3 skany pominięte
            expect(p.locator("#siem-info")).to_contain_text("pominięto 3 alertów skanu zgodności")
            p.uncheck("#siem-bez-sca")                                               # plik jest w pamięci: filtr działa od razu
            expect(p.locator("#siem-lista li")).to_have_count(19)

    def test_siem_opis_zerowany_po_wyczyszczeniu_pola(self):
        przyklad = APP / "testy" / "dane" / "wazuh-alerty-przyklad.ndjson"
        self.zaloguj()
        p = self.strona
        p.click("#z-siem")
        p.set_input_files("#siem-plik-wejscie", str(przyklad))
        expect(p.locator("#siem-lista li")).to_have_count(16)
        p.click("#siem-utworz")
        expect(p.locator("#siem-notatka")).to_be_visible()
        p.fill("#opis", "")
        expect(p.locator("#siem-notatka")).to_be_hidden()          # bez opisu z alertów nie ma też podpowiedzi technicznej

    def test_menu_konta_klawiatura_i_zamykanie(self):
        self.zaloguj()
        p = self.strona
        menu = p.locator("#konto-menu")
        expect(menu).to_be_hidden()
        p.click("#konto-przycisk")
        expect(menu).to_be_visible()
        expect(p.locator("#konto-przycisk")).to_have_attribute("aria-expanded", "true")
        expect(menu.locator(".menu-pozycja")).to_have_text(["Ustawienia", "Zmień hasło", "Wyloguj"])
        p.keyboard.press("Escape")
        expect(menu).to_be_hidden()
        p.focus("#konto-przycisk")
        p.keyboard.press("ArrowDown")                       # otwiera menu i ustawia fokus na pierwszej pozycji
        expect(p.locator("#nav-ustawienia")).to_be_focused()
        p.keyboard.press("ArrowDown")
        expect(p.locator("#menu-haslo")).to_be_focused()
        p.keyboard.press("End")
        expect(p.locator("#wyloguj")).to_be_focused()
        p.keyboard.press("ArrowDown")                       # zawijanie na początek
        expect(p.locator("#nav-ustawienia")).to_be_focused()
        p.mouse.click(600, 600)                             # kliknięcie poza menu zamyka je
        expect(menu).to_be_hidden()
        p.click("#konto-przycisk")
        p.click("#menu-haslo")
        expect(menu).to_be_hidden()
        expect(p.locator("#widok-ustawienia")).to_be_visible()

    def test_uklad_na_telefonie_bez_poziomego_przewijania(self):
        tel = self.przegladarka.new_context(viewport={"width": 390, "height": 800}, locale="pl-PL")
        s = tel.new_page()
        s.goto(self.url + "/logowanie")
        s.fill("#login", "admin1")
        s.fill("#haslo", HASLO)
        s.click("#zaloguj")
        s.wait_for_url(self.url + "/")
        for widok in ("nav-audyt", "nav-biblioteka", "nav-ustawienia"):
            if widok == "nav-ustawienia":
                s.click("#konto-przycisk")
            s.click("#" + widok)
            szerokosc = s.evaluate("document.documentElement.scrollWidth")
            winowajcy = s.evaluate("""[...document.querySelectorAll('body *')].filter(e => e.offsetParent && e.getBoundingClientRect().right > 391)
                .slice(0, 6).map(e => e.tagName + '#' + e.id + '.' + String(e.className).slice(0, 30) + ' prawa=' + Math.round(e.getBoundingClientRect().right))""") if szerokosc > 391 else []
            self.assertLessEqual(szerokosc, 391, f"poziome przewijanie w {widok}: {winowajcy}")
        tel.close()


if __name__ == "__main__":
    unittest.main()
