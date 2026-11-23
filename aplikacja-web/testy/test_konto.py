#!/usr/bin/env python3
"""Testy konta i operacji: zmiana hasła, sesje, logowanie dwuskładnikowe, aktywność, kopie zapasowe, migracja bazy, konfiguracja HTTPS.

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest discover -s testy -v
"""
import os
import re
import socket
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))
TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("MITRE_BAZA", str(Path(TMP.name) / "test-konto.db"))

from aplikacja.magazyn import baza  # noqa: E402
from aplikacja import dostep  # noqa: E402
from aplikacja import konfig  # noqa: E402
import serwer  # noqa: E402
from aplikacja.magazyn import totp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

HASLO = "Silne-Haslo-123"
NOWE = "Zupelnie-Nowe-Haslo-9"
BAZA = "http://127.0.0.1:8765"


def klient(**kw):
    return TestClient(serwer.app, base_url=BAZA, follow_redirects=False, **kw)


class Podstawa(unittest.TestCase):
    def setUp(self):
        assert Path(tempfile.gettempdir()) in baza.SCIEZKA.parents, "odmawiam pracy na prawdziwej bazie"
        if baza.SCIEZKA.exists():
            baza.SCIEZKA.unlink()
        dostep.zresetuj_limity()
        baza.dodaj_admina("admin1", HASLO)
        baza.dodaj_admina("admin2", HASLO)

    def zaloguj(self, login="admin1", haslo=HASLO):
        k = klient()
        r = k.post("/api/logowanie", json={"login": login, "haslo": haslo})
        self.assertEqual(r.status_code, 200, r.text)
        return k


class TestZmianaHasla(Podstawa):
    def test_pomyslna_zmiana_zamyka_inne_sesje_a_biezaca_zostaje(self):
        k1, k2 = self.zaloguj(), self.zaloguj()
        r = k1.post("/api/haslo", json={"stare": HASLO, "nowe": NOWE})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(k1.get("/api/ja").status_code, 200)             # sesja, z której zmieniono hasło
        self.assertEqual(k2.get("/api/ja").status_code, 401)             # pozostałe zamknięte (przejęta sesja przestaje działać)
        self.assertEqual(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).status_code, 401)
        self.assertEqual(klient().post("/api/logowanie", json={"login": "admin1", "haslo": NOWE}).status_code, 200)
        self.assertIn("haslo_zmienione_przez_uzytkownika", {z["zdarzenie"] for z in baza.ostatnie_zdarzenia(10)})

    def test_bledy_walidacji(self):
        k = self.zaloguj()
        for dane, fragment in (({"stare": "zle", "nowe": NOWE}, "nieprawidłowe"), ({"stare": HASLO, "nowe": "krotkie1A"}, "co najmniej"),
                               ({"stare": HASLO, "nowe": HASLO}, "różnić"), ({"stare": HASLO, "nowe": "wszystkomale12345"}, "wielką")):
            r = k.post("/api/haslo", json=dane)
            self.assertEqual(r.status_code, 422, dane)
            self.assertIn(fragment, r.json()["detail"])
        self.assertEqual(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).status_code, 200)   # hasło bez zmian

    def test_zgadywanie_starego_hasla_jest_blokowane(self):
        k = self.zaloguj()
        for _ in range(baza.MAKS_NIEUDANYCH):
            self.assertEqual(k.post("/api/haslo", json={"stare": "zle", "nowe": NOWE}).status_code, 422)
        r = k.post("/api/haslo", json={"stare": HASLO, "nowe": NOWE})      # nawet poprawne stare hasło jest już zablokowane
        self.assertEqual(r.status_code, 429)
        self.assertEqual(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).status_code, 200)    # logowanie nie jest zablokowane

    def test_wymaga_logowania_i_jest_ograniczane_czestoscia(self):
        self.assertEqual(klient().post("/api/haslo", json={"stare": HASLO, "nowe": NOWE}).status_code, 401)
        k = self.zaloguj()
        kody = [k.post("/api/haslo", json={}).status_code for _ in range(11)]
        self.assertEqual(kody[:10], [422] * 10)
        self.assertEqual(kody[10], 429)


class TestSesje(Podstawa):
    def test_lista_zamykanie_i_wylogowanie_innych(self):
        k1, k2, k3 = self.zaloguj(), self.zaloguj(), self.zaloguj()
        sesje = k1.get("/api/sesje").json()
        self.assertEqual(len(sesje), 3)
        self.assertEqual(sum(s["biezaca"] for s in sesje), 1)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{16}", s["id"]) for s in sesje))
        cudza = next(s for s in sesje if not s["biezaca"])
        self.assertEqual(k1.delete(f"/api/sesje/{cudza['id']}").status_code, 200)
        self.assertEqual(len(k1.get("/api/sesje").json()), 2)
        self.assertEqual(k1.delete(f"/api/sesje/{cudza['id']}").status_code, 404)
        self.assertEqual(k1.delete("/api/sesje/nie-id").status_code, 404)
        self.assertEqual(k1.post("/api/sesje/wyloguj-inne").json()["zamknieto"], 1)
        self.assertEqual(len(k1.get("/api/sesje").json()), 1)
        self.assertEqual(k1.get("/api/ja").status_code, 200)

    def test_nie_mozna_zamknac_cudzej_sesji(self):
        k1, k2 = self.zaloguj("admin1"), self.zaloguj("admin2")
        sid2 = k2.get("/api/sesje").json()[0]["id"]
        self.assertEqual(k1.delete(f"/api/sesje/{sid2}").status_code, 404)
        self.assertEqual(k2.get("/api/ja").status_code, 200)
        self.assertEqual(len(k2.get("/api/sesje").json()), 1)

    def test_odpowiedz_nie_zawiera_tokenow(self):
        k = self.zaloguj()
        token = k.cookies.get(konfig.CIASTKO)
        self.assertTrue(token)
        self.assertNotIn(token, k.get("/api/sesje").text)


class TestDwuskladnikowe(Podstawa):
    def wlacz(self, k):
        sekret = k.post("/api/2fa/start").json()["sekret"].replace(" ", "")
        kody = k.post("/api/2fa/wlacz", json={"kod": totp.kod(sekret)}).json()["kody_zapasowe"]
        return sekret, kody

    def test_konfiguracja_i_status(self):
        k = self.zaloguj()
        self.assertEqual(k.get("/api/2fa").json(), {"wlaczone": False, "kodow_zapasowych": 0})
        start = k.post("/api/2fa/start").json()
        sekret = start["sekret"].replace(" ", "")
        self.assertTrue(start["uri"].startswith("otpauth://totp/Agent%20mitre:admin1?secret=" + sekret))
        self.assertEqual(k.post("/api/2fa/wlacz", json={"kod": "000000"}).status_code, 422)             # zły kod nie włącza
        self.assertFalse(k.get("/api/2fa").json()["wlaczone"])
        kody = k.post("/api/2fa/wlacz", json={"kod": totp.kod(sekret)}).json()["kody_zapasowe"]
        self.assertEqual(len(kody), 10)
        self.assertEqual(k.get("/api/2fa").json(), {"wlaczone": True, "kodow_zapasowych": 10})
        self.assertNotIn("sekret", k.get("/api/2fa").text)                                               # sekretu nie zwracamy ponownie
        self.assertEqual(k.post("/api/2fa/start").status_code, 422)                                       # już włączone
        raw = baza.SCIEZKA.read_bytes()
        for kod in kody:
            self.assertNotIn(kod.encode(), raw, "kody zapasowe mogą być w bazie tylko jako skróty")

    def test_logowanie_wymaga_drugiego_skladnika(self):
        sekret, _ = self.wlacz(self.zaloguj())
        k = klient()
        r = k.post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()
        self.assertEqual((r["ok"], r["wymagany_kod"]), (False, True))
        self.assertNotIn(konfig.CIASTKO, k.cookies)                                  # po samym haśle nie ma sesji
        self.assertEqual(k.get("/api/ja").status_code, 401)
        zly = k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": "000000"})
        self.assertEqual(zly.status_code, 401)
        # to samo użyte ponownie w tym samym kroku czasowym (kod już raz wykorzystany przy włączaniu) jest odrzucone
        self.assertEqual(k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": totp.kod(sekret)}).status_code, 401)
        with mock.patch.object(totp, "time", mock.Mock(time=lambda: time.time() + 31)):
            ok = k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": totp.kod(sekret)})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(k.get("/api/ja").status_code, 200)
        self.assertEqual(k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": "000000"}).status_code, 401)   # token jednorazowy

    def test_ten_sam_kod_nie_dziala_dwa_razy(self):
        sekret, _ = self.wlacz(self.zaloguj())
        krok = int(time.time() // 30)
        t = (krok + 1) * 30 + 1
        for proba in range(2):
            k = klient()
            r = k.post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()
            with mock.patch.object(totp, "time", mock.Mock(time=lambda: t)):
                kod = totp.kod(sekret)
                kod_http = k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": kod}).status_code
            self.assertEqual(kod_http, 200 if proba == 0 else 401, f"próba {proba}")

    def test_kody_zapasowe_sa_jednorazowe(self):
        _, kody = self.wlacz(self.zaloguj())
        for i, oczekiwany in enumerate((200, 401)):
            k = klient()
            r = k.post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()
            self.assertEqual(k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": kody[0]}).status_code, oczekiwany)
        k = klient()
        r = k.post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()
        self.assertEqual(k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": kody[1].upper().replace("-", " ")}).status_code, 200)
        self.assertEqual(k.get("/api/2fa").json()["kodow_zapasowych"], 8)

    def test_zgadywanie_kodow_jest_blokowane(self):
        self.wlacz(self.zaloguj())
        k = klient()
        wyniki = []
        for _ in range(baza.MAKS_NIEUDANYCH + 2):
            r = k.post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()
            if "token" not in r:
                wyniki.append(429)
                continue
            wyniki.append(k.post("/api/logowanie/2fa", json={"token": r["token"], "kod": "123456"}).status_code)
        self.assertEqual(wyniki[:baza.MAKS_NIEUDANYCH], [401] * baza.MAKS_NIEUDANYCH)
        self.assertIn(429, wyniki[baza.MAKS_NIEUDANYCH:])

    def test_token_tymczasowy_wygasa_i_ma_limit_prob(self):
        sekret, _ = self.wlacz(self.zaloguj())
        k = klient()
        t = k.post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()["token"]
        with baza.polacz() as c:
            c.execute("UPDATE logowania_2fa SET utworzono=?", (time.time() - 301,))
        with mock.patch.object(totp, "time", mock.Mock(time=lambda: time.time() + 31)):
            self.assertEqual(k.post("/api/logowanie/2fa", json={"token": t, "kod": totp.kod(sekret)}).status_code, 401)   # wygasł mimo dobrego kodu
        self.assertEqual(k.post("/api/logowanie/2fa", json={"token": "zmyslony", "kod": "123456"}).status_code, 401)

    def test_wylaczenie_wymaga_hasla_i_kodu(self):
        k = self.zaloguj()
        sekret, kody = self.wlacz(k)
        self.assertEqual(k.post("/api/2fa/wylacz", json={"haslo": "zle", "kod": kody[0]}).status_code, 422)
        self.assertEqual(k.post("/api/2fa/wylacz", json={"haslo": HASLO, "kod": "000000"}).status_code, 422)
        self.assertTrue(k.get("/api/2fa").json()["wlaczone"])
        self.assertEqual(k.post("/api/2fa/wylacz", json={"haslo": HASLO, "kod": kody[0]}).status_code, 200)
        self.assertEqual(k.get("/api/2fa").json(), {"wlaczone": False, "kodow_zapasowych": 0})
        self.assertEqual(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()["ok"], True)   # znów samo hasło

    def test_tworca_odblokowuje_konto_po_utracie_telefonu(self):
        self.wlacz(self.zaloguj())
        self.assertTrue(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()["wymagany_kod"])
        baza.totp_wylacz_cli("admin1")
        self.assertTrue(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}).json()["ok"])
        self.assertIn("2fa_wylaczone_przez_tworce", {z["zdarzenie"] for z in baza.ostatnie_zdarzenia(10)})

    def test_wymaga_logowania(self):
        k = klient()
        for metoda, url in (("get", "/api/2fa"), ("post", "/api/2fa/start"), ("post", "/api/2fa/wlacz"), ("post", "/api/2fa/wylacz")):
            self.assertEqual(getattr(k, metoda)(url).status_code, 401, url)


class TestAktywnosc(Podstawa):
    def test_widzisz_tylko_swoje_zdarzenia(self):
        k1, k2 = self.zaloguj("admin1"), self.zaloguj("admin2")
        k2.put("/api/ustawienia", json={"motyw": "ciemny"})
        a1 = k1.get("/api/dziennik").json()
        a2 = k2.get("/api/dziennik").json()
        self.assertIn("logowanie_udane", {z["zdarzenie"] for z in a1})
        self.assertNotIn("ustawienia_zmienione", {z["zdarzenie"] for z in a1})
        self.assertIn("ustawienia_zmienione", {z["zdarzenie"] for z in a2})
        self.assertEqual(klient().get("/api/dziennik").status_code, 401)


class TestKopieZapasowe(Podstawa):
    def test_kopia_jest_spojna_prywatna_i_przycinana(self):
        sciezka = baza.kopia()
        self.assertEqual(oct(sciezka.stat().st_mode & 0o777), "0o600")
        c = sqlite3.connect(sciezka)
        self.assertEqual(sorted(r[0] for r in c.execute("SELECT login FROM administratorzy")), ["admin1", "admin2"])
        c.close()
        for i in range(5):
            (sciezka.parent / f"aplikacja-2000010{i}-000000.db").write_bytes(b"x")
        baza.kopia(zachowaj=3)
        self.assertEqual(len(list(sciezka.parent.glob("aplikacja-*.db"))), 3)

    def test_dwie_kopie_w_tej_samej_sekundzie_nie_nadpisuja_sie(self):
        with mock.patch.object(time, "strftime", return_value="20260101-120000"):
            a = baza.kopia()
            baza.dodaj_admina("trzeci", HASLO)
            b = baza.kopia()
        self.assertNotEqual(a, b)
        c = sqlite3.connect(a)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM administratorzy").fetchone()[0], 2)    # pierwsza kopia zachowała swój stan
        c.close()

    def test_przywracanie(self):
        kopia = baza.kopia()
        baza.dodaj_admina("trzeci", HASLO)
        self.assertEqual(len(baza.lista_adminow()), 3)
        with socket.socket() as s:                          # serwer „działa”: ktoś nasłuchuje na porcie
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            port = s.getsockname()[1]
            with self.assertRaises(baza.BladAplikacji) as e:
                baza.przywroc(kopia, port=port)
            self.assertIn("Zatrzymaj", str(e.exception))
        self.assertEqual(len(baza.lista_adminow()), 3)       # nic nie zmienione
        bezpieczenstwa = baza.przywroc(kopia, port=None)
        self.assertEqual(sorted(a["login"] for a in baza.lista_adminow()), ["admin1", "admin2"])
        self.assertTrue(bezpieczenstwa.is_file())            # stan sprzed przywrócenia zachowany
        c = sqlite3.connect(bezpieczenstwa)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM administratorzy").fetchone()[0], 3)
        c.close()

    def test_przywracanie_odrzuca_obce_pliki(self):
        smiec = Path(TMP.name) / "smiec.db"
        smiec.write_bytes(b"to nie jest baza sqlite")
        with self.assertRaises(baza.BladAplikacji):
            baza.przywroc(smiec)
        inna = Path(TMP.name) / "inna.db"
        c = sqlite3.connect(inna)
        c.execute("CREATE TABLE cos(x)")
        c.close()
        with self.assertRaises(baza.BladAplikacji):
            baza.przywroc(inna)
        self.assertEqual(len(baza.lista_adminow()), 2)


class TestMigracjaStarejBazy(unittest.TestCase):
    def test_baza_ze_starszej_wersji_dostaje_nowe_kolumny_bez_utraty_danych(self):
        with tempfile.TemporaryDirectory() as t:
            stara = Path(t) / "stara.db"
            c = sqlite3.connect(stara)
            c.executescript("""CREATE TABLE administratorzy (id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE, haslo_hash TEXT NOT NULL,
                               aktywny INTEGER NOT NULL DEFAULT 1, utworzono REAL NOT NULL, ostatnie_logowanie REAL);""")
            c.execute("INSERT INTO administratorzy(login, haslo_hash, utworzono) VALUES (?,?,?)", ("stary", baza.haszuj(HASLO), time.time()))
            c.commit()
            c.close()
            with mock.patch.object(baza, "SCIEZKA", stara):
                with baza.polacz() as db:
                    kolumny = {r["name"] for r in db.execute("PRAGMA table_info(administratorzy)")}
                    tabele = {r["name"] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertTrue({"totp_sekret", "totp_wlaczone", "totp_ostatni", "kody_zapasowe"} <= kolumny)
                self.assertTrue({"audyty", "logowania_2fa", "ustawienia", "przypadki"} <= tabele)
                token, admin = baza.zaloguj("stary", HASLO, "x")          # stare konto działa po migracji
                self.assertTrue(token)
                self.assertFalse(baza.totp_status(admin["id"])["wlaczone"])
                with baza.polacz():                                          # druga migracja nic nie psuje
                    pass


class TestKonfiguracjaHTTPS(Podstawa):
    def test_domyslnie_tylko_lokalne_hosty_i_origin(self):
        self.assertEqual(konfig.dozwolone_hosty(), {"127.0.0.1:8765", "localhost:8765"})
        k = self.zaloguj()
        self.assertEqual(k.get("/api/ja", headers={"Host": "maszyna.example.ts.net"}).status_code, 403)
        self.assertEqual(k.post("/api/wylogowanie", headers={"Origin": "https://maszyna.example.ts.net"}).status_code, 403)

    def test_wlasny_host_za_reverse_proxy(self):
        with mock.patch.dict(os.environ, {"MITRE_HOSTY": "Maszyna.example.ts.net, drugi.local:9000"}):
            self.assertEqual(konfig.dozwolone_hosty(), {"127.0.0.1:8765", "localhost:8765", "maszyna.example.ts.net", "drugi.local:9000"})
            k = self.zaloguj()
            h = {"Host": "maszyna.example.ts.net"}
            self.assertEqual(k.get("/api/ja", headers=h).status_code, 200)
            self.assertEqual(k.post("/api/wylogowanie", headers={**h, "Origin": "https://maszyna.example.ts.net"}).status_code, 200)   # https dozwolone
            self.assertEqual(k.get("/api/ja", headers={"Host": "evil.com"}).status_code, 403)
            self.assertEqual(klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO},
                                           headers={**h, "Origin": "https://evil.com"}).status_code, 403)

    def test_ciasteczko_secure_i_hsts(self):
        def logowanie(srodowisko=None, naglowki=None):
            with mock.patch.dict(os.environ, srodowisko or {}):
                for nazwa in ("MITRE_COOKIE_SECURE", "MITRE_ZAUFANY_PROXY"):
                    if nazwa not in (srodowisko or {}):
                        os.environ.pop(nazwa, None)
                return klient().post("/api/logowanie", json={"login": "admin1", "haslo": HASLO}, headers=naglowki or {})
        r = logowanie()
        self.assertNotIn("secure", r.headers["set-cookie"].lower())
        self.assertNotIn("strict-transport-security", r.headers)
        r = logowanie({"MITRE_COOKIE_SECURE": "1"})
        self.assertIn("secure", r.headers["set-cookie"].lower())
        self.assertIn("strict-transport-security", r.headers)
        # nagłówek proxy jest brany pod uwagę tylko u zaufanego proxy
        self.assertNotIn("secure", logowanie(naglowki={"X-Forwarded-Proto": "https"}).headers["set-cookie"].lower())
        self.assertIn("secure", logowanie({"MITRE_ZAUFANY_PROXY": "1"}, {"X-Forwarded-Proto": "https"}).headers["set-cookie"].lower())
        self.assertNotIn("secure", logowanie({"MITRE_ZAUFANY_PROXY": "1"}, {"X-Forwarded-Proto": "http"}).headers["set-cookie"].lower())

    def test_adres_klienta_z_proxy_tylko_gdy_zaufany(self):
        class Zadanie:
            client = type("C", (), {"host": "127.0.0.1"})()
            headers = {"x-forwarded-for": "203.0.113.7, 10.0.0.1"}
        self.assertEqual(konfig.adres_klienta(Zadanie()), "127.0.0.1")
        with mock.patch.dict(os.environ, {"MITRE_ZAUFANY_PROXY": "1"}):
            self.assertEqual(konfig.adres_klienta(Zadanie()), "203.0.113.7")


if __name__ == "__main__":
    unittest.main()
