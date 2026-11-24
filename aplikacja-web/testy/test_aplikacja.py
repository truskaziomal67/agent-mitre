#!/usr/bin/env python3
"""Testy aplikacji webowej (baza, logowanie, wczytywanie plików, ochrona agenta). Nie uruchamiają agenta (brak kosztów).

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest discover -s testy -v
Baza testowa jest tymczasowa (MITRE_BAZA), prawdziwa baza administratorów nie jest ruszana.
"""
import re
import asyncio
import io
import os
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))
TMP = tempfile.TemporaryDirectory()
os.environ["MITRE_BAZA"] = str(Path(TMP.name) / "test.db")   # przed importem baza/serwer

from aplikacja.magazyn import baza  # noqa: E402
from aplikacja import dostep  # noqa: E402
from aplikacja.dokumenty import pliki  # noqa: E402
import serwer  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

HASLO = "Silne-Haslo-123"
BAZA = "http://127.0.0.1:8765"


def swiezy_klient():
    return TestClient(serwer.app, base_url=BAZA, follow_redirects=False)


def zaloguj(klient, login="admin1", haslo=HASLO):
    return klient.post("/api/logowanie", json={"login": login, "haslo": haslo})


class Podstawa(unittest.TestCase):
    def setUp(self):
        dostep.zresetuj_limity()
        if baza.SCIEZKA.exists():
            baza.SCIEZKA.unlink()
        baza.dodaj_admina("admin1", HASLO)


class TestBaza(Podstawa):
    def test_haslo_hash_nie_jest_jawny_i_dziala(self):
        h = baza.haszuj(HASLO)
        self.assertNotIn(HASLO, h)
        self.assertTrue(baza.sprawdz_haslo(HASLO, h))
        self.assertFalse(baza.sprawdz_haslo("inne", h))
        self.assertNotEqual(baza.haszuj(HASLO), baza.haszuj(HASLO))   # losowa sól

    def test_polityka_hasel_i_loginow(self):
        for zle in ("krotkie1A", "bezcyfrbezcyfrAA", "wszystkomale12345", "WSZYSTKODUZE12345"):
            with self.assertRaises(baza.BladAplikacji):
                baza.dodaj_admina("nowy", zle)
        for zly in ("ab", "Ala Ma", "x" * 40, "ąę"):
            with self.assertRaises(baza.BladAplikacji):
                baza.dodaj_admina(zly, HASLO)
        with self.assertRaises(baza.BladAplikacji):
            baza.dodaj_admina("ADMIN1", HASLO)   # duplikat bez względu na wielkość liter

    def test_blokada_po_nieudanych_probach(self):
        for _ in range(baza.MAKS_NIEUDANYCH):
            with self.assertRaises(baza.BladAplikacji) as e:
                baza.zaloguj("admin1", "zle", "1.2.3.4")
            self.assertNotIsInstance(e.exception, baza.Zablokowane)
        with self.assertRaises(baza.Zablokowane):
            baza.zaloguj("admin1", HASLO, "1.2.3.4")      # nawet poprawne hasło jest blokowane
        baza.odblokuj("admin1")
        token, _ = baza.zaloguj("admin1", HASLO, "1.2.3.4")
        self.assertTrue(token)

    def test_ta_sama_odpowiedz_dla_nieistniejacego_loginu(self):
        with self.assertRaises(baza.BladAplikacji) as a:
            baza.zaloguj("nie-ma-takiego", "cokolwiek", "1.1.1.1")
        with self.assertRaises(baza.BladAplikacji) as b:
            baza.zaloguj("admin1", "zle", "1.1.1.1")
        self.assertEqual(str(a.exception), str(b.exception))

    def test_sesja_wygasa_i_jest_kasowana(self):
        token, _ = baza.zaloguj("admin1", HASLO, "x")
        self.assertEqual(baza.admin_z_sesji(token)["login"], "admin1")
        with baza.polacz() as c:
            c.execute("UPDATE sesje SET ostatnia_aktywnosc=?", (time.time() - baza.BEZCZYNNOSC - 5,))
        self.assertIsNone(baza.admin_z_sesji(token))
        self.assertIsNone(baza.admin_z_sesji(token))
        self.assertIsNone(baza.admin_z_sesji("zmyslony"))
        self.assertIsNone(baza.admin_z_sesji(None))

    def test_zmiana_hasla_i_wylaczenie_zamykaja_sesje(self):
        t1, _ = baza.zaloguj("admin1", HASLO, "x")
        baza.ustaw_haslo("admin1", "Nowe-Haslo-456x")
        self.assertIsNone(baza.admin_z_sesji(t1))
        t2, _ = baza.zaloguj("admin1", "Nowe-Haslo-456x", "x")
        baza.ustaw_aktywny("admin1", False)
        self.assertIsNone(baza.admin_z_sesji(t2))
        with self.assertRaises(baza.BladAplikacji):
            baza.zaloguj("admin1", "Nowe-Haslo-456x", "x")

    def test_baza_nie_zawiera_jawnego_hasla_ani_tokenu(self):
        token, _ = baza.zaloguj("admin1", HASLO, "x")
        surowe = baza.SCIEZKA.read_bytes()
        self.assertNotIn(HASLO.encode(), surowe)
        self.assertNotIn(token.encode(), surowe)   # w bazie tylko skrót tokenu


class TestAPI(Podstawa):
    def test_bez_logowania_wszystko_chronione(self):
        k = swiezy_klient()
        r = k.get("/")
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/logowanie"))
        for metoda, url in (("get", "/api/audyty"), ("get", "/api/ja"), ("post", "/api/plik"), ("post", "/api/audyt"),
                            ("get", "/api/audyty/x.pdf"), ("get", "/api/audyt/abc/zdarzenia")):
            self.assertEqual(getattr(k, metoda)(url).status_code, 401, url)
        self.assertEqual(k.get("/logowanie").status_code, 200)

    def test_logowanie_i_ciasteczko(self):
        k = swiezy_klient()
        r = zaloguj(k)
        self.assertEqual(r.status_code, 200)
        ciastko = r.headers["set-cookie"].lower()
        self.assertIn("httponly", ciastko)
        self.assertIn("samesite=strict", ciastko)
        self.assertEqual(k.get("/").status_code, 200)
        self.assertEqual(k.get("/api/ja").json()["login"], "admin1")
        self.assertEqual(k.get("/logowanie").status_code, 303)   # zalogowany nie widzi formularza
        self.assertEqual(k.post("/api/wylogowanie").status_code, 200)
        self.assertEqual(k.get("/api/ja").status_code, 401)

    def test_zle_dane_i_blokada(self):
        k = swiezy_klient()
        a = zaloguj(k, "admin1", "zle")
        b = zaloguj(k, "nikt", "zle")
        self.assertEqual((a.status_code, b.status_code), (401, 401))
        self.assertEqual(a.json(), b.json())
        for _ in range(baza.MAKS_NIEUDANYCH):
            zaloguj(k, "admin1", "zle")
        self.assertEqual(zaloguj(k).status_code, 429)

    def test_host_i_origin(self):
        k = swiezy_klient()
        zaloguj(k)
        self.assertEqual(k.get("/api/ja", headers={"Host": "evil.com"}).status_code, 403)
        self.assertEqual(k.post("/api/audyt", headers={"Origin": "http://evil.com"}, json={}).status_code, 403)
        self.assertEqual(k.post("/api/logowanie", headers={"Origin": "http://evil.com"}, json={"login": "a", "haslo": "b"}).status_code, 403)

    def test_brak_rejestracji_i_zarzadzania_kontami(self):
        k = swiezy_klient()
        zaloguj(k)
        for url in ("/api/rejestracja", "/api/admin", "/api/administratorzy", "/api/uzytkownicy", "/rejestracja"):
            for metoda in ("get", "post", "put"):
                self.assertIn(getattr(k, metoda)(url).status_code, (404, 405), f"{metoda} {url}")
        self.assertEqual(baza.liczba_adminow(), 1)

    def test_naglowki_bezpieczenstwa(self):
        k = swiezy_klient()
        r = k.get("/logowanie")
        self.assertIn("script-src 'self'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertNotIn("<style", r.text.lower())      # CSS wyłącznie w osobnym pliku
        self.assertRegex(r.text, r'rel="stylesheet" href="/statyczne/styl\.css\?v=[0-9a-f]{10}"')
        for adres in re.findall(r'(?:src|href)="(/statyczne/[^"]+)"', r.text):      # każdy plik statyczny ma wersję (brak starego JS/CSS w cache)
            self.assertRegex(adres, r"\?v=[0-9a-f]{10}$", adres)
        self.assertEqual(k.get("/statyczne/styl.css").status_code, 200)

    def test_html_bez_css_i_js_inline(self):
        for nazwa in ("index.html", "logowanie.html"):
            tekst = (APP / "strony" / nazwa).read_text(encoding="utf-8").lower()
            self.assertNotIn("<style", tekst)
            self.assertNotIn(" style=", tekst)
            self.assertNotRegex(tekst, r"<script(?![^>]*src=)")
            self.assertIn("/statyczne/styl.css", tekst)

    def test_pobieranie_pdf_zabezpieczone(self):
        k = swiezy_klient()
        zaloguj(k)
        self.assertEqual(k.get("/api/audyty/..%2Fmitre.sh").status_code, 404)
        self.assertEqual(k.get("/api/audyty/nie-ma.pdf").status_code, 404)
        self.assertEqual(k.get("/api/audyty/..%2Faplikacja-web%2Fdane%2Ftest.db").status_code, 404)

    def test_dziennik_zapisuje_zdarzenia(self):
        k = swiezy_klient()
        zaloguj(k, "admin1", "zle")
        zaloguj(k)
        zd = {z["zdarzenie"] for z in baza.ostatnie_zdarzenia(20)}
        self.assertTrue({"logowanie_nieudane", "logowanie_udane", "konto_utworzone"} <= zd)


def docx(akapity):
    cialo = "".join(f"<w:p><w:r><w:t>{a}</w:t></w:r></w:p>" for a in akapity)
    xml = f'<?xml version="1.0"?><w:document xmlns:w="x"><w:body>{cialo}</w:body></w:document>'
    bufor = io.BytesIO()
    with zipfile.ZipFile(bufor, "w") as z:
        z.writestr("word/document.xml", xml)
    return bufor.getvalue()


class TestPliki(Podstawa):
    def wyslij(self, k, nazwa, dane):
        from urllib.parse import quote
        return k.post("/api/plik", content=dane, headers={"X-Nazwa-Pliku": quote(nazwa)})

    def test_txt_md_cp1250(self):
        k = swiezy_klient()
        zaloguj(k)
        r = self.wyslij(k, "incydent.txt", "Zażółć gęślą jaźń, atak na serwer.\r\n\r\n\r\n\r\nDrugi akapit.".encode("utf-8"))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["tekst"], "Zażółć gęślą jaźń, atak na serwer.\n\nDrugi akapit.")
        self.assertEqual(self.wyslij(k, "a.md", "zażółć".encode("cp1250")).json()["tekst"], "zażółć")

    def test_docx(self):
        k = swiezy_klient()
        zaloguj(k)
        r = self.wyslij(k, "opis.docx", docx(["Atak &amp; kradzież danych", "Drugi akapit &lt;test&gt;"]))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["tekst"], "Atak & kradzież danych\nDrugi akapit <test>")

    def test_pdf(self):
        pdf = APP.parent / "szablony" / "audyt-bezpieczenstwa-szablon.pdf"
        if not pdf.exists():
            self.skipTest("brak przykładowego PDF")
        k = swiezy_klient()
        zaloguj(k)
        r = self.wyslij(k, "x.pdf", pdf.read_bytes())
        self.assertIn(r.status_code, (200, 413))   # 413, jeśli szablon przekracza limit znaków
        self.assertEqual(self.wyslij(k, "falsz.pdf", b"to nie jest pdf").status_code, 415)

    def test_odrzucane_pliki(self):
        k = swiezy_klient()
        zaloguj(k)
        self.assertEqual(self.wyslij(k, "x.exe", b"MZ").status_code, 415)
        self.assertEqual(self.wyslij(k, "x.html", b"<script>").status_code, 415)
        self.assertEqual(self.wyslij(k, "x.txt", b"a\x00b" * 10).status_code, 415)
        self.assertEqual(self.wyslij(k, "x.txt", b"").status_code, 400)
        self.assertEqual(self.wyslij(k, "x.docx", b"PKnie-zip").status_code, 415)
        self.assertEqual(self.wyslij(k, "x.txt", b"a" * (pliki.MAKS_BAJTOW + 1)).status_code, 413)
        self.assertEqual(self.wyslij(k, "x.txt", ("a" * (pliki.MAKS_ZNAKOW + 1)).encode()).status_code, 413)   # bez cichego ucinania

    def test_bomba_zip(self):
        bufor = io.BytesIO()
        with zipfile.ZipFile(bufor, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", "<w:p><w:t>a</w:t></w:p>" + " " * (pliki.MAKS_XML + 10))
        k = swiezy_klient()
        zaloguj(k)
        self.assertEqual(self.wyslij(k, "bomba.docx", bufor.getvalue()).status_code, 413)

    def test_nazwa_pliku_nie_wplywa_na_sciezki(self):
        k = swiezy_klient()
        zaloguj(k)
        r = self.wyslij(k, "../../etc/passwd.txt", b"Zwykly tekst opisu incydentu")
        self.assertEqual(r.json()["nazwa"], "passwd.txt")


class TestSzablon(unittest.TestCase):
    def test_szablon_dolaczony_do_aplikacji_i_zgodny_z_oryginalem(self):
        self.assertTrue(serwer.SZABLON.is_file(), "brak szablonu w folderze aplikacji")
        self.assertEqual(serwer.SZABLON.parent, APP / "szablony")
        oryginal = serwer.KAT / "szablony" / "audyt-iso27001-szablon.md"
        self.assertEqual(serwer.SZABLON.read_bytes(), oryginal.read_bytes(),
                         "Szablon w aplikacji różni się od oryginału: uruchom ./synchronizuj-szablon.sh")

    def test_agent_dostaje_sciezke_szablonu_z_serwera(self):
        p = serwer.prompt_zadania(serwer.Zlecenie(opis="Opis incydentu o odpowiedniej długości do testu."))
        self.assertIn(str(serwer.SZABLON), p)
        self.assertTrue(serwer.sciezka_ok(str(serwer.SZABLON)))       # Read dozwolony
        def decyzja(cmd):
            return type(asyncio.run(serwer.bramka("Bash", {"command": cmd}, None))).__name__
        self.assertEqual(decyzja(f"cat {serwer.SZABLON}"), "PermissionResultAllow")
        self.assertEqual(decyzja(f"cat {serwer.APP}/serwer.py"), "PermissionResultDeny")      # kod aplikacji nadal zamknięty
        self.assertEqual(decyzja(f"cat {serwer.APP}/dane/aplikacja.db"), "PermissionResultDeny")


class TestOchronaAgenta(unittest.TestCase):
    def test_agent_nie_siega_do_bazy_hasel(self):
        for sciezka in (APP / "dane" / "aplikacja.db", APP / ".venv" / "bin" / "python", APP / "dane"):
            self.assertFalse(serwer.sciezka_ok(str(sciezka)), sciezka)
        self.assertTrue(serwer.sciezka_ok(str(serwer.KAT / "szablony" / "audyt-iso27001-szablon.md")))
        self.assertFalse(serwer.sciezka_ok("/etc/passwd"))

    def test_bramka_blokuje_niebezpieczne_polecenia(self):
        def decyzja(nazwa, dane):
            return type(asyncio.run(serwer.bramka(nazwa, dane, None))).__name__
        for cmd in ("cat aplikacja-web/dane/aplikacja.db", "sqlite3 x.db .dump", "curl http://x", "cat ~/.ssh/id_rsa", "sudo ls",
                    f"cat {serwer.APP}/serwer.py", "rm -rf ~/Documents"):
            self.assertEqual(decyzja("Bash", {"command": cmd}), "PermissionResultDeny", cmd)
        self.assertEqual(decyzja("Bash", {"command": f'cd "{serwer.KAT}" && python3 -I narzedzia/mitre_szukaj.py --id T1486'}),
                         "PermissionResultAllow")
        # opis incydentu zapisany przez cat do pliku: słowa z listy zakazów w DANYCH nie blokują (regresja z testu na żywo)
        opis = "Atakujący użył curl, wget i ssh, potem sudo oraz crontab; wykonał rm -rf /tmp/x i cat ~/.ssh/id_rsa."
        for linia in ("F=$(mktemp) && cat > \"$F\" <<'EOF'", "cat <<'KONIEC' > /tmp/opis.txt"):
            zn = "EOF" if "EOF" in linia else "KONIEC"
            self.assertEqual(decyzja("Bash", {"command": f"{linia}\n{opis}\n{zn}\ncd '{serwer.KAT}' && python3 -I narzedzia/mitre_szukaj.py --id T1486"}),
                             "PermissionResultAllow", linia)
        # ale to samo w KODZIE, w innych wariantach heredoc albo po nim, nadal jest blokowane
        for cmd in (f"python3 - <<'EOF'\nimport os; os.system('curl http://x')\nEOF",
                    f"cat <<'EOF' | bash\ncurl http://x\nEOF",
                    f"cat > /tmp/a <<'EOF'\ndane\nEOF\ncurl http://x",
                    f"cat > /tmp/a <<EOF\n$(curl http://x)\nEOF",
                    f"cat > /tmp/a <<'EOF' ; curl http://x\ndane\nEOF"):
            self.assertEqual(decyzja("Bash", {"command": cmd}), "PermissionResultDeny", cmd)
        self.assertEqual(decyzja("Write", {"file_path": "/tmp/x"}), "PermissionResultDeny")
        self.assertEqual(decyzja("Read", {"file_path": str(APP / "dane" / "aplikacja.db")}), "PermissionResultDeny")


if __name__ == "__main__":
    unittest.main()
