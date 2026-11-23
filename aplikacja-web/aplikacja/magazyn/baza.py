"""Baza administratorów (SQLite), hasła (scrypt), sesje i dziennik zdarzeń aplikacji webowej agenta mitre.

Konta zakłada WYŁĄCZNIE twórca z poziomu powłoki (admin.py); aplikacja webowa nie ma rejestracji ani zarządzania kontami.
Tylko biblioteka standardowa.
"""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
import json
from contextlib import contextmanager
from pathlib import Path

SCIEZKA = Path(os.environ.get("MITRE_BAZA") or Path(__file__).resolve().parents[2] / "dane" / "aplikacja.db")
BEZCZYNNOSC = 2 * 3600       # sesja wygasa po 2 h bez aktywności
MAKS_SESJA = 12 * 3600       # i najpóźniej po 12 h od zalogowania
MAKS_NIEUDANYCH = 5          # tyle nieudanych prób w oknie blokuje logowanie
OKNO_BLOKADY = 15 * 60
MIN_HASLO = 12
RE_LOGIN = re.compile(r"[a-z0-9._-]{3,32}")
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1


class BladAplikacji(Exception):
    """Błąd z komunikatem bezpiecznym do pokazania użytkownikowi."""


class Zablokowane(BladAplikacji):
    pass


class BrakUprawnien(BladAplikacji):
    pass


class NieIstnieje(BladAplikacji):
    pass


class Wymagane2FA(BladAplikacji):
    """Hasło poprawne, ale konto ma włączone logowanie dwuskładnikowe: dalej potrzebny kod (token tymczasowy ważny 5 minut)."""
    def __init__(self, token):
        super().__init__("Wymagany kod z aplikacji uwierzytelniającej.")
        self.token = token


SCHEMAT = """
CREATE TABLE IF NOT EXISTS administratorzy (
    id INTEGER PRIMARY KEY,
    login TEXT NOT NULL UNIQUE,
    haslo_hash TEXT NOT NULL,
    aktywny INTEGER NOT NULL DEFAULT 1,
    utworzono REAL NOT NULL,
    ostatnie_logowanie REAL
);
CREATE TABLE IF NOT EXISTS sesje (
    token_hash TEXT PRIMARY KEY,
    admin_id INTEGER NOT NULL REFERENCES administratorzy(id) ON DELETE CASCADE,
    utworzono REAL NOT NULL,
    ostatnia_aktywnosc REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS proby_logowania (
    id INTEGER PRIMARY KEY,
    login TEXT NOT NULL,
    ip TEXT NOT NULL,
    czas REAL NOT NULL,
    udane INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proby ON proby_logowania(login, czas);
CREATE TABLE IF NOT EXISTS przypadki (
    id INTEGER PRIMARY KEY,
    autor_id INTEGER REFERENCES administratorzy(id) ON DELETE SET NULL,
    autor_login TEXT NOT NULL,
    tytul TEXT NOT NULL,
    opis TEXT NOT NULL,
    techniki TEXT NOT NULL,
    pdf BLOB,
    utworzono REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ustawienia (
    admin_id INTEGER NOT NULL REFERENCES administratorzy(id) ON DELETE CASCADE,
    klucz TEXT NOT NULL,
    wartosc TEXT NOT NULL,
    PRIMARY KEY (admin_id, klucz)
);
CREATE TABLE IF NOT EXISTS audyty (
    id TEXT PRIMARY KEY,
    admin_id INTEGER REFERENCES administratorzy(id) ON DELETE SET NULL,
    admin_login TEXT NOT NULL,
    utworzono REAL NOT NULL,
    rozpoczeto REAL,
    zakonczono REAL,
    stan TEXT NOT NULL,
    koszt REAL,
    tury INTEGER,
    pliki TEXT NOT NULL DEFAULT '[]',
    opis TEXT,
    opcje TEXT NOT NULL DEFAULT '{}',
    biblioteka TEXT NOT NULL DEFAULT '[]',
    plik_zrodlowy TEXT,
    wynik TEXT,
    blad TEXT,
    zdarzenia TEXT
);
CREATE INDEX IF NOT EXISTS idx_audyty_admin ON audyty(admin_id, utworzono);
CREATE TABLE IF NOT EXISTS logowania_2fa (
    token_hash TEXT PRIMARY KEY,
    admin_id INTEGER NOT NULL REFERENCES administratorzy(id) ON DELETE CASCADE,
    utworzono REAL NOT NULL,
    proby INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS dziennik (
    id INTEGER PRIMARY KEY,
    czas REAL NOT NULL,
    admin_id INTEGER REFERENCES administratorzy(id) ON DELETE SET NULL,
    login TEXT,
    zdarzenie TEXT NOT NULL,
    szczegoly TEXT
);
"""


KOLUMNY_ADMINA = {"totp_sekret": "TEXT", "totp_wlaczone": "INTEGER NOT NULL DEFAULT 0", "totp_ostatni": "INTEGER NOT NULL DEFAULT 0",
                  "kody_zapasowe": "TEXT NOT NULL DEFAULT '[]'"}


def _migruj(c):
    """Dodaje kolumny, których nie ma w bazie utworzonej przez starszą wersję aplikacji (dane zostają)."""
    istniejace = {r["name"] for r in c.execute("PRAGMA table_info(administratorzy)")}
    for kolumna, typ in KOLUMNY_ADMINA.items():
        if kolumna not in istniejace:
            c.execute(f"ALTER TABLE administratorzy ADD COLUMN {kolumna} {typ}")


@contextmanager
def polacz():
    nowa = not SCIEZKA.exists()
    SCIEZKA.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(SCIEZKA.parent, 0o700)
    except OSError:
        pass
    c = sqlite3.connect(SCIEZKA, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.executescript(SCHEMAT)
    _migruj(c)
    if nowa:
        try:
            os.chmod(SCIEZKA, 0o600)
        except OSError:
            pass
    try:
        yield c
        c.commit()
    finally:
        c.close()


# --- hasła -------------------------------------------------------------------------------------------------------------
def haszuj(haslo):
    sol = secrets.token_bytes(16)
    h = hashlib.scrypt(haslo.encode(), salt=sol, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${sol.hex()}${h.hex()}"


def sprawdz_haslo(haslo, zapis):
    try:
        alg, n, r, p, sol, h = zapis.split("$")
        if alg != "scrypt":
            return False
        obl = hashlib.scrypt(haslo.encode(), salt=bytes.fromhex(sol), n=int(n), r=int(r), p=int(p),
                             maxmem=64 * 1024 * 1024, dklen=len(bytes.fromhex(h)))
        return hmac.compare_digest(obl, bytes.fromhex(h))
    except (ValueError, TypeError):
        return False


FALSZYWY_HASH = None


def _falszywy():
    global FALSZYWY_HASH
    if FALSZYWY_HASH is None:
        FALSZYWY_HASH = haszuj(secrets.token_hex(8))
    return FALSZYWY_HASH


def sprawdz_polityke(haslo):
    if len(haslo) < MIN_HASLO:
        raise BladAplikacji(f"Hasło musi mieć co najmniej {MIN_HASLO} znaków.")
    if len(haslo) > 256:
        raise BladAplikacji("Hasło jest za długie (max 256 znaków).")
    if haslo.lower() == haslo or haslo.upper() == haslo or not any(ch.isdigit() for ch in haslo):
        raise BladAplikacji("Hasło musi zawierać małą i wielką literę oraz cyfrę.")


def _login(login):
    login = (login or "").strip().lower()
    if not RE_LOGIN.fullmatch(login):
        raise BladAplikacji("Login: 3–32 znaków: małe litery, cyfry, kropka, myślnik, podkreślenie.")
    return login


# --- zarządzanie kontami (tylko z admin.py) --------------------------------------------------------------------------
def dodaj_admina(login, haslo):
    login = _login(login)
    sprawdz_polityke(haslo)
    with polacz() as c:
        if c.execute("SELECT 1 FROM administratorzy WHERE login=?", (login,)).fetchone():
            raise BladAplikacji(f"Administrator „{login}” już istnieje.")
        c.execute("INSERT INTO administratorzy(login, haslo_hash, utworzono) VALUES (?,?,?)", (login, haszuj(haslo), time.time()))
        dziennik(c, None, "konto_utworzone", login)


def ustaw_haslo(login, haslo):
    login = _login(login)
    sprawdz_polityke(haslo)
    with polacz() as c:
        w = c.execute("SELECT id FROM administratorzy WHERE login=?", (login,)).fetchone()
        if not w:
            raise BladAplikacji(f"Nie ma administratora „{login}”.")
        c.execute("UPDATE administratorzy SET haslo_hash=? WHERE id=?", (haszuj(haslo), w["id"]))
        c.execute("DELETE FROM sesje WHERE admin_id=?", (w["id"],))   # zmiana hasła wylogowuje wszędzie
        dziennik(c, w["id"], "haslo_zmienione", login)


def ustaw_aktywny(login, aktywny):
    login = _login(login)
    with polacz() as c:
        w = c.execute("SELECT id FROM administratorzy WHERE login=?", (login,)).fetchone()
        if not w:
            raise BladAplikacji(f"Nie ma administratora „{login}”.")
        c.execute("UPDATE administratorzy SET aktywny=? WHERE id=?", (1 if aktywny else 0, w["id"]))
        if not aktywny:
            c.execute("DELETE FROM sesje WHERE admin_id=?", (w["id"],))
        dziennik(c, w["id"], "konto_wlaczone" if aktywny else "konto_wylaczone", login)


def usun_admina(login):
    login = _login(login)
    with polacz() as c:
        w = c.execute("SELECT id FROM administratorzy WHERE login=?", (login,)).fetchone()
        if not w:
            raise BladAplikacji(f"Nie ma administratora „{login}”.")
        dziennik(c, w["id"], "konto_usuniete", login)
        c.execute("DELETE FROM administratorzy WHERE id=?", (w["id"],))


def lista_adminow():
    with polacz() as c:
        return [dict(r) for r in c.execute("SELECT login, aktywny, utworzono, ostatnie_logowanie FROM administratorzy ORDER BY login")]


def liczba_adminow():
    with polacz() as c:
        return c.execute("SELECT COUNT(*) FROM administratorzy WHERE aktywny=1").fetchone()[0]


def odblokuj(login):
    login = _login(login)
    with polacz() as c:
        c.execute("DELETE FROM proby_logowania WHERE login=?", (login,))
        dziennik(c, None, "odblokowano_logowanie", login)


# --- logowanie i sesje -------------------------------------------------------------------------------------------------
def dziennik(c, admin_id, zdarzenie, szczegoly=None, login=None):
    if login is None and admin_id is not None:
        w = c.execute("SELECT login FROM administratorzy WHERE id=?", (admin_id,)).fetchone()
        login = w["login"] if w else None
    c.execute("INSERT INTO dziennik(czas, admin_id, login, zdarzenie, szczegoly) VALUES (?,?,?,?,?)",
              (time.time(), admin_id, login, zdarzenie, (szczegoly or "")[:500]))


def zapisz_zdarzenie(admin, zdarzenie, szczegoly=None):
    with polacz() as c:
        dziennik(c, admin["id"], zdarzenie, szczegoly, login=admin["login"])


def zaloguj(login, haslo, ip):
    """Zwraca (token sesji, wiersz administratora). Błąd: Zablokowane (za dużo prób) albo BladAplikacji (ogólny komunikat)."""
    login_n = (login or "").strip().lower()[:64]
    teraz = time.time()
    with polacz() as c:
        c.execute("DELETE FROM proby_logowania WHERE czas < ?", (teraz - 24 * 3600,))
        nieudane = c.execute("SELECT COUNT(*), MIN(czas) FROM proby_logowania WHERE login=? AND udane=0 AND czas>?",
                             (login_n, teraz - OKNO_BLOKADY)).fetchone()
        if nieudane[0] >= MAKS_NIEUDANYCH:
            minuty = max(1, int((nieudane[1] + OKNO_BLOKADY - teraz) / 60) + 1)
            raise Zablokowane(f"Zbyt wiele nieudanych prób. Spróbuj ponownie za {minuty} min.")
        w = c.execute("SELECT * FROM administratorzy WHERE login=?", (login_n,)).fetchone()
        zgodne = sprawdz_haslo(haslo or "", w["haslo_hash"] if w else _falszywy())   # stały czas także dla nieistniejącego loginu
        if not (w and w["aktywny"] and zgodne):
            c.execute("INSERT INTO proby_logowania(login, ip, czas, udane) VALUES (?,?,?,0)", (login_n, ip, teraz))
            dziennik(c, w["id"] if w else None, "logowanie_nieudane", f"ip={ip}", login=login_n)
            c.commit()   # wyjątek poniżej wycofałby zapis próby, a bez niego blokada nigdy by nie zadziałała
            raise BladAplikacji("Nieprawidłowy login lub hasło.")
        c.execute("DELETE FROM proby_logowania WHERE login=?", (login_n,))
        if w["totp_wlaczone"]:
            tymczasowy = secrets.token_urlsafe(24)
            c.execute("INSERT INTO logowania_2fa(token_hash, admin_id, utworzono, proby) VALUES (?,?,?,0)", (_skrot(tymczasowy), w["id"], teraz))
            dziennik(c, w["id"], "logowanie_haslo_ok_czeka_2fa", f"ip={ip}")
            c.commit()   # wyjątek poniżej wycofałby zapis tokenu tymczasowego
            raise Wymagane2FA(tymczasowy)
        return _nowa_sesja(c, w, ip), dict(w)


def _nowa_sesja(c, w, ip):
    token = secrets.token_urlsafe(32)
    teraz = time.time()
    c.execute("INSERT INTO sesje(token_hash, admin_id, utworzono, ostatnia_aktywnosc) VALUES (?,?,?,?)", (_skrot(token), w["id"], teraz, teraz))
    c.execute("UPDATE administratorzy SET ostatnie_logowanie=? WHERE id=?", (teraz, w["id"]))
    dziennik(c, w["id"], "logowanie_udane", f"ip={ip}")
    return token


def _skrot(token):
    return hashlib.sha256(token.encode()).hexdigest()


def admin_z_sesji(token):
    """Administrator dla ważnej sesji (odświeża ostatnią aktywność) albo None."""
    if not token:
        return None
    teraz = time.time()
    with polacz() as c:
        s = c.execute("SELECT s.*, a.login, a.aktywny FROM sesje s JOIN administratorzy a ON a.id=s.admin_id WHERE s.token_hash=?",
                      (_skrot(token),)).fetchone()
        if not s:
            return None
        if (not s["aktywny"] or teraz - s["ostatnia_aktywnosc"] > BEZCZYNNOSC or teraz - s["utworzono"] > MAKS_SESJA):
            c.execute("DELETE FROM sesje WHERE token_hash=?", (s["token_hash"],))
            return None
        c.execute("UPDATE sesje SET ostatnia_aktywnosc=? WHERE token_hash=?", (teraz, s["token_hash"]))
        return {"id": s["admin_id"], "login": s["login"]}


def wyloguj(token):
    if not token:
        return
    with polacz() as c:
        s = c.execute("SELECT admin_id FROM sesje WHERE token_hash=?", (_skrot(token),)).fetchone()
        c.execute("DELETE FROM sesje WHERE token_hash=?", (_skrot(token),))
        if s:
            dziennik(c, s["admin_id"], "wylogowanie")


def ostatnie_zdarzenia(n=50):
    with polacz() as c:
        return [dict(r) for r in c.execute("SELECT czas, login, zdarzenie, szczegoly FROM dziennik ORDER BY id DESC LIMIT ?", (n,))]


# --- logowanie dwuskładnikowe (TOTP) --------------------------------------------------------------------------------------
from aplikacja.magazyn import totp  # noqa: E402


def _zablokowane(c, klucz, teraz):
    n = c.execute("SELECT COUNT(*), MIN(czas) FROM proby_logowania WHERE login=? AND udane=0 AND czas>?", (klucz, teraz - OKNO_BLOKADY)).fetchone()
    if n[0] >= MAKS_NIEUDANYCH:
        raise Zablokowane(f"Zbyt wiele nieudanych prób. Spróbuj ponownie za {max(1, int((n[1] + OKNO_BLOKADY - teraz) / 60) + 1)} min.")


def _zapisz_nieudana(c, klucz, ip, teraz):
    c.execute("INSERT INTO proby_logowania(login, ip, czas, udane) VALUES (?,?,?,0)", (klucz, ip, teraz))


def _sprawdz_kod_2fa(c, w, kod):
    """TOTP (zapisuje numer kroku, żeby ten sam kod nie zadziałał drugi raz) albo jednorazowy kod zapasowy (zużywany)."""
    kod = (kod or "").strip()
    krok = totp.weryfikuj(w["totp_sekret"] or "", kod, w["totp_ostatni"] or 0)
    if krok is not None:
        c.execute("UPDATE administratorzy SET totp_ostatni=? WHERE id=?", (krok, w["id"]))
        return True
    if totp.wyglada_na_kod_zapasowy(kod):
        lista = json.loads(w["kody_zapasowe"] or "[]")
        skrot = totp.skrot_kodu(kod)
        if skrot in lista:
            lista.remove(skrot)
            c.execute("UPDATE administratorzy SET kody_zapasowe=? WHERE id=?", (json.dumps(lista), w["id"]))
            return True
    return False


def zakoncz_logowanie_2fa(tymczasowy, kod, ip):
    """Drugi krok logowania. -> (token sesji, administrator). Błędy: BladAplikacji (zły/wygasły kod), Zablokowane."""
    teraz = time.time()
    with polacz() as c:
        p = c.execute("SELECT * FROM logowania_2fa WHERE token_hash=?", (_skrot(tymczasowy or ""),)).fetchone()
        if not p or teraz - p["utworzono"] > 300 or p["proby"] >= 5:
            if p:
                c.execute("DELETE FROM logowania_2fa WHERE token_hash=?", (p["token_hash"],))
            raise BladAplikacji("Kod wygasł albo wyczerpano próby. Zaloguj się ponownie.")
        w = c.execute("SELECT * FROM administratorzy WHERE id=?", (p["admin_id"],)).fetchone()
        klucz = f"{w['login']}#2fa"
        _zablokowane(c, klucz, teraz)
        if not (w["aktywny"] and _sprawdz_kod_2fa(c, w, kod)):
            c.execute("UPDATE logowania_2fa SET proby=proby+1 WHERE token_hash=?", (p["token_hash"],))
            _zapisz_nieudana(c, klucz, ip, teraz)
            dziennik(c, w["id"], "logowanie_2fa_nieudane", f"ip={ip}", login=w["login"])
            c.commit()
            raise BladAplikacji("Nieprawidłowy kod.")
        c.execute("DELETE FROM logowania_2fa WHERE admin_id=?", (w["id"],))
        c.execute("DELETE FROM proby_logowania WHERE login=?", (klucz,))
        return _nowa_sesja(c, w, ip), dict(w)


def totp_status(admin_id):
    with polacz() as c:
        w = c.execute("SELECT totp_wlaczone, kody_zapasowe FROM administratorzy WHERE id=?", (admin_id,)).fetchone()
    return {"wlaczone": bool(w["totp_wlaczone"]), "kodow_zapasowych": len(json.loads(w["kody_zapasowe"] or "[]"))} if w else {"wlaczone": False, "kodow_zapasowych": 0}


def totp_start(admin):
    """Generuje nowy sekret (jeszcze nie włączony). -> (sekret, uri)."""
    with polacz() as c:
        w = c.execute("SELECT totp_wlaczone FROM administratorzy WHERE id=?", (admin["id"],)).fetchone()
        if w["totp_wlaczone"]:
            raise BladAplikacji("Logowanie dwuskładnikowe jest już włączone.")
        sekret = totp.nowy_sekret()
        c.execute("UPDATE administratorzy SET totp_sekret=? WHERE id=?", (sekret, admin["id"]))
    return sekret, totp.uri(admin["login"], sekret)


def totp_wlacz(admin, kod):
    """Potwierdza kodem z aplikacji i włącza 2FA. -> lista kodów zapasowych (jawnie tylko tutaj, w bazie są skróty)."""
    with polacz() as c:
        w = c.execute("SELECT * FROM administratorzy WHERE id=?", (admin["id"],)).fetchone()
        if w["totp_wlaczone"] or not w["totp_sekret"]:
            raise BladAplikacji("Najpierw rozpocznij konfigurację (wygeneruj sekret).")
        teraz = time.time()
        klucz = f"{w['login']}#2fa"
        _zablokowane(c, klucz, teraz)
        krok = totp.weryfikuj(w["totp_sekret"], kod, 0)
        if krok is None:
            _zapisz_nieudana(c, klucz, "-", teraz)
            c.commit()
            raise BladAplikacji("Nieprawidłowy kod. Sprawdź godzinę w telefonie i spróbuj ponownie.")
        kody = totp.nowe_kody_zapasowe()
        c.execute("UPDATE administratorzy SET totp_wlaczone=1, totp_ostatni=?, kody_zapasowe=? WHERE id=?",
                  (krok, json.dumps([totp.skrot_kodu(k) for k in kody]), w["id"]))
        dziennik(c, w["id"], "2fa_wlaczone", None, login=w["login"])
        return kody


def totp_wylacz(admin, haslo, kod):
    """Wyłączenie 2FA wymaga hasła ORAZ kodu (z aplikacji albo zapasowego)."""
    with polacz() as c:
        w = c.execute("SELECT * FROM administratorzy WHERE id=?", (admin["id"],)).fetchone()
        if not w["totp_wlaczone"]:
            raise BladAplikacji("Logowanie dwuskładnikowe nie jest włączone.")
        teraz = time.time()
        klucz = f"{w['login']}#2fa"
        _zablokowane(c, klucz, teraz)
        if not (sprawdz_haslo(haslo or "", w["haslo_hash"]) and _sprawdz_kod_2fa(c, w, kod)):
            _zapisz_nieudana(c, klucz, "-", teraz)
            c.commit()
            raise BladAplikacji("Nieprawidłowe hasło lub kod.")
        c.execute("UPDATE administratorzy SET totp_wlaczone=0, totp_sekret=NULL, totp_ostatni=0, kody_zapasowe='[]' WHERE id=?", (w["id"],))
        dziennik(c, w["id"], "2fa_wylaczone", None, login=w["login"])


def totp_wylacz_cli(login):
    login = _login(login)
    with polacz() as c:
        w = c.execute("SELECT id FROM administratorzy WHERE login=?", (login,)).fetchone()
        if not w:
            raise BladAplikacji(f"Nie ma administratora „{login}”.")
        c.execute("UPDATE administratorzy SET totp_wlaczone=0, totp_sekret=NULL, totp_ostatni=0, kody_zapasowe='[]' WHERE id=?", (w["id"],))
        c.execute("DELETE FROM logowania_2fa WHERE admin_id=?", (w["id"],))
        dziennik(c, w["id"], "2fa_wylaczone_przez_tworce", None, login=login)


# --- konto: hasło, sesje, aktywność --------------------------------------------------------------------------------------
def zmien_haslo(admin, stare, nowe, token_biezacy):
    """Zmiana własnego hasła. Sprawdza stare (z blokadą po błędach), zamyka WSZYSTKIE INNE sesje, bieżąca zostaje."""
    sprawdz_polityke(nowe)
    teraz = time.time()
    with polacz() as c:
        w = c.execute("SELECT * FROM administratorzy WHERE id=?", (admin["id"],)).fetchone()
        klucz = f"{w['login']}#haslo"
        _zablokowane(c, klucz, teraz)
        if not sprawdz_haslo(stare or "", w["haslo_hash"]):
            _zapisz_nieudana(c, klucz, "-", teraz)
            c.commit()
            raise BladAplikacji("Obecne hasło jest nieprawidłowe.")
        if nowe == stare:
            raise BladAplikacji("Nowe hasło musi różnić się od obecnego.")
        c.execute("UPDATE administratorzy SET haslo_hash=? WHERE id=?", (haszuj(nowe), w["id"]))
        c.execute("DELETE FROM sesje WHERE admin_id=? AND token_hash!=?", (w["id"], _skrot(token_biezacy or "")))
        c.execute("DELETE FROM proby_logowania WHERE login=?", (klucz,))
        dziennik(c, w["id"], "haslo_zmienione_przez_uzytkownika", None, login=w["login"])


def lista_sesji(admin_id, token_biezacy):
    biezacy = _skrot(token_biezacy or "")
    with polacz() as c:
        return [{"id": r["token_hash"][:16], "utworzono": r["utworzono"], "aktywnosc": r["ostatnia_aktywnosc"], "biezaca": r["token_hash"] == biezacy}
                for r in c.execute("SELECT token_hash, utworzono, ostatnia_aktywnosc FROM sesje WHERE admin_id=? ORDER BY ostatnia_aktywnosc DESC", (admin_id,))]


def usun_sesje(admin, sid):
    if not re.fullmatch(r"[0-9a-f]{16}", sid or ""):
        raise NieIstnieje("Nie ma takiej sesji.")
    with polacz() as c:
        n = c.execute("DELETE FROM sesje WHERE admin_id=? AND substr(token_hash,1,16)=?", (admin["id"], sid)).rowcount
        if not n:
            raise NieIstnieje("Nie ma takiej sesji.")
        dziennik(c, admin["id"], "sesja_zamknieta", sid, login=admin["login"])


def usun_inne_sesje(admin, token_biezacy):
    with polacz() as c:
        n = c.execute("DELETE FROM sesje WHERE admin_id=? AND token_hash!=?", (admin["id"], _skrot(token_biezacy or ""))).rowcount
        dziennik(c, admin["id"], "wylogowano_inne_sesje", f"liczba={n}", login=admin["login"])
        return n


def aktywnosc_uzytkownika(admin_id, n=100):
    with polacz() as c:
        return [{"czas": r["czas"], "zdarzenie": r["zdarzenie"], "szczegoly": r["szczegoly"] or ""}
                for r in c.execute("SELECT czas, zdarzenie, szczegoly FROM dziennik WHERE admin_id=? ORDER BY id DESC LIMIT ?", (admin_id, n))]


# --- kopie zapasowe bazy ------------------------------------------------------------------------------------------------
def kopia(zachowaj=10):
    """Spójna kopia bazy (sqlite backup API, działa też przy pracującym serwerze) w dane/kopie/. -> ścieżka. Zostaje `zachowaj` najnowszych."""
    katalog = SCIEZKA.parent / "kopie"
    katalog.mkdir(parents=True, exist_ok=True)
    os.chmod(katalog, 0o700)
    znacznik = time.strftime('%Y%m%d-%H%M%S')
    cel, n = katalog / f"aplikacja-{znacznik}.db", 1
    while cel.exists():            # dwie kopie w tej samej sekundzie nie mogą się nadpisać (np. kopia bezpieczeństwa przy przywracaniu)
        n += 1
        cel = katalog / f"aplikacja-{znacznik}-{n}.db"
    with polacz():   # upewnia się, że baza i schemat istnieją
        pass
    zr = sqlite3.connect(SCIEZKA)
    try:
        dst = sqlite3.connect(cel)
        try:
            zr.backup(dst)
        finally:
            dst.close()
    finally:
        zr.close()
    os.chmod(cel, 0o600)
    for stara in sorted(katalog.glob("aplikacja-*.db"), key=lambda p: (p.stat().st_mtime, p.name))[:-zachowaj]:
        stara.unlink()
    return cel


def przywroc(plik, port=None):
    """Przywraca bazę z kopii (po sprawdzeniu, że to baza SQLite z tabelą administratorów). Najpierw zapisuje kopię bezpieczeństwa bieżącej."""
    import shutil
    import socket
    from pathlib import Path
    plik = Path(plik)
    if port:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                raise BladAplikacji(f"Serwer działa na porcie {port}. Zatrzymaj go przed przywracaniem bazy.")
    try:
        t = sqlite3.connect(f"file:{plik}?mode=ro", uri=True)
        try:
            t.execute("SELECT COUNT(*) FROM administratorzy").fetchone()
        finally:
            t.close()
    except sqlite3.Error:
        raise BladAplikacji("To nie jest poprawna kopia bazy aplikacji.")
    bezpieczenstwa = kopia(zachowaj=20) if SCIEZKA.exists() else None
    shutil.copy2(plik, SCIEZKA)
    os.chmod(SCIEZKA, 0o600)
    return bezpieczenstwa
