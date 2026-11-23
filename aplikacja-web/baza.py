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
from contextlib import contextmanager
from pathlib import Path

SCIEZKA = Path(os.environ.get("MITRE_BAZA") or Path(__file__).resolve().parent / "dane" / "aplikacja.db")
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
CREATE TABLE IF NOT EXISTS dziennik (
    id INTEGER PRIMARY KEY,
    czas REAL NOT NULL,
    admin_id INTEGER REFERENCES administratorzy(id) ON DELETE SET NULL,
    login TEXT,
    zdarzenie TEXT NOT NULL,
    szczegoly TEXT
);
"""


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
        token = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sesje(token_hash, admin_id, utworzono, ostatnia_aktywnosc) VALUES (?,?,?,?)",
                  (_skrot(token), w["id"], teraz, teraz))
        c.execute("UPDATE administratorzy SET ostatnie_logowanie=? WHERE id=?", (teraz, w["id"]))
        dziennik(c, w["id"], "logowanie_udane", f"ip={ip}")
        return token, dict(w)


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
