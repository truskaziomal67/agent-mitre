"""Hasła jednorazowe TOTP (RFC 6238, SHA-1, 6 cyfr, krok 30 s) i kody zapasowe. Tylko biblioteka standardowa.

Zgodne z aplikacjami uwierzytelniającymi (Google Authenticator, Authy, Aegis, 1Password, KeePassXC itd.).
"""
import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from urllib.parse import quote

KROK = 30


def nowy_sekret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(sekret, licznik, cyfry=6):
    klucz = base64.b32decode(sekret + "=" * (-len(sekret) % 8), casefold=True)
    h = hmac.new(klucz, struct.pack(">Q", licznik), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** cyfry:0{cyfry}d}"


def kod(sekret, t=None):
    return _hotp(sekret, int((time.time() if t is None else t) // KROK))


def weryfikuj(sekret, wpisany, ostatni_krok=0, t=None, okno=1):
    """Numer kroku czasowego, w którym kod jest poprawny (±okno kroków), albo None. Kod z kroku <= ostatni_krok jest odrzucany (ochrona przed ponownym użyciem)."""
    wpisany = re.sub(r"\s", "", wpisany or "")
    if not re.fullmatch(r"\d{6}", wpisany):
        return None
    teraz = int((time.time() if t is None else t) // KROK)
    for przesuniecie in range(-okno, okno + 1):
        krok = teraz + przesuniecie
        if krok > ostatni_krok and hmac.compare_digest(_hotp(sekret, krok), wpisany):
            return krok
    return None


def uri(login, sekret, wydawca="Agent mitre"):
    return (f"otpauth://totp/{quote(wydawca)}:{quote(login)}?secret={sekret}&issuer={quote(wydawca)}&algorithm=SHA1&digits=6&period={KROK}")


def grupuj(sekret, po=4):
    return " ".join(sekret[i:i + po] for i in range(0, len(sekret), po))


# --- kody zapasowe (na wypadek utraty telefonu): pokazywane raz, w bazie tylko skróty ---------------------------------------------
def nowe_kody_zapasowe(n=10):
    return [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(n)]


def skrot_kodu(kod_zapasowy):
    return hashlib.sha256(re.sub(r"[\s-]", "", kod_zapasowy).lower().encode()).hexdigest()


def wyglada_na_kod_zapasowy(tekst):
    return bool(re.fullmatch(r"[0-9a-fA-F]{4}[\s-]?[0-9a-fA-F]{4}", (tekst or "").strip()))   # z myślnikiem, spacją albo bez separatora
