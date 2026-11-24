"""Maskowanie danych wrażliwych w alertach i opisie: spójne znaczniki [IP-n], [HOST-n], [UŻYTKOWNIK-n], [EMAIL-n], [DANE-n].

Ta sama wartość dostaje ten sam znacznik w całym tekście (obiekt Maskowanie trzyma mapę). Wzorce e-maila, PESEL, NIP, karty, IBAN
i telefonu pochodzą z biblioteki przypadków (przypadki.WZORCE_PII). Adresy IPv4 mają własny wzorzec: wersja z biblioteki celowo
przepuszcza adresy dokumentacyjne (RFC 5737), a tu maskujemy wszystkie. Loginy: pola srcuser/dstuser oraz typowe wzorce w logach
(sshd, sudo, PAM, katalogi domowe). Konta systemowe (root itp.) zostają jawne, bo to istotna informacja dla audytu, a nie dana osobowa.
Nazw firm, domen w adresach URL i nazw spoza pól alertu maszyna nie rozpozna.
"""
import ipaddress
import re

from aplikacja.magazyn import przypadki

_PII = {typ: (wzor, ok) for typ, wzor, ok in przypadki.WZORCE_PII}
WZOR_EMAIL = _PII["adres e-mail"][0]
# kolejność ma znaczenie: IBAN przed kartą (cyfry konta mogłyby przejść test Luhna), telefon na końcu
INNE = [_PII[t] for t in ("numer konta (IBAN PL)", "numer karty", "PESEL", "NIP", "numer telefonu")]
WZOR_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
WZOR_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})(?:%[\w.]+)?(?!\.?[\w:])")
_LOGIN = r"([A-Za-z0-9_][\w.$@-]{0,63})"
WZORCE_UZYTKOWNIKA = [re.compile(w, re.I) for w in (
    rf"\b(?:invalid|illegal) user {_LOGIN}",
    rf"\b(?:password|publickey|keyboard-interactive/pam|none) for (?!invalid\b|illegal\b){_LOGIN}",
    rf"\bfor user {_LOGIN}",
    rf"\b(?:r?user|logname|acct|account|login|name)=\"?{_LOGIN}",
    rf"\bsudo:\s+{_LOGIN}\s*:",
    rf"\bsu(?:\[\d+\])?: .*?\bby {_LOGIN}",
    rf"\bcrontab\[\d+\]: \({_LOGIN}\)",
    r"/home/([A-Za-z0-9_][\w.-]{0,63})",
)]
# konta systemowe i typowe zgadywane przez skanery: nie identyfikują osoby, a ich jawność pomaga w analizie (np. „logowanie jako root”)
KONTA_SYSTEMOWE = {"root", "admin", "administrator", "test", "guest", "daemon", "www-data", "nobody", "unknown", "none", "invalid", "illegal",
                   "user", "from", "port", "by", "uid", "for", "sshd", "system"}
KATEGORIE = {"IP": "ip", "HOST": "host", "UŻYTKOWNIK": "uzytkownik", "EMAIL": "inne", "DANE": "inne"}


class Maskowanie:
    """Jedna mapa wartość -> znacznik na cały opis. Najpierw poznaj hosty i loginy (pola alertów), potem maskuj teksty."""

    def __init__(self):
        self.mapy = {k: {} for k in KATEGORIE}     # kategoria -> {klucz wartości: znacznik}
        self.uzyte = {k: set() for k in KATEGORIE}  # znaczniki faktycznie wstawione do tekstu (do statystyki)
        self.hosty, self.uzytkownicy = set(), set()

    def znacznik(self, kat, wartosc):
        klucz = wartosc.lower()
        if kat == "IP":
            try:
                klucz = str(ipaddress.ip_address(wartosc.split("%")[0]))
            except ValueError:
                pass
        mapa = self.mapy[kat]
        if klucz not in mapa:
            mapa[klucz] = f"[{kat}-{len(mapa) + 1}]"
        self.uzyte[kat].add(mapa[klucz])
        return mapa[klucz]

    def poznaj_host(self, host):
        if host and len(str(host).strip()) >= 2:
            self.hosty.add(str(host).strip())

    def poznaj_uzytkownika(self, login):
        login = str(login or "").strip().strip("'\"()")
        if len(login) >= 2 and login.lower() not in KONTA_SYSTEMOWE and not login.startswith("["):
            self.uzytkownicy.add(login)

    def poznaj_z_tekstu(self, tekst):
        """Wyszukuje loginy we wzorcach logów (sshd, sudo, PAM, crontab, /home/...)."""
        for wzor in WZORCE_UZYTKOWNIKA:
            for m in wzor.finditer(tekst or ""):
                self.poznaj_uzytkownika(m.group(1).rstrip(".,;:"))

    def poznaj_alert(self, a):
        self.poznaj_host(a.get("host"))
        dane = a.get("dane") or {}
        for pole in ("srcuser", "dstuser"):
            self.poznaj_uzytkownika(dane.get(pole))
        self.poznaj_z_tekstu(a.get("log") or "")
        self.poznaj_z_tekstu(a.get("opis") or "")

    def _ipv6(self, m):
        s = m.group(0)
        try:
            ipaddress.IPv6Address(s.split("%")[0])
        except ValueError:
            return s
        return self.znacznik("IP", s)

    def _ipv4(self, m):
        s = m.group(0)
        return self.znacznik("IP", s) if all(int(o) <= 255 for o in s.split(".")) else s

    def _dane(self, s):
        """Znacznik [DANE-n] z zachowaniem spacji, które wzorzec (np. telefonu) objął na brzegach."""
        rdzen = s.strip(" -")
        return s[:len(s) - len(s.lstrip(" "))] + self.znacznik("DANE", rdzen) + s[len(s.rstrip(" ")):]

    def tekst(self, tekst):
        """Maskuje jeden tekst; znaczniki są spójne z wcześniej zamaskowanymi tekstami tego obiektu."""
        if not tekst:
            return tekst
        s = WZOR_EMAIL.sub(lambda m: self.znacznik("EMAIL", m.group(0)), tekst)
        s = WZOR_IPV6.sub(self._ipv6, s)
        s = WZOR_IPV4.sub(self._ipv4, s)
        for wzor, ok in INNE:
            s = wzor.sub(lambda m: self._dane(m.group(0)) if ok(m.group(0)) else m.group(0), s)
        self.poznaj_z_tekstu(s)
        kategoria = {u.lower(): "UŻYTKOWNIK" for u in self.uzytkownicy}
        kategoria.update({h.lower(): "HOST" for h in self.hosty})
        if kategoria:   # jeden przebieg: znaczniki numerowane w kolejności wystąpienia, najdłuższe wartości najpierw („web01-backup” przed „web01”)
            wzor = "|".join(re.escape(w) for w in sorted(kategoria, key=len, reverse=True))
            s = re.sub(rf"(?<![\w-])(?:{wzor})(?![\w-])", lambda m: self.znacznik(kategoria[m.group(0).lower()], m.group(0)), s, flags=re.I)
        return s

    def statystyka(self, tekst=None):
        """Liczba UNIKALNYCH zamaskowanych wartości w kategoriach {ip, host, uzytkownik, inne}; z `tekst` tylko te, które w nim zostały."""
        wynik = {"ip": 0, "host": 0, "uzytkownik": 0, "inne": 0}
        for kat, nazwa in KATEGORIE.items():
            wynik[nazwa] += len([z for z in self.uzyte[kat] if tekst is None or z in tekst])
        return wynik


def maskuj_alerty(alerty):
    """Kopia listy znormalizowanych alertów z zamaskowanymi polami tekstowymi -> (alerty, statystyka)."""
    m = Maskowanie()
    for a in alerty:
        m.poznaj_alert(a)
    wynik = []
    for a in alerty:
        b = dict(a)
        for pole in ("host", "opis", "log"):
            if b.get(pole):
                b[pole] = m.tekst(b[pole])
        b["dane"] = {k: m.tekst(v) for k, v in (a.get("dane") or {}).items()}
        wynik.append(b)
    return wynik, m.statystyka()


def maskuj_tekst(tekst, hosty=(), uzytkownicy=()):
    """Maskuje pojedynczy tekst -> (tekst, statystyka)."""
    m = Maskowanie()
    for h in hosty:
        m.poznaj_host(h)
    for u in uzytkownicy:
        m.poznaj_uzytkownika(u)
    m.poznaj_z_tekstu(tekst)
    wynik = m.tekst(tekst)
    return wynik, m.statystyka()
