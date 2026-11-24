"""Alerty Wazuha: parsowanie pliku i zapytanie do Wazuh Indexera, wynik w jednym znormalizowanym kształcie (klucze po polsku).

Skąd brać alerty:
- plik: `alerts.json` z menedżera (/var/ossec/logs/alerts/alerts.json, NDJSON: jeden obiekt w linii), eksport JSON (tablica albo jeden
  obiekt) albo zapisana odpowiedź OpenSearch ({"hits": {"hits": [{"_source": {...}}]}});
- Wazuh Indexer (OpenSearch REST, zwykle port 9200): POST {MITRE_WAZUH_URL}/wazuh-alerts-*/_search. Serwerowe API Wazuha (port 55000)
  NIE udostępnia alertów (zarządza agentami, regułami, konfiguracją); alerty trafiają przez Filebeat do indeksów wazuh-alerts-* w Indexerze,
  więc tylko stamtąd da się je odczytać zapytaniem. Wystarczy konto z prawem odczytu tych indeksów (np. rola readall albo własna rola).

Konfiguracja wyłącznie ze zmiennych środowiskowych: MITRE_WAZUH_URL, MITRE_WAZUH_UZYTKOWNIK, MITRE_WAZUH_HASLO,
MITRE_WAZUH_TLS („weryfikuj” domyślnie, „pomin” tylko świadomie dla certyfikatu samopodpisanego). Adres nigdy nie pochodzi z żądania
użytkownika (ochrona przed SSRF), przekierowania i serwery pośredniczące są wyłączone, a poświadczenia nie trafiają do bazy, odpowiedzi
API, komunikatów błędów ani logów.
"""
import base64
import json
import os
import re
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

MAKS_BAJTOW = 5 * 1024 * 1024        # plik z alertami
MAKS_ALERTOW = 5000                  # po parsowaniu pliku (nadmiar ucinany z flagą)
MAKS_ZAPYTANIE = 500                 # alertów z jednego zapytania do Indexera
MAKS_ODPOWIEDZI = 20 * 1024 * 1024   # bajtów odpowiedzi Indexera
TIMEOUT_S = 20
POLA_DANYCH = ("srcip", "dstip", "srcuser", "dstuser", "srcport", "dstport", "protocol", "url", "command", "status")
WZOR_TECHNIKI = re.compile(r"T\d{4}(\.\d{3})?")
INDEKS = "wazuh-alerts-*"


class BladSiem(Exception):
    """Błąd importu z komunikatem po polsku, bezpiecznym do pokazania użytkownikowi; kod to proponowany status HTTP."""
    def __init__(self, komunikat, kod=422):
        super().__init__(komunikat)
        self.komunikat, self.kod = komunikat, kod


# --- normalizacja ------------------------------------------------------------------------------------------------------
def _czas(wartosc):
    """Czas Wazuha („2026-11-21T09:12:33.123+0000”) albo ISO-8601 -> datetime w UTC; None, gdy nie da się odczytać."""
    if not isinstance(wartosc, str) or not 10 <= len(wartosc) <= 40:
        return None
    s = wartosc.strip().replace("Z", "+00:00").replace("z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)       # +0000 -> +00:00
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _lista(x):
    if isinstance(x, list):
        return x
    return [x] if isinstance(x, (str, int, float)) else []


def _techniki(mitre):
    """rule.mitre {id: [...], technique: [...], tactic: [...]} -> [{id, nazwa, taktyka}], pary po indeksie, odporne na różne długości."""
    if not isinstance(mitre, dict):
        return []
    ids, nazwy, taktyki = _lista(mitre.get("id")), _lista(mitre.get("technique")), _lista(mitre.get("tactic"))
    wynik, widziane = [], set()
    for i, t in enumerate(ids[:30]):
        t = str(t).strip().upper()
        if not WZOR_TECHNIKI.fullmatch(t) or t in widziane:
            continue
        widziane.add(t)
        wynik.append({"id": t, "nazwa": str(nazwy[i])[:200] if i < len(nazwy) else "",
                      "taktyka": str(taktyki[i])[:200] if i < len(taktyki) else ""})
    return wynik


def normalizuj(a, n=0):
    """Jeden alert Wazuha (słownik) -> znormalizowany słownik albo None (brak reguły lub czasu)."""
    if not isinstance(a, dict):
        return None
    if isinstance(a.get("_source"), dict):
        a = a["_source"]
    regula = a.get("rule")
    czas = _czas(a.get("timestamp") or a.get("@timestamp"))
    if not isinstance(regula, dict) or czas is None:
        return None
    try:
        waga = max(0, min(15, int(regula.get("level", 0))))
    except (TypeError, ValueError):
        waga = 0
    agent = a.get("agent") if isinstance(a.get("agent"), dict) else {}
    host = agent.get("name")
    dane = a.get("data") if isinstance(a.get("data"), dict) else {}
    return {
        "id": str(a.get("id") or f"bez-id-{n}")[:100],
        "czas": czas.isoformat(timespec="seconds"),
        "host": str(host)[:200] if isinstance(host, (str, int)) and str(host).strip() else None,
        "waga": waga,
        "opis": str(regula.get("description") or "")[:500],
        "grupy": [str(g)[:100] for g in _lista(regula.get("groups"))[:30]],
        "techniki": _techniki(regula.get("mitre")),
        "dane": {k: str(dane[k])[:200] for k in POLA_DANYCH if isinstance(dane.get(k), (str, int, float)) and not isinstance(dane.get(k), bool)},
        "log": str(a.get("full_log") or "")[:300],
    }


def _zbierz(pozycje, pominieto=0, limit=None):
    """Normalizuje, sortuje rosnąco po czasie i ucina do limitu (domyślnie MAKS_ALERTOW) -> {alerty, pominieto, ucieto}."""
    limit = MAKS_ALERTOW if limit is None else limit
    alerty = []
    for i, p in enumerate(pozycje):
        w = normalizuj(p, i + 1)
        if w is None:
            pominieto += 1
        else:
            alerty.append(w)
    alerty.sort(key=lambda x: x["czas"])          # ten sam format UTC, więc porządek tekstowy = chronologiczny
    return {"alerty": alerty[:limit], "pominieto": pominieto, "ucieto": len(alerty) > limit}


# --- plik --------------------------------------------------------------------------------------------------------------
def _pozycje_json(obiekt):
    if isinstance(obiekt, list):
        return obiekt
    if isinstance(obiekt, dict):
        hits = obiekt.get("hits")
        if isinstance(hits, dict) and isinstance(hits.get("hits"), list):
            return hits["hits"]                    # odpowiedź OpenSearch
        return [obiekt]
    return None


def parsuj_plik(dane: bytes):
    """Zawartość pliku (JSON, NDJSON albo odpowiedź OpenSearch) -> {alerty, pominieto, ucieto}. Błąd: BladSiem."""
    if len(dane) > MAKS_BAJTOW:
        raise BladSiem(f"Plik jest za duży (max {MAKS_BAJTOW // (1024 * 1024)} MB).", 413)
    try:
        tekst = dane.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise BladSiem("Plik nie jest tekstem UTF-8 (oczekiwany JSON albo NDJSON z alertami Wazuha).") from None
    tekst = tekst.strip()
    if not tekst:
        raise BladSiem("Plik jest pusty.")
    pozycje, pominieto = None, 0
    try:
        pozycje = _pozycje_json(json.loads(tekst))
    except (ValueError, RecursionError):
        pozycje = None
    if pozycje is None:                            # NDJSON (alerts.json): jeden obiekt w linii, uszkodzone linie pomijamy
        pozycje = []
        for linia in tekst.splitlines():
            linia = linia.strip()
            if not linia:
                continue
            try:
                pozycje.append(json.loads(linia))
            except (ValueError, RecursionError):
                pominieto += 1
    wynik = _zbierz(pozycje, pominieto)
    if not wynik["alerty"]:
        raise BladSiem("Nie znaleziono alertów Wazuha (oczekiwany alerts.json, tablica JSON albo odpowiedź OpenSearch z polami rule i timestamp).")
    return wynik


# --- Wazuh Indexer -----------------------------------------------------------------------------------------------------
def konfiguracja():
    """-> {url, uzytkownik, haslo, weryfikuj_tls} ze zmiennych środowiskowych albo None (brak lub nieprawidłowy adres)."""
    url = os.environ.get("MITRE_WAZUH_URL", "").strip().rstrip("/")
    uzytkownik, haslo = os.environ.get("MITRE_WAZUH_UZYTKOWNIK", ""), os.environ.get("MITRE_WAZUH_HASLO", "")
    try:
        u = urlparse(url)
        ok = u.scheme in ("http", "https") and bool(u.hostname) and not u.username and not u.password and not u.query and not u.fragment
    except ValueError:
        ok = False
    if not ok or not uzytkownik or not haslo:
        return None
    return {"url": url, "uzytkownik": uzytkownik, "haslo": haslo,
            "weryfikuj_tls": os.environ.get("MITRE_WAZUH_TLS", "weryfikuj").strip().lower() != "pomin"}


def stan():
    """Do interfejsu: czy Indexer jest skonfigurowany i sama nazwa hosta (bez poświadczeń, portu i ścieżki)."""
    k = konfiguracja()
    return {"skonfigurowany": bool(k), "host": urlparse(k["url"]).hostname if k else None}


def zapytanie(od: datetime, do: datetime, host=None, min_waga=7, rozmiar=MAKS_ZAPYTANIE, bez_sca=True):
    """Ciało zapytania OpenSearch: alerty z zakresu czasu (timestamp lub @timestamp), waga >= min_waga, opcjonalnie agent.name.
    bez_sca: pomija grupę `sca` (skany zgodności CIS: nowy agent wysyła ich setki, a to audyt konfiguracji, nie incydent)."""
    zakres = {"gte": od.astimezone(timezone.utc).isoformat(timespec="seconds"),
              "lte": do.astimezone(timezone.utc).isoformat(timespec="seconds"), "format": "strict_date_optional_time"}
    filtry = [{"bool": {"should": [{"range": {"timestamp": zakres}}, {"range": {"@timestamp": zakres}}], "minimum_should_match": 1}},
              {"range": {"rule.level": {"gte": int(min_waga)}}}]
    if host:
        filtry.append({"term": {"agent.name": host}})
    warunek = {"filter": filtry}
    if bez_sca:
        warunek["must_not"] = [{"term": {"rule.groups": "sca"}}]
    return {"size": min(int(rozmiar), MAKS_ZAPYTANIE), "query": {"bool": warunek},
            "sort": [{"timestamp": {"order": "asc", "unmapped_type": "date"}}],
            "_source": ["id", "timestamp", "@timestamp", "agent.name", "rule", "data", "full_log"]}


class _BezPrzekierowan(urllib.request.HTTPRedirectHandler):
    """Przekierowanie mogłoby wysłać poświadczenia pod inny adres: traktujemy je jak błąd."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _otwieracz(weryfikuj_tls):
    ctx = ssl.create_default_context()
    if not weryfikuj_tls:                         # MITRE_WAZUH_TLS=pomin: świadoma zgoda na certyfikat samopodpisany
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _BezPrzekierowan(), urllib.request.HTTPSHandler(context=ctx))


def pobierz_alerty(od: datetime, do: datetime, host=None, min_waga=7, bez_sca=True):
    """Zapytanie do Wazuh Indexera -> {alerty, pominieto, ucieto}. Błędy: BladSiem 503 (brak konfiguracji), 502 (połączenie, TLS,
    poświadczenia, odpowiedź). Komunikaty nie zawierają adresu, poświadczeń ani treści odpowiedzi serwera."""
    k = konfiguracja()
    if not k:
        raise BladSiem("Wazuh Indexer nie jest skonfigurowany (zmienne MITRE_WAZUH_URL, MITRE_WAZUH_UZYTKOWNIK, MITRE_WAZUH_HASLO).", 503)
    tozsamosc = base64.b64encode(f"{k['uzytkownik']}:{k['haslo']}".encode()).decode()
    zad = urllib.request.Request(f"{k['url']}/{INDEKS}/_search", method="POST",
                                 data=json.dumps(zapytanie(od, do, host, min_waga, bez_sca=bez_sca)).encode(),
                                 headers={"Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Basic {tozsamosc}"})
    try:
        with _otwieracz(k["weryfikuj_tls"]).open(zad, timeout=TIMEOUT_S) as odp:
            tresc = odp.read(MAKS_ODPOWIEDZI + 1)
    except urllib.error.HTTPError as e:
        e.close()                                 # treści odpowiedzi błędu nie czytamy (mogłaby zawierać dane serwera)
        if e.code in (401, 403):
            raise BladSiem(f"Wazuh Indexer odrzucił poświadczenia (HTTP {e.code}). Sprawdź MITRE_WAZUH_UZYTKOWNIK, MITRE_WAZUH_HASLO "
                           "i prawo odczytu indeksów wazuh-alerts-*.", 502) from None
        if 300 <= e.code < 400:
            raise BladSiem("Wazuh Indexer odpowiedział przekierowaniem; przekierowania są wyłączone. Popraw MITRE_WAZUH_URL.", 502) from None
        raise BladSiem(f"Wazuh Indexer zwrócił błąd HTTP {e.code}.", 502) from None
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            raise BladSiem("Błąd TLS przy połączeniu z Wazuh Indexerem (certyfikat). Dla certyfikatu samopodpisanego ustaw świadomie "
                           "MITRE_WAZUH_TLS=pomin.", 502) from None
        raise BladSiem("Nie udało się połączyć z Wazuh Indexerem (adres, port, zapora lub usługa wyłączona).", 502) from None
    except ssl.SSLError:
        raise BladSiem("Błąd TLS przy połączeniu z Wazuh Indexerem.", 502) from None
    except (OSError, ValueError):                 # przekroczony czas, zerwane połączenie, zły adres
        raise BladSiem("Nie udało się połączyć z Wazuh Indexerem (brak odpowiedzi w czasie lub zerwane połączenie).", 502) from None
    if len(tresc) > MAKS_ODPOWIEDZI:
        raise BladSiem("Odpowiedź Wazuh Indexera jest za duża. Zawęź zakres czasu albo podnieś minimalną wagę.", 502)
    try:
        hits = json.loads(tresc)["hits"]
        pozycje = hits["hits"]
        if not isinstance(pozycje, list):
            raise TypeError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise BladSiem("Wazuh Indexer zwrócił odpowiedź w nieoczekiwanym formacie.", 502) from None
    calosc = hits.get("total")
    calosc = calosc.get("value", 0) if isinstance(calosc, dict) else calosc
    wynik = _zbierz(pozycje, limit=MAKS_ZAPYTANIE)
    wynik["ucieto"] = wynik["ucieto"] or (isinstance(calosc, int) and calosc > len(pozycje))
    return wynik
