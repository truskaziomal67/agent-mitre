#!/usr/bin/env python3
"""Zakłada w Wazuh Indexerze konto tylko do odczytu alertów dla aplikacji i zapisuje dane dostępowe do pliku aplikacja.env (uprawnienia 600).

Użycie (bez sudo, po uruchomieniu Wazuha):   python3 konto-odczytu.py
Używa domyślnego konta administratora z zestawu wazuh-docker (publiczne hasło demonstracyjne), więc nadaje się tylko do lokalnego laboratorium,
w którym wszystkie porty są przypięte do 127.0.0.1. Hasło nowego konta jest losowe i nie jest wypisywane.
"""
import base64
import json
import os
import secrets
import ssl
import string
import sys
import urllib.error
import urllib.request
from pathlib import Path

ADRES = os.environ.get("WAZUH_ADRES", "https://127.0.0.1:9200")
ADMIN, HASLO_ADMINA = os.environ.get("WAZUH_ADMIN", "admin"), os.environ.get("WAZUH_HASLO_ADMINA", "SecretPassword")
KONTO = "mitre_odczyt"
PLIK = Path(__file__).resolve().parent / "aplikacja.env"
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE        # certyfikat samopodpisany, połączenie tylko z localhost


def zadanie(metoda, sciezka, dane=None, uzytkownik=ADMIN, haslo=HASLO_ADMINA):
    tozsamosc = base64.b64encode(f"{uzytkownik}:{haslo}".encode()).decode()
    r = urllib.request.Request(ADRES + sciezka, method=metoda, data=json.dumps(dane).encode() if dane is not None else None,
                               headers={"Content-Type": "application/json", "Authorization": "Basic " + tozsamosc})
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=20) as o:
            return o.status, json.loads(o.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
    except OSError as e:
        sys.exit(f"Nie można połączyć się z {ADRES}: {e}. Czy Wazuh już działa (potrwa 1-3 minuty po starcie)?")


def main():
    haslo = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(30)) + "-Aa1"
    for opis, metoda, sciezka, dane in (
        ("rola", "PUT", "/_plugins/_security/api/roles/mitre_odczyt",
         {"cluster_permissions": [], "index_permissions": [{"index_patterns": ["wazuh-alerts-*"], "allowed_actions": ["read"]}]}),
        ("użytkownik", "PUT", f"/_plugins/_security/api/internalusers/{KONTO}",
         {"password": haslo, "backend_roles": [], "description": "Agent mitre: tylko odczyt alertów"}),
        ("mapowanie roli", "PUT", f"/_plugins/_security/api/rolesmapping/{KONTO}", {"users": [KONTO]}),
    ):
        status, odp = zadanie(metoda, sciezka, dane)
        if status not in (200, 201):
            sys.exit(f"Nie udało się utworzyć ({opis}): HTTP {status}. Sprawdź hasło administratora (WAZUH_HASLO_ADMINA).")
    fd = os.open(PLIK, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"MITRE_WAZUH_URL={ADRES}\nMITRE_WAZUH_UZYTKOWNIK={KONTO}\nMITRE_WAZUH_HASLO={haslo}\nMITRE_WAZUH_TLS=pomin\n")
    # kontrola uprawnień nowego konta: odczyt alertów tak, zapis i inne indeksy nie
    odczyt = zadanie("POST", "/wazuh-alerts-*/_search", {"size": 0}, KONTO, haslo)[0]
    zapis = zadanie("PUT", "/wazuh-alerts-test-zapis/_doc/1", {"x": 1}, KONTO, haslo)[0]
    inne = zadanie("GET", "/_cat/indices", None, KONTO, haslo)[0]
    print(f"Konto {KONTO}: odczyt alertów HTTP {odczyt} (oczekiwane 200), zapis HTTP {zapis} i lista indeksów HTTP {inne} (oczekiwane 403).")
    print(f"Dane dostępowe zapisano w {PLIK} (uprawnienia 600). Dalej: README, krok „Podłącz aplikację”.")


if __name__ == "__main__":
    main()
