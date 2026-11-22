#!/usr/bin/env python3
"""Środowisko ćwiczebne (DEMO) firmy z incydentów: podatna konfiguracja + sprawdzanie, czy poprawki działają.

Użycie:
  srodowisko_demo.py --reset <scenariusz>     # zapisuje wyjściową (podatną) konfigurację do srodowisko-demo/<scenariusz>/ (nadpisuje pliki demo!)
  srodowisko_demo.py --sprawdz <scenariusz>   # lista kontroli PASS/FAIL (źródłem prawdy jest bieżąca zawartość plików)
  srodowisko_demo.py --sprawdz <scenariusz> --json
Scenariusze: incydent-phishing-faktura, incydent-ransomware-vpn.
To pliki ćwiczebne (fikcyjna firma firma.example). Skrypt nie dotyka niczego poza katalogiem srodowisko-demo/.
"""
import argparse
import json
import sys
from pathlib import Path

KORZEN = Path(__file__).resolve().parent.parent / "srodowisko-demo"


def J(d):
    return json.dumps(d, ensure_ascii=False, indent=2) + "\n"


BAZA = {
    "incydent-phishing-faktura": {
        "poczta/main.cf": """# Bramka pocztowa mail-gw (Postfix, uproszczona konfiguracja ćwiczebna)
myhostname = mail-gw.firma.example
smtpd_recipient_restrictions = permit_mynetworks, reject_unauth_destination

# Weryfikacja nadawcy
spf_check = off
dkim_verify = off
dmarc_policy_enforcement = off

# Załączniki i nowi nadawcy
attachment_filter = off
blocked_attachment_extensions =
archive_scan = off
sandbox_detonation = off
quarantine_new_sender_domains = off
external_sender_banner = off
""",
        "stacje/polityka-stacji.json": J({
            "application_control": {"mode": "off", "allow_unsigned_from_user_dirs": True},
            "asr_rules": {"block_executable_content_from_email": "disabled", "block_process_creations_from_office": "disabled",
                          "block_credential_stealing_lsass": "disabled"},
            "edr": {"enabled": True, "block_mode": "audit"},
            "show_file_extensions": False, "lsa_protection": False, "credential_guard": False}),
        "ad/konta-uprzywilejowane.json": J({
            "konta": {"adm.it": {"typ": "domenowy administrator", "mfa": False, "logowanie_na_stacjach_roboczych": True,
                                 "konto_wspoldzielone": True, "haslo_wiek_dni": 740}},
            "polityka": {"tiering": False, "laps": False, "pam": False, "mfa_dla_kont_uprzywilejowanych": False}}),
        "serwer-plikow/udzialy.json": J({
            "udzialy": {"Finanse": {"dostep": ["Domain Users", "Domain Admins"], "dane_osobowe": False, "audyt_dostepu": False},
                        "Kadry": {"dostep": ["Domain Users", "Domain Admins"], "dane_osobowe": True, "audyt_dostepu": False, "szyfrowanie": False}},
            "admin_shares_ze_stacji_roboczych": True}),
        "siec/zapora-egress.conf": """# Zapora: ruch wychodzący (ćwiczebna)
default_outbound_servers = allow
allow_servers_to_internet_443 = yes
dlp_enabled = no
outbound_volume_alert_mb = 0
block_newly_registered_domains = no
dns_filtering = off
""",
        "siem/reguly.json": J({
            "reguly": [
                {"id": "R1", "nazwa": "logowanie admina z nietypowego hosta", "wlaczona": False},
                {"id": "R2", "nazwa": "okresowe połączenia do rzadkiej domeny (beaconing)", "wlaczona": False},
                {"id": "R3", "nazwa": "duży ruch wychodzący z serwera plików", "wlaczona": True, "prog_mb": 5000},
                {"id": "R4", "nazwa": "dostęp do ADMIN$/C$ ze stacji roboczej", "wlaczona": False}],
            "alerty_do_soc_24x7": False}),
        "kopie/polityka-kopii.json": J({"kopie_serwera_plikow": {"czestotliwosc": "dobowa", "offline_lub_niezmienna": False, "test_odtwarzania_ostatni": "brak"}}),
    },
    "incydent-ransomware-vpn": {
        "vpn/brama-vpn.conf": """# Brama VPN vpn.firma.example (ćwiczebna)
gateway = vpn.firma.example
auth_method = password
mfa_required = no
geoip_allowlist =
geoip_blocklist_enabled = no
allowed_hours = 24x7
max_session_hours = 0
concurrent_sessions_per_user = unlimited
lockout_after_failed_attempts = 0
conditional_access = off
log_to_siem = yes
""",
        "vpn/pula-acl.conf": """# Pula klientów VPN 10.99.0.0/24 (ćwiczebna)
pool = 10.99.0.0/24
pool_to_internal_default = allow
block_smb_rdp_winrm_ssh_from_pool = no
per_group_access = no
""",
        "ad/polityka-hasel.json": J({"min_dlugosc": 8, "zlozonosc": True, "sprawdzanie_wyciekow": False,
                                     "zakaz_ponownego_uzycia_hasla_prywatnego": False, "blokada_po_nieudanych": 0}),
        "siem/reguly.json": J({
            "reguly": [
                {"id": "R-VPN1", "nazwa": "logowanie VPN z niedozwolonego kraju", "wlaczona": False},
                {"id": "R-VPN2", "nazwa": "logowanie VPN poza godzinami pracy", "wlaczona": False},
                {"id": "R-VPN3", "nazwa": "niemożliwa podróż (impossible travel)", "wlaczona": False},
                {"id": "R-NET1", "nazwa": "skanowanie wewnętrzne z puli VPN", "wlaczona": False},
                {"id": "R-NET2", "nazwa": "masowa zmiana nazw plików przez SMB", "wlaczona": False}],
            "alerty_do_soc_24x7": False, "automatyczna_blokada_konta_i_sesji": False}),
        "siec/segmentacja.json": J({"strefy": {"serwery": "10.20.10.0/24", "stacje": "10.20.5.0/24"},
                                    "stacje_do_serwerow": "any", "smb_stacja_do_stacji": "allow", "rdp_z_puli_vpn": "allow",
                                    "admin_share_z_vpn": "allow"}),
        "stacje/polityka-edr.json": J({"edr_anty_ransomware": False, "tryb_blokowania": "audit", "pokrycie_serwerow_proc": 60,
                                       "asr_wlaczone": False, "alert_zapis_exe_do_admin_share": False}),
        "kopie/polityka-kopii.json": J({"niezmienne": False, "offline": False, "dostepne_z_konta_admina_domeny": True,
                                        "test_odtwarzania_ostatni": "2025-11", "rto_godz": 72, "rpo_godz": 24}),
    },
}

# kontrola: (id, plik, ścieżka/klucz, warunek, opis, zabezpieczenie ISO, D3FEND)
K = [
    # --- phishing ---
    ("P01", "poczta/main.cf", "spf_check", ("eq", "on"), "Weryfikacja SPF nadawcy", "A.5.14, A.8.20", "D3-SMRA"),
    ("P02", "poczta/main.cf", "dkim_verify", ("eq", "on"), "Weryfikacja DKIM", "A.5.14, A.8.20", "D3-SMRA"),
    ("P03", "poczta/main.cf", "dmarc_policy_enforcement", ("eq", "on"), "Egzekwowanie DMARC", "A.5.14", "D3-SMRA"),
    ("P04", "poczta/main.cf", "attachment_filter", ("eq", "on"), "Filtr załączników", "A.8.7, A.8.23", "D3-EF"),
    ("P05", "poczta/main.cf", "blocked_attachment_extensions", ("contains_all", ["exe", "scr", "js", "lnk"]), "Blokada rozszerzeń wykonywalnych", "A.8.7", "D3-CF"),
    ("P06", "poczta/main.cf", "archive_scan", ("eq", "on"), "Skanowanie zawartości archiwów", "A.8.7", "D3-FA"),
    ("P07", "poczta/main.cf", "sandbox_detonation", ("eq", "on"), "Piaskownica dla załączników", "A.8.7", "D3-DA"),
    ("P08", "poczta/main.cf", "quarantine_new_sender_domains", ("eq", "on"), "Kwarantanna od nowych domen nadawców", "A.8.7, A.5.14", "D3-CQ"),
    ("P09", "poczta/main.cf", "external_sender_banner", ("eq", "on"), "Baner ostrzegawczy dla nadawców zewnętrznych", "A.6.3", "D3-EF"),
    ("P10", "stacje/polityka-stacji.json", "application_control/mode", ("eq", "enforce"), "Kontrola uruchamiania aplikacji (allowlisting)", "A.8.19, A.8.7", "D3-EAL"),
    ("P11", "stacje/polityka-stacji.json", "application_control/allow_unsigned_from_user_dirs", ("eq", False), "Brak uruchamiania niepodpisanych plików z katalogów użytkownika", "A.8.19", "D3-EAL"),
    ("P12", "stacje/polityka-stacji.json", "asr_rules/block_executable_content_from_email", ("eq", "block"), "ASR: blokada plików wykonywalnych z poczty", "A.8.7", "D3-EAL"),
    ("P13", "stacje/polityka-stacji.json", "asr_rules/block_credential_stealing_lsass", ("eq", "block"), "ASR: ochrona LSASS", "A.8.7, A.8.2", "D3-PSA"),
    ("P14", "stacje/polityka-stacji.json", "edr/block_mode", ("eq", "block"), "EDR w trybie blokowania", "A.8.7", "D3-PSA"),
    ("P15", "stacje/polityka-stacji.json", "show_file_extensions", ("eq", True), "Wymuszone pokazywanie rozszerzeń plików", "A.6.3", "D3-FA"),
    ("P16", "stacje/polityka-stacji.json", "lsa_protection", ("eq", True), "LSA Protection", "A.8.2", "D3-PSA"),
    ("P17", "stacje/polityka-stacji.json", "credential_guard", ("eq", True), "Credential Guard", "A.8.2", "D3-PSA"),
    ("P18", "ad/konta-uprzywilejowane.json", "konta/adm.it/mfa", ("eq", True), "MFA dla konta adm.it", "A.8.5, A.5.17", "D3-MFA"),
    ("P19", "ad/konta-uprzywilejowane.json", "konta/adm.it/logowanie_na_stacjach_roboczych", ("eq", False), "Zakaz logowania administratora na stacjach", "A.8.2, A.5.18", "D3-UAP"),
    ("P20", "ad/konta-uprzywilejowane.json", "konta/adm.it/konto_wspoldzielone", ("eq", False), "Brak kont współdzielonych (rozliczalność)", "A.5.16, A.8.2", "D3-UAP"),
    ("P21", "ad/konta-uprzywilejowane.json", "konta/adm.it/haslo_wiek_dni", ("le", 90), "Rotacja hasła konta uprzywilejowanego", "A.5.17", "D3-CRO"),
    ("P22", "ad/konta-uprzywilejowane.json", "polityka/tiering", ("eq", True), "Tiering administracyjny", "A.8.2, A.5.15", "D3-UAP"),
    ("P23", "ad/konta-uprzywilejowane.json", "polityka/laps", ("eq", True), "LAPS dla haseł lokalnych administratorów", "A.8.2", "D3-CRO"),
    ("P24", "ad/konta-uprzywilejowane.json", "polityka/pam", ("eq", True), "PAM dla kont uprzywilejowanych", "A.8.2", "D3-UAP"),
    ("P25", "ad/konta-uprzywilejowane.json", "polityka/mfa_dla_kont_uprzywilejowanych", ("eq", True), "MFA dla wszystkich kont uprzywilejowanych", "A.8.5", "D3-MFA"),
    ("P26", "serwer-plikow/udzialy.json", "udzialy/Finanse/dostep", ("not_contains", "Domain Users"), "Udział Finanse bez dostępu dla wszystkich użytkowników", "A.5.15, A.8.3", "D3-UAP"),
    ("P27", "serwer-plikow/udzialy.json", "udzialy/Kadry/dostep", ("not_contains", "Domain Users"), "Udział Kadry bez dostępu dla wszystkich użytkowników", "A.5.15, A.8.3, A.5.34", "D3-UAP"),
    ("P28", "serwer-plikow/udzialy.json", "udzialy/Finanse/audyt_dostepu", ("eq", True), "Audyt dostępu do udziału Finanse", "A.8.15", "D3-FAPA"),
    ("P29", "serwer-plikow/udzialy.json", "udzialy/Kadry/audyt_dostepu", ("eq", True), "Audyt dostępu do udziału Kadry", "A.8.15", "D3-FAPA"),
    ("P30", "serwer-plikow/udzialy.json", "udzialy/Kadry/szyfrowanie", ("eq", True), "Szyfrowanie udziału z danymi osobowymi", "A.8.24, A.5.34", "D3-FE"),
    ("P31", "serwer-plikow/udzialy.json", "admin_shares_ze_stacji_roboczych", ("eq", False), "Zakaz dostępu do udziałów administracyjnych ze stacji", "A.8.22, A.8.20", "D3-NI"),
    ("P32", "siec/zapora-egress.conf", "default_outbound_servers", ("eq", "deny"), "Domyślna odmowa ruchu wychodzącego z serwerów", "A.8.20, A.8.22", "D3-OTF"),
    ("P33", "siec/zapora-egress.conf", "allow_servers_to_internet_443", ("eq", "no"), "Brak swobodnego ruchu serwerów do Internetu", "A.8.20", "D3-OTF"),
    ("P34", "siec/zapora-egress.conf", "dlp_enabled", ("eq", "yes"), "DLP włączone", "A.8.12", "D3-OTF"),
    ("P35", "siec/zapora-egress.conf", "outbound_volume_alert_mb", ("between", (1, 1000)), "Alert na wolumen wychodzący (próg w MB)", "A.8.16, A.8.12", "D3-NTA"),
    ("P36", "siec/zapora-egress.conf", "block_newly_registered_domains", ("eq", "yes"), "Blokada nowo zarejestrowanych domen", "A.8.23", "D3-OTF"),
    ("P37", "siec/zapora-egress.conf", "dns_filtering", ("eq", "on"), "Filtrowanie DNS", "A.8.23", "D3-DNSDL"),
    ("P38", "siem/reguly.json", "reguly/R1/wlaczona", ("eq", True), "Reguła SIEM: admin z nietypowego hosta", "A.8.16", "D3-DAM"),
    ("P39", "siem/reguly.json", "reguly/R2/wlaczona", ("eq", True), "Reguła SIEM: beaconing", "A.8.16", "D3-NTA"),
    ("P40", "siem/reguly.json", "reguly/R4/wlaczona", ("eq", True), "Reguła SIEM: ADMIN$ ze stacji roboczej", "A.8.16", "D3-NTA"),
    ("P41", "siem/reguly.json", "alerty_do_soc_24x7", ("eq", True), "Alerty obsługiwane całodobowo", "A.5.24, A.8.16", "D3-NTA"),
    ("P42", "kopie/polityka-kopii.json", "kopie_serwera_plikow/offline_lub_niezmienna", ("eq", True), "Kopie offline lub niezmienne", "A.8.13", "D3-RF"),
    ("P43", "kopie/polityka-kopii.json", "kopie_serwera_plikow/test_odtwarzania_ostatni", ("ne", "brak"), "Wykonano test odtwarzania", "A.8.13, A.5.30", "D3-RF"),
    # --- ransomware / VPN ---
    ("R01", "vpn/brama-vpn.conf", "mfa_required", ("eq", "yes"), "MFA wymagane na VPN", "A.8.5, A.5.17", "D3-MFA"),
    ("R02", "vpn/brama-vpn.conf", "auth_method", ("contains_all", ["mfa"]), "Metoda uwierzytelniania z drugim składnikiem", "A.8.5", "D3-MFA"),
    ("R03", "vpn/brama-vpn.conf", "geoip_allowlist", ("nonempty",), "Lista dozwolonych krajów (geoip)", "A.8.20, A.8.5", "D3-ITF"),
    ("R04", "vpn/brama-vpn.conf", "geoip_blocklist_enabled", ("eq", "yes"), "Blokada niedozwolonych krajów włączona", "A.8.20", "D3-ITF"),
    ("R05", "vpn/brama-vpn.conf", "allowed_hours", ("ne", "24x7"), "Ograniczone godziny dostępu VPN", "A.5.15, A.8.5", "D3-UAP"),
    ("R06", "vpn/brama-vpn.conf", "max_session_hours", ("between", (1, 12)), "Limit czasu trwania sesji", "A.8.5", "D3-UAP"),
    ("R07", "vpn/brama-vpn.conf", "concurrent_sessions_per_user", ("eq", "1"), "Jedna równoległa sesja na użytkownika", "A.8.5", "D3-UAP"),
    ("R08", "vpn/brama-vpn.conf", "lockout_after_failed_attempts", ("between", (1, 10)), "Blokada po nieudanych logowaniach", "A.8.5, A.5.17", "D3-AL"),
    ("R09", "vpn/brama-vpn.conf", "conditional_access", ("eq", "on"), "Dostęp warunkowy (kraj, godzina, urządzenie)", "A.8.5, A.5.15", "D3-UAP"),
    ("R10", "vpn/pula-acl.conf", "pool_to_internal_default", ("eq", "deny"), "Domyślna odmowa z puli VPN do sieci wewnętrznej", "A.8.22, A.8.20", "D3-NI"),
    ("R11", "vpn/pula-acl.conf", "block_smb_rdp_winrm_ssh_from_pool", ("eq", "yes"), "Blokada SMB/RDP/WinRM/SSH z puli VPN", "A.8.22", "D3-NI"),
    ("R12", "vpn/pula-acl.conf", "per_group_access", ("eq", "yes"), "Dostęp VPN wg grup (najmniejsze uprawnienia)", "A.5.15, A.5.18", "D3-UAP"),
    ("R13", "ad/polityka-hasel.json", "min_dlugosc", ("ge", 14), "Minimalna długość hasła", "A.5.17", "D3-SPP"),
    ("R14", "ad/polityka-hasel.json", "sprawdzanie_wyciekow", ("eq", True), "Sprawdzanie haseł względem baz wycieków", "A.5.17", "D3-SPP"),
    ("R15", "ad/polityka-hasel.json", "zakaz_ponownego_uzycia_hasla_prywatnego", ("eq", True), "Zakaz ponownego użycia haseł z innych serwisów", "A.5.17, A.6.3", "D3-SPP"),
    ("R16", "ad/polityka-hasel.json", "blokada_po_nieudanych", ("between", (1, 10)), "Blokada konta po nieudanych próbach", "A.8.5", "D3-AL"),
    ("R17", "siem/reguly.json", "reguly/R-VPN1/wlaczona", ("eq", True), "Reguła SIEM: kraj spoza listy", "A.8.16", "D3-UBA"),
    ("R18", "siem/reguly.json", "reguly/R-VPN2/wlaczona", ("eq", True), "Reguła SIEM: logowanie poza godzinami", "A.8.16", "D3-UBA"),
    ("R19", "siem/reguly.json", "reguly/R-VPN3/wlaczona", ("eq", True), "Reguła SIEM: impossible travel", "A.8.16", "D3-UBA"),
    ("R20", "siem/reguly.json", "reguly/R-NET1/wlaczona", ("eq", True), "Reguła SIEM: skanowanie wewnętrzne", "A.8.16", "D3-NTA"),
    ("R21", "siem/reguly.json", "reguly/R-NET2/wlaczona", ("eq", True), "Reguła SIEM: masowe zmiany nazw plików (SMB)", "A.8.16", "D3-FA"),
    ("R22", "siem/reguly.json", "alerty_do_soc_24x7", ("eq", True), "Alerty obsługiwane całodobowo", "A.5.24, A.8.16", "D3-NTA"),
    ("R23", "siem/reguly.json", "automatyczna_blokada_konta_i_sesji", ("eq", True), "Automatyczna blokada konta i sesji po alercie", "A.5.26", "D3-AL"),
    ("R24", "siec/segmentacja.json", "stacje_do_serwerow", ("ne", "any"), "Ograniczony ruch ze stacji do serwerów (allowlista)", "A.8.22", "D3-NI"),
    ("R25", "siec/segmentacja.json", "smb_stacja_do_stacji", ("eq", "deny"), "Zakaz SMB między stacjami", "A.8.22", "D3-NI"),
    ("R26", "siec/segmentacja.json", "rdp_z_puli_vpn", ("eq", "deny"), "Zakaz RDP z puli VPN", "A.8.22", "D3-NI"),
    ("R27", "siec/segmentacja.json", "admin_share_z_vpn", ("eq", "deny"), "Zakaz ADMIN$ z VPN", "A.8.22", "D3-NI"),
    ("R28", "stacje/polityka-edr.json", "edr_anty_ransomware", ("eq", True), "EDR: ochrona anty-ransomware", "A.8.7", "D3-PSA"),
    ("R29", "stacje/polityka-edr.json", "tryb_blokowania", ("eq", "block"), "EDR w trybie blokowania", "A.8.7", "D3-PSA"),
    ("R30", "stacje/polityka-edr.json", "pokrycie_serwerow_proc", ("eq", 100), "Pełne pokrycie serwerów EDR", "A.8.7", "D3-PSA"),
    ("R31", "stacje/polityka-edr.json", "asr_wlaczone", ("eq", True), "Reguły ASR włączone", "A.8.7", "D3-EAL"),
    ("R32", "stacje/polityka-edr.json", "alert_zapis_exe_do_admin_share", ("eq", True), "Alert na zapis pliku .exe do udziału administracyjnego", "A.8.16", "D3-FA"),
    ("R33", "kopie/polityka-kopii.json", "niezmienne", ("eq", True), "Kopie niezmienne", "A.8.13", "D3-RF"),
    ("R34", "kopie/polityka-kopii.json", "offline", ("eq", True), "Kopia offline", "A.8.13", "D3-RF"),
    ("R35", "kopie/polityka-kopii.json", "dostepne_z_konta_admina_domeny", ("eq", False), "Kopie niedostępne z konta administratora domeny", "A.8.13, A.8.2", "D3-RF"),
    ("R36", "kopie/polityka-kopii.json", "test_odtwarzania_ostatni", ("ge_str", "2026-05"), "Test odtwarzania w ciągu ostatnich 6 miesięcy", "A.8.13, A.5.30", "D3-RF"),
]
PREFIKS = {"incydent-phishing-faktura": "P", "incydent-ransomware-vpn": "R"}


def wczytaj_conf(p):
    d = {}
    for l in p.read_text(encoding="utf-8").splitlines():
        l = l.strip()
        if l and not l.startswith("#") and "=" in l:
            k, v = l.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def pobierz(katalog, plik, sciezka):
    p = katalog / plik
    if not p.is_file():
        return None, "brak pliku"
    try:
        if plik.endswith(".json"):
            cur = json.loads(p.read_text(encoding="utf-8"))
            for k in sciezka.split("/"):
                if isinstance(cur, list):
                    cur = next((x for x in cur if x.get("id") == k), None)
                else:
                    cur = cur.get(k)
                if cur is None:
                    return None, "brak klucza"
            return cur, None
        d = wczytaj_conf(p)
        return (d[sciezka], None) if sciezka in d else (None, "brak klucza")
    except (ValueError, AttributeError) as e:
        return None, f"błąd odczytu: {e}"


def ocen(w, warunek):
    t, *arg = warunek
    a = arg[0] if arg else None
    try:
        if t == "eq":
            return str(w).lower() == str(a).lower() if isinstance(a, str) else w == a
        if t == "ne":
            return str(w).lower() != str(a).lower()
        if t == "contains_all":
            return all(x in str(w).lower() for x in a)
        if t == "not_contains":
            return a not in w
        if t == "nonempty":
            return bool(str(w).strip())
        if t == "ge":
            return float(w) >= a
        if t == "le":
            return float(w) <= a
        if t == "between":
            return a[0] <= float(w) <= a[1]
        if t == "ge_str":
            return str(w) >= a
    except (ValueError, TypeError):
        return False
    return False


def sprawdz(scen):
    kat = KORZEN / scen
    wyniki = []
    for kid, plik, sc, warunek, opis, iso, d3 in K:
        if not kid.startswith(PREFIKS[scen]):
            continue
        w, blad = pobierz(kat, plik, sc)
        ok = blad is None and ocen(w, warunek)
        wyniki.append({"id": kid, "status": "PASS" if ok else "FAIL", "plik": plik, "klucz": sc, "wartosc": blad or w,
                       "oczekiwane": warunek[0] + (" " + json.dumps(warunek[1], ensure_ascii=False) if len(warunek) > 1 else ""),
                       "opis": opis, "iso": iso, "d3fend": d3})
    return wyniki


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--reset", metavar="SCENARIUSZ")
    p.add_argument("--sprawdz", metavar="SCENARIUSZ")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.reset:
        if a.reset not in BAZA:
            sys.exit("Nieznany scenariusz: " + a.reset)
        for plik, tresc in BAZA[a.reset].items():
            f = KORZEN / a.reset / plik
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(tresc, encoding="utf-8")
        print(f"Zapisano wyjściową konfigurację ćwiczebną: {KORZEN / a.reset} ({len(BAZA[a.reset])} plików)")
    if a.sprawdz:
        if a.sprawdz not in BAZA:
            sys.exit("Nieznany scenariusz: " + a.sprawdz)
        w = sprawdz(a.sprawdz)
        ok = sum(1 for x in w if x["status"] == "PASS")
        if a.json:
            print(json.dumps({"scenariusz": a.sprawdz, "pass": ok, "razem": len(w), "kontrole": w}, ensure_ascii=False, indent=1))
        else:
            for x in w:
                print(f"{x['id']} {x['status']}  {x['plik']}:{x['klucz']} = {x['wartosc']!r}  (oczekiwane: {x['oczekiwane']})  | {x['opis']} | {x['iso']} | {x['d3fend']}")
            print(f"\nWynik: {ok}/{len(w)} PASS, {len(w) - ok} FAIL")
    if not (a.reset or a.sprawdz):
        p.print_help()


main()
