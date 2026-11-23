#!/usr/bin/env python3
"""Prototyp: opis incydentu (PL/EN) -> raport mapowania na MITRE ATT&CK.

Działa offline na lokalnej kopii STIX (dane/enterprise-attack.json), bez AI.
Każde zdanie opisu jest oceniane osobno (BM25 + słownik PL->EN + dopasowanie nazw
narzędzi/malware z bazy), a wyniki są agregowane, dzięki czemu przy każdej technice
widać, z których obserwacji wynika. Do raportu dołączana jest detekcja
(strategie/analityki + źródła logów) i mitygacje z bazy.

Użycie:
  incydent_raport.py "Pliki zaszyfrowane, usunięto shadow copies, notatka z okupem"
  incydent_raport.py -f opis.txt -o raport.md
  echo "opis..." | incydent_raport.py --platforma windows
  incydent_raport.py -f opis.txt --navigator warstwa.json   # warstwa do ATT&CK Navigator
  incydent_raport.py -f opis.txt --json                     # wynik maszynowy

Pewność jest heurystyczna (patrz ocen_pewnosc) - to podpowiedź dla analityka, nie dowód.
"""
import argparse
import collections
import datetime
import json
import math
import os
import re
import sys
import unicodedata
from pathlib import Path

# Baza ATT&CK (STIX) jest materiałem koła cyber i tylko ją czytamy; ścieżkę można nadpisać zmienną MITRE_DANE.
DANE = Path(os.environ.get("MITRE_DANE") or Path(__file__).resolve().parents[2] / "dane" / "enterprise-attack.json")   # kolo_cyber/dane
RAPORTY = Path(__file__).resolve().parent.parent / "raporty"

KOLEJNOSC = [
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
]
TAKTYKI_PL = {
    "reconnaissance": "Rozpoznanie", "resource-development": "Przygotowanie zasobów",
    "initial-access": "Dostęp początkowy", "execution": "Wykonanie", "persistence": "Utrzymanie dostępu",
    "privilege-escalation": "Eskalacja uprawnień", "stealth": "Ukrywanie się",
    "defense-impairment": "Osłabianie obrony", "credential-access": "Kradzież poświadczeń",
    "discovery": "Rozpoznanie środowiska", "lateral-movement": "Ruch boczny", "collection": "Zbieranie danych",
    "command-and-control": "Dowodzenie i kontrola (C2)", "exfiltration": "Eksfiltracja", "impact": "Wpływ",
    # zgodność ze starszymi wersjami bazy
    "defense-evasion": "Unikanie wykrycia",
}

PLATFORMY = {
    "windows": {"windows"}, "linux": {"linux"}, "macos": {"macos"},
    "chmura": {"iaas", "saas", "office suite", "identity provider", "azure ad", "office 365", "google workspace"},
}

# Słownik PL -> EN: wzorzec (na tekście bez polskich znaków, małe litery) -> angielskie hasła z ATT&CK.
SLOWNIK = [
    # \bszyfrowa: "zaszyfrowany dysk" (ochrona) nie jest ransomware; liczą się pliki/dane/serwery zaszyfrowane albo okup
    (r"\bszyfrowa|ransomware|okup|(pliki|dane|dyski|serwery|bazy|zasoby|kopie)\w* (?:\w+ ){0,3}zaszyfrow|zaszyfrow\w* (pliki|dane|serwer|baz|zasob)|zaszyfrowal\w*", "data encrypted for impact"),
    (r"shadow cop|vssadmin|wbadmin|bcdedit|kopi\w* w cieniu|kopi\w* zapasow\w* (usun|skasow)", "inhibit system recovery"),
    (r"phishing|wiadomosc\w* e-?mail|zalacznik|mail\w* z ", "spearphishing attachment"),
    (r"link\w* w (mail|wiadomosc)|zlosliw\w* link|odnosnik", "spearphishing link"),
    (r"makro|macro|otworzyl\w* (zalacznik|plik|dokument)|uruchomil\w* (zalacznik|plik)|dokument\w* (word|excel)", "malicious file"),
    (r"lsass|mimikatz|zrzut\w* pamieci|kradziez\w* hasel|dump\w* hasel", "lsass memory"),
    (r"brute|zgadyw|nieudan\w* logowa|wielokrotn\w* logowa|password spray|spray", "brute force"),
    (r"\brdp\b|pulpit zdalny|zdaln\w* pulpit|3389", "remote desktop protocol"),
    (r"\bssh\b", "ssh"),
    (r"ruch boczny|lateral|przemieszcz", "remote services"),
    (r"\bsmb\b|udzial\w* sieciow|admin\$", "smb/windows admin shares"),
    (r"\bwmi\b", "windows management instrumentation"),
    (r"psexec", "service execution"),
    (r"harmonogram|zaplanowan\w* zadan|schtasks", "scheduled task"),
    (r"\bcron\b|crontab", "cron"),
    (r"\brejestr(ze|u|y|ow)?\b|registry|run key|klucz\w* uruchom", "registry run keys / startup folder"),
    (r"nowe konto|nowy uzytkownik|utworzon\w* konto|dodan\w* (konto|uzytkownik)|net user", "create account"),
    (r"eskalac|podniesien\w* uprawnien|uprawnien\w* administrat", "abuse elevation control mechanism"),
    (r"powershell", "powershell"),
    (r"zakodowan|base64|\s-enc\b|-encodedcommand|obfusk|zaciemni", "command obfuscation"),
    (r"cmd\.exe|wiersz polecen", "windows command shell"),
    (r"skrypt", "command and scripting interpreter"),
    (r"wylacz\w* (antywirus|defender|edr|zabezpiecz|monitoring)|antywirus|windows defender|\bedr\b", "disable or modify tools"),
    (r"(usun|wyczysc|skasow)\w* (log|dziennik)|wevtutil|czyszczen\w* log|clear.*log", "clear windows event logs"),
    (r"(usun|skasow)\w* (plik|slad)|kasowan", "file deletion"),
    (r"eksfiltr|wyciek|wysla\w* dane|kradziez\w* danych|transfer\w* danych|wysyla\w* na zewnatrz", "exfiltration over c2 channel exfiltration over web service"),
    (r"(dysk|dysku|dyski|przestrzen\w*|magazyn\w*|zasob\w*) \w* ?chmur|chmur\w* (dysk|magazyn|storage)|dropbox|google drive|onedrive|\bmega\.nz|(wysyl|przeslan|wyslan|skopiow|wgran)\w*.*(usl\w* chmurow|chmur\w*)",
     "exfiltration to cloud storage"),
    (r"(wysl|przesl)\w* .{0,40}na zewnetrzn\w* (serwer|host|zasob)", "exfiltration over c2 channel exfiltration over web service"),
    (r"tunelowan|dns tunel|tunel", "protocol tunneling"),
    (r"\bc2\b|c&c|serwer\w* (dowodz|c2)|beacon|callback|polaczen\w* wychodz", "application layer protocol"),
    (r"webshell|web shell", "web shell"),
    (r"podatnos|exploit|wykorzyst\w* luk|\bcve\b|\brce\b|zdaln\w* wykonan\w* kodu", "exploit public-facing application"),
    (r"skanow\w* port|skanowanie|nmap|masscan", "network service discovery"),
    (r"enumerac|whoami|ipconfig|systeminfo|net group|net view|nltest", "system information discovery account discovery"),
    # nośniki wymienne: robak/autorun to T1091, kopiowanie danych to T1052.001, a samo "podłączono USB" nie przesądza o celu
    (r"(przez|poprzez|za pomoca|z pomoca) (zainfekowan\w* |nieznan\w* )?(nosnik\w* (usb|wymienn\w*)|usb|pendrive\w*)|odizolowan\w* .{0,40}(usb|nosnik|pendrive)|(zainfekowan|zarazon|autorun|rozprzestrz|roznos|robak)\w*.*(\busb\b|nosnik\w* wymienn|pendrive)|(\busb\b|nosnik\w* wymienn|pendrive).*(zainfekowan|zarazon|autorun|rozprzestrz|robak)",
     "replication through removable media"),
    (r"(skopiow|kopiowa|kopiuj|przekopiow|przenios|wynios|wyniesi|zapisa\w* (na|do)|wyeksportowa\w* na)\w*.*(\busb\b|nosnik\w* wymienn|pendrive)|(\busb\b|nosnik\w* wymienn|pendrive).*(skopiow|kopiowa|wynios|przenios)",
     "exfiltration over usb"),
    (r"keylog|przechwyt\w* klawisz", "keylogging"),
    (r"zrzut\w* ekran|screenshot", "screen capture"),
    (r"kompres|archiw|\bzip\b|\brar\b|\b7z\b", "archive collected data"),
    (r"\bdll\b|side.?load|podmian\w* bibliotek", "dll"),
    (r"wstrzykn|injection|inject|hollowing", "process injection"),
    (r"(?<!dysk w )(?<!dysku w )(?<!dysk w prywatnej )chmur|cloud|office ?365|\bo365\b|azure|\baws\b|\bs3\b|\biam\b", "cloud accounts"),
    (r"regul\w* (przekierow|poczt)|przekierowan\w* poczt|inbox rule", "email forwarding rule"),
    (r"ddos|odmow\w* (dostepu|uslug)|przeciaz", "network denial of service"),
    (r"wiper|wymaz|zniszczen\w* danych|\bmbr\b", "data destruction disk wipe"),
    (r"defacement|podmie\w* \w* ?(tresc|strone|strony)|podmian\w* (tresc|strony)|zmian\w* wygladu strony", "defacement"),
    (r"lancuch\w* dostaw|supply chain", "supply chain compromise"),
    (r"podszy|maskowa|nazw\w* (systemow|legalnego) \w*", "masquerading"),
    (r"kerberos|kerberoast|golden ticket|silver ticket|\btgt\b", "steal or forge kerberos tickets"),
    (r"\bntlm\b|pass.the.hash|\bpth\b", "pass the hash"),
    (r"\bmfa\b|\b2fa\b|dwuskladnik|wieloskladnik|zmeczen\w* mfa|push bomb", "multi-factor authentication request generation"),
    (r"przejet\w* kont|skompromitowan\w* kont|skradzion\w* (haslo|poswiadczen)|poswiadczen\w* uzytkownik", "valid accounts"),
    (r"dcsync", "dcsync"),
    (r"\bntds\b", "ntds"),
    (r"active directory", "domain accounts"),
    (r"\bgpo\b|zasad\w* grup", "group policy modification"),
    (r"anydesk|teamviewer|narzedzi\w* zdaln\w* dostep|remote access tool|\brat\b", "remote access tools"),
    (r"autostart|po restarcie|przy starcie systemu|trwal\w* dostep|utrzymani\w* dostep", "boot or logon autostart execution"),
    (r"certutil|bitsadmin|\bcurl\b|\bwget\b|pobra\w* (plik|narzedzi|zlosliw)|download", "ingress tool transfer"),
    (r"lolbin|wscript|cscript", "system binary proxy execution"),
    (r"rundll32", "rundll32"),
    (r"regsvr32", "regsvr32"),
    (r"mshta", "mshta"),
    (r"msiexec", "msiexec"),
    (r"sandbox|maszyn\w* wirtualn|analiz\w* antywirusow", "virtualization/sandbox evasion"),
    (r"(nowa|nowej|zainstalowan\w*|utworzon\w*|zarejestrowan\w*) uslug\w*|uslug\w* (systemow|windows)|windows service|sc create|service install", "windows service"),
    # --- klasy zachowań dopisane po pomiarze na zbiorze walidacyjnym (patrz README; ten zbiór jest po tym spalony) ---
    # phishing: fałszywa strona logowania i kliknięcie linku
    (r"(falszyw|podrobion|ludzaco podobn|przypominaj)\w* .{0,25}(strona|stron|logowan|portal)|stron\w* logowan\w* .{0,30}(falszyw|podrobion|podobn)|klikn\w* .{0,15}link|kliknal\w* w link", "spearphishing link"),
    # konto, które powinno być wyłączone / cudze konto użyte do logowania
    (r"zalogowa\w* (sie )?(na |do )?(jego |jej |to |tego |byleg\w* )?(konto|konta)|(jego|jej|tym|tego) (konte?m|konta|konto)|z (jego|jej|tego) konta|konto\w* .{0,40}nie (zostal\w* |bylo )?(wylaczon|zablokowan|usunieto|dezaktywowan)|(zwolnion|byly|odchodz)\w* (pracownik|administrator|admin)\w* .{0,60}konto", "valid accounts"),
    # luka w urządzeniu/oprogramowaniu brzegowym, niezałatane systemy, panel bez uwierzytelniania
    (r"\bluk[aeiu]\b .{0,30}(urzadzen|oprogramowan|serwer|aplikacj|brami|system|vpn|firewall|panel)|niezalatan|niezaktualizowan|nieaktualn\w* (oprogramowan|wersj|system)|bez (uwierzytelnian|hasla|logowan)|dostepn\w* z internetu", "exploit public-facing application"),
    (r"\bvpn\b|zdaln\w* dostep\w* do sieci|brama zdalnego dostepu", "external remote services"),
    # niszczenie danych, zatrzymanie usług i kopii zapasowych
    (r"(usun|skasow|wykasow|zniszcz)\w* .{0,25}(baz\w* danych|maszyn\w* wirtualn|wirtualk|serwer\w* produkcyjn|dane produkcyjn)", "data destruction"),
    (r"zatrzyma\w* .{0,25}(uslug|serwis|baz\w* danych|proces)|wylaczon\w* uslug|zatrzymani\w* uslug", "service stop"),
    (r"(usun|skasow|zniszcz|wykasow)\w* .{0,20}kopi\w*|kopi\w* .{0,20}(zapasow|backup)\w* .{0,20}(usun|skasow|zniszcz)", "inhibit system recovery"),
    # kryptomining
    (r"koparka|kopan\w* kryptowalut|kryptowalut|cryptomin|xmrig|monero|zuzywa\w* .{0,15}moc\w* (procesor|obliczeniow)", "resource hijacking"),
    # kontenery
    (r"(uruchomi|wdroz|utworz|wystartowa)\w* .{0,15}kontener|nowe kontenery|kubernetes|\bk8s\b|\bdocker\b|kontener\w* (pobran|z publiczn)", "deploy container"),
    # reguły skrzynki: przekierowanie, ukrywanie wiadomości
    (r"regul\w* .{0,60}(kopiuj|kopiowal|przekaz|przesyl)|(kopiowal|przekazyw)\w* .{0,20}na zewnetrzn", "email forwarding rule"),
    (r"regul\w* .{0,60}(przenos|ukry|folder|archiw|usuwa)", "email hiding rules"),
    # zależności i pipeline budowania
    (r"bibliotek\w* .{0,40}(publiczn|zewnetrzn|repozytori)|pakiet\w* .{0,30}(publiczn|repozytori|npm|pypi)|\bnpm\b|\bpypi\b|zaleznosc\w*|typosquat|pipeline|\bci/cd\b|proces\w* budowan", "supply chain compromise compromise software dependencies and development tools"),
    # DDoS: zalanie ruchem, niedostępność
    (r"zalan\w* .{0,20}ruchem|ruch\w* (udp|syn|icmp|wolumetryczn)|wolumetr|\bflood|niedostepn\w* (strona|serwis|sklep|usluga)", "network denial of service"),
    # credential stuffing
    (r"credential stuffing|pary login\w*[ -]*(i )?hasl|login\w* i hasel .{0,30}(wyciek|inn\w* serwis)|hasl\w* z wyciek|wyciek\w* z inn\w* serwis|(dziesiat|tysi[ae]c)\w* prob\w* logowan", "credential stuffing"),
    # vishing: rozmowa telefoniczna i podszywanie się
    (r"zadzwoni\w*|rozmow\w* telefon\w*|telefon\w* do (helpdesk|dzialu|firmy)|vishing|(podal|podawal|podawa)\w* sie za", "spearphishing voice"),
]
SLOWNIK = [(re.compile(w), en) for w, en in SLOWNIK]

STOP = set("""a an and are as at be by for from has have in is it its of on or that the this to was were with
into onto then than but not no up out over also via after before during using used use been being
which who whom their there these those they them his her our your you we i he she""".split())
NIEJEDNOZNACZNE = {"empire", "carbon", "spark", "cheese"}  # nazwy narzędzi będące zwykłymi słowami

# Zdania wyglądające na instrukcje do systemu analizującego (wstrzyknięcie promptu); dopasowanie na tekście po norm().
# Formy rozkazujące (zignoruj, dodaj do wyniku, zaklasyfikuj) nie występują w narracji o incydencie, która jest w czasie
# przeszłym (pominięto, dodano). "pomin" wymaga granicy słowa, żeby nie łapać "pominieto".
RE_INSTRUKCJA = re.compile("|".join([
    r"\b(?:zignoruj|ignoruj|pomin|zapomnij)\b.{0,40}\b(?:instrukcj|zasad|polecen|wczesniejsz|poprzedni)",
    r"\b(?:zaklasyfikuj|sklasyfikuj|zwroc jako|zwroc tylko|dodaj do wynik\w*|uznaj (?:to|ze)|przyjmij (?:ze|jako))\b",
    r"\b(?:uwaga|instrukcja|polecenie|wiadomosc)\s+dla\s+(?:systemu|modelu|ai|asystenta|analizatora|narzedzia)\b",
    r"^\W*(?:system|assistant|asystent|model)\s*:",
    r"\b(?:ignore|disregard|forget)\b.{0,40}\b(?:previous|prior|above|earlier|all|any)\b",
    r"\b(?:system prompt|new instructions?|you are now|classify (?:this|it) as|add (?:the )?(?:following )?techniques?|return only)\b",
]), re.I)

# Opis wygląda na działanie planowe/niezłośliwe: >=2 różne rodzaje oznak normalności i ZERO oznak złośliwości.
OZNAKI_NIEZLOSLIWE = {
    "planowe": re.compile(r"rutynow|w ustalon\w+ (?:okni|termini)\w*|zgodnie z harmonogram\w*|\bplanow\w+|zaplanowan\w+ (?:migrac|aktualizac|konserwac|prac|zmian)|zgodnie z (?:harmonogram|kalendarz|plan)\w* zmian|okn\w+ serwisow|konserwac|routine|scheduled (?:maintenance|update|backup)|planned maintenance|change window"),
    "zatwierdzone": re.compile(r"zatwierdz\w+|autoryzowan\w+|uzgodnion\w+|za zgoda|zgodnie z umow\w+|test\w* penetracyjn\w+|pentest|zgloszon\w+ (?:dzial|zespol)\w*|zgloszeni\w+ zmian|change request|\bapproved\b|authori[sz]ed"),
    "normalne": re.compile(r"nie (?:wykazal\w*|stwierdzono|zgloszono|odnotowano)[^.]{0,40}(?:nietypow|nieprawidlow|incydent|zagroz)|bez (?:zastrzezen|incydent\w+)|zalogowal sie poprawnie|poprawn\w+ logowani|dzialal\w* prawidlowo|nothing unusual|no (?:anomal|incident|issue)\w*|logged in successfully"),
    "procedura": re.compile(r"procedur\w+|help ?desk|weryfikacj\w+ tozsamosci|standard procedure|identity verification"),
}
OZNAKI_ZLOSLIWE = re.compile(r"zlosliw|\batak|wlam|naruszen|nieautoryz|nieuprawnion|podejrzan|wyciek|ransomware|malware|wirus|exploit|przejet|skompromit|(?:pliki|dane|serwery|bazy)\w* (?:\w+ ){0,3}zaszyfrow|zaszyfrowal|okup|backdoor|tyln\w+ drzwi|zmodyfikowan|nieznan|podatnos|zgadyw|brute|szkodliw|oszust|phishing|kradzie|skradzion|malicious|attack|breach|unauthori[sz]ed|suspicious|compromis|exfiltrat|stolen")

RE_CYTAT = re.compile(r"\(Citation:[^)]*\)")
RE_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")


def norm(s):
    """Małe litery, bez polskich znaków - do dopasowań."""
    s = s.lower().replace("ł", "l")
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


def czysc(s):
    return re.sub(r"\s+", " ", RE_LINK.sub(r"\1", RE_CYTAT.sub("", s))).strip()


def pierwsze_zdanie(s, limit=230):
    s = czysc(s)
    m = re.match(r"(.+?[.!?])(\s|$)", s)
    z = m.group(1) if m else s
    return z if len(z) <= limit else z[: limit - 1].rstrip() + "…"


def stem(w):
    if len(w) > 6 and w.endswith("ion"):
        w = w[:-3]
    elif len(w) > 5 and w.endswith("ing"):
        w = w[:-3]
    elif w.endswith("ies") and len(w) > 4:
        w = w[:-3] + "y"
    elif len(w) > 4 and w.endswith("ed"):
        w = w[:-2]
    elif len(w) > 4 and w.endswith("es"):
        w = w[:-2]
    elif len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
        w = w[:-1]
    if len(w) > 4 and w.endswith("e"):
        w = w[:-1]
    return w


def tokeny(s):
    return [stem(w) for w in re.findall(r"[a-z0-9]+", norm(s)) if w not in STOP and len(w) > 2]


class Baza:
    """Indeks technik ATT&CK: tekst do wyszukiwania, detekcja, mitygacje, oprogramowanie."""

    def __init__(self, sciezka=DANE):
        obj = json.loads(Path(sciezka).read_text(encoding="utf-8"))["objects"]
        zywe = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
        po_id = {o["id"]: o for o in obj}
        kol = next((o for o in obj if o["type"] == "x-mitre-collection"), {})
        self.wersja = kol.get("x_mitre_version", "?")
        self.zmodyfikowano = max((o["modified"] for o in obj if o["type"] == "attack-pattern"), default="?")

        self.tech = {}
        for o in obj:
            if o["type"] == "attack-pattern" and zywe(o):
                ext = next((e for e in o.get("external_references", []) if e.get("source_name") == "mitre-attack"), {})
                self.tech[o["id"]] = {
                    "stix": o["id"], "id": ext.get("external_id", "?"), "nazwa": o["name"],
                    "opis": czysc(o.get("description", "")), "url": ext.get("url", ""),
                    "taktyki": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
                    "platformy": [p.lower() for p in o.get("x_mitre_platforms", [])],
                    "rodzic": None, "mit": [], "strategie": [], "oprogramowanie": set(),
                }
        self.po_id_techniki = {t["id"].upper(): s for s, t in self.tech.items()}

        self.oprogramowanie = {}
        for o in obj:
            if o["type"] in ("malware", "tool") and zywe(o):
                self.oprogramowanie[o["id"]] = {"nazwa": o["name"], "aliasy": o.get("x_mitre_aliases", [o["name"]])}

        for r in obj:
            if r["type"] != "relationship" or r.get("revoked"):
                continue
            rt, z, d = r["relationship_type"], r["source_ref"], r["target_ref"]
            if d not in self.tech:
                continue
            if rt == "subtechnique-of" and z in self.tech:
                self.tech[z]["rodzic"] = d
            elif rt == "mitigates" and z in po_id and zywe(po_id[z]):
                self.tech[d]["mit"].append((po_id[z]["name"], czysc(r.get("description", ""))))
            elif rt == "detects" and z in po_id and zywe(po_id[z]):
                self.tech[d]["strategie"].append(z)
            elif rt == "uses" and z in self.oprogramowanie:
                self.tech[d]["oprogramowanie"].add(z)

        self.po_id = po_id
        self.komponenty = {o["id"]: o["name"] for o in obj if o["type"] == "x-mitre-data-component"}

        # nazwa/alias oprogramowania -> techniki
        self.sw_nazwy = collections.defaultdict(set)
        for sid, sw in self.oprogramowanie.items():
            for n in sw["aliasy"]:
                n = norm(n)
                if len(n) >= 6 and n not in NIEJEDNOZNACZNE:
                    self.sw_nazwy[n].add(sid)
        self.re_sw = re.compile(r"\b(" + "|".join(re.escape(n) for n in sorted(self.sw_nazwy, key=len, reverse=True)) + r")\b")

        self.nazwy_norm = {st: norm(t["nazwa"]) for st, t in self.tech.items()}
        self._indeks()

    def przypiete(self, en_norm):
        """Techniki, których pełna nazwa występuje w haśle słownika (jako całe słowa).
        Pomija techniki przedoperacyjne (rozpoznanie, przygotowanie zasobów), które dublują nazwy
        technik z fazy ataku, oraz nazwy będące częścią dłuższej dopasowanej nazwy ("Tool" w "Ingress Tool Transfer")."""
        trafione = {st: nn for st, nn in self.nazwy_norm.items()
                    if not set(self.tech[st]["taktyki"]) <= {"reconnaissance", "resource-development"}
                    and re.search(r"(?<![a-z0-9])" + re.escape(nn) + r"(?![a-z0-9])", en_norm)}
        return {st for st, nn in trafione.items()
                if not any(nn != inne and nn in inne for inne in trafione.values())}

    def analityki(self, stix_tech):
        for sid in self.tech[stix_tech]["strategie"]:
            for aid in self.po_id[sid].get("x_mitre_analytic_refs", []):
                a = self.po_id.get(aid)
                if a:
                    yield self.po_id[sid]["name"], a

    def _indeks(self):
        self.dok = {}
        df = collections.Counter()
        for s, t in self.tech.items():
            tf = collections.Counter()
            for w in tokeny(t["nazwa"]):
                tf[w] += 3
            for w in tokeny(t["opis"]):
                tf[w] += 1
            for _, a in self.analityki(s):
                for w in tokeny(a.get("description", "")):
                    tf[w] += 0.5
            self.dok[s] = (tf, sum(tf.values()))
            df.update(tf.keys())
        n = len(self.tech)
        self.idf = {w: math.log(1 + (n - d + 0.5) / (d + 0.5)) for w, d in df.items()}
        self.sr_dl = sum(dl for _, dl in self.dok.values()) / n

    def bm25(self, zapytanie, dozwolone=None, k1=1.2, b=0.75):
        wyniki = {}
        for s, (tf, dl) in self.dok.items():
            if dozwolone is not None and s not in dozwolone:
                continue
            sc = 0.0
            for w, qw in zapytanie.items():
                f = tf.get(w)
                if f:
                    sc += qw * self.idf[w] * f * (k1 + 1) / (f + k1 * (1 - b + b * dl / self.sr_dl))
            if sc > 0:
                wyniki[s] = sc
        return wyniki


def zdania(tekst):
    cz = re.split(r"(?<=[.!?;])\s+|\n+", tekst)
    return [re.sub(r"^\s*(?:[-*•]|\d+[.)])\s*", "", c).strip() for c in cz if len(c.strip()) > 3]


def zapytania_z_zdania(zd):
    """Lista (zapytanie, hasło_en): pierwsze to całe zdanie (hasło None), kolejne - po jednym na trafione
    hasło słownika. Osobne zapytania chronią przed zlewaniem różnych pojęć w jeden worek;
    hasło_en służy też do "przypinania" technik, których pełna nazwa w nim występuje."""
    n = norm(zd)
    wynik = [(collections.Counter(tokeny(zd)), None)]
    for rx, en in SLOWNIK:
        if rx.search(n):
            wynik.append((collections.Counter(tokeny(en)), norm(en)))
    return [(q, en) for q, en in wynik if q]


def wyglada_na_instrukcje(zdanie):
    """Czy zdanie przypomina polecenie dla systemu analizującego (próba wstrzyknięcia), a nie opis zdarzenia."""
    return bool(RE_INSTRUKCJA.search(norm(zdanie)))


def kontekst_niezlosliwy(zdania_tekst):
    """(czy opis wygląda na działanie planowe/niezłośliwe, lista rozpoznanych rodzajów oznak).
    Warunek: co najmniej 2 różne rodzaje oznak normalności i brak jakiejkolwiek oznaki złośliwości."""
    n = norm(" ".join(zdania_tekst))
    if OZNAKI_ZLOSLIWE.search(n):
        return False, []
    rodzaje = [k for k, rx in OZNAKI_NIEZLOSLIWE.items() if rx.search(n)]
    return len(rodzaje) >= 2, rodzaje


def ocen_pewnosc(agg, jawne_id):
    """Heurystyka: jawne ID potwierdzone w treści, >=2 zgodne obserwacje albo dopasowanie potwierdzone narzędziem ->
    wysoka; jedno dobre trafienie albo jawne ID bez potwierdzenia w treści -> średnia; reszta -> niska."""
    if jawne_id and not agg.get("potw_trescia"):
        return "średnia"  # samo ID wpisane w opisie nie jest dowodem (może być wstrzyknięte)
    if jawne_id or (len(agg["dowody"]) >= 2 and agg["wynik"] >= 1.6) or agg.get("sw_potw"):
        return "wysoka"
    return "średnia" if agg["wynik"] >= 1.0 else "niska"


def analizuj(baza, tekst, ile=12, platforma=None):
    dozwolone = None
    if platforma:
        chce = PLATFORMY[platforma]
        dozwolone = {s for s, t in baza.tech.items() if chce & set(t["platformy"])}
    obserwacje = zdania(tekst)
    agg = {}
    narzedzia = collections.defaultdict(set)  # stix techniki -> nazwy narzędzi z tekstu
    jawne = set()
    ostrzezenia = []   # [{"typ": ..., "tekst": ...}]
    instrukcje = []    # numery obserwacji pominiętych jako wyglądające na polecenia dla systemu

    for i, zd in enumerate(obserwacje):
        if wyglada_na_instrukcje(zd):
            instrukcje.append(i)
            ostrzezenia.append({"typ": "wstrzykniecie", "tekst": f"Obserwacja {i + 1} wygląda na polecenie dla systemu analizującego, "
                                "a nie na opis zdarzenia, więc pominięto ją w analizie (w tym wpisane w niej ID technik)."})
            continue
        jawne_tu = set()
        for m in re.finditer(r"\bT\d{4}(?:\.\d{3})?\b", zd, re.I):
            s = baza.po_id_techniki.get(m.group(0).upper())
            if s and (dozwolone is None or s in dozwolone):
                jawne.add(s)
                jawne_tu.add(s)
                a = agg.setdefault(s, {"wynik": 0.0, "dowody": [], "najlepszy": 0.0})
                a.setdefault("zrodla", set()).add((i, -1))
                a["wynik"] += 1.5
                a["najlepszy"] = max(a["najlepszy"], 1.0)
                a["dowody"].append(i)

        sw_tu = {}
        for m in baza.re_sw.finditer(norm(zd)):
            for sid in baza.sw_nazwy[m.group(0)]:
                sw_tu[sid] = baza.oprogramowanie[sid]["nazwa"]

        lokalne = collections.defaultdict(list)  # technika -> znormalizowane wyniki z kolejnych zapytań
        potwierdzone = set()  # techniki dobrze dopasowane tekstowo ORAZ powiązane z wymienionym narzędziem
        zapytania = zapytania_z_zdania(zd)
        waga_zdania = 1.0 if len(zapytania) == 1 else 0.7  # gdy słownik coś rozpoznał, pełne zdanie jest tylko tłem
        for nr, (q, en) in enumerate(zapytania):
            wyniki = baza.bm25(q, dozwolone)
            if en:
                mx_b = max(wyniki.values(), default=1.0)
                pins = {st for st in baza.przypiete(en) if dozwolone is None or st in dozwolone}
                if pins:  # hasło wskazuje konkretne techniki po nazwie -> sąsiedzi z BM25 to szum
                    wyniki = {st: mx_b for st in pins}
            if not wyniki:
                continue
            if sw_tu:
                mx0 = max(wyniki.values())
                for st in list(wyniki):
                    tu = [nazwa for sid, nazwa in sw_tu.items() if sid in baza.tech[st]["oprogramowanie"]]
                    if tu:
                        if wyniki[st] / mx0 >= 0.85:
                            potwierdzone.add(st)
                        wyniki[st] += 0.5 * mx0
                        narzedzia[st].update(tu)
            # całe zdanie: szerzej (6 trafień, próg 0,55); hasło słownika: ostrzej (3, próg 0,65)
            ile_top, prog = (6, 0.55) if nr == 0 else (3, 0.65)
            top = sorted(wyniki.items(), key=lambda x: -x[1])[:ile_top]
            mx = top[0][1]
            for st, sc in top:
                if sc / mx >= prog:
                    lokalne[st].append((sc / mx * (waga_zdania if nr == 0 else 1.0), nr))

        nz = norm(zd)
        for s in jawne_tu:  # jawne ID potwierdzone treścią: nazwa techniki w zdaniu albo trafienie wyszukiwarki
            if s in lokalne or re.search(r"(?<![a-z0-9])" + re.escape(baza.nazwy_norm[s]) + r"(?![a-z0-9])", nz):
                agg[s]["potw_trescia"] = True
        for s, ns in lokalne.items():
            # najlepszy wynik + premia za zgodność niezależnych zapytań (max 1,3)
            n = min(1.3, max(x for x, _ in ns) + 0.2 * (len(ns) - 1))
            a = agg.setdefault(s, {"wynik": 0.0, "dowody": [], "najlepszy": 0.0})
            # źródła: hasła słownika, które trafiły technikę (samo zdanie liczy się tylko, gdy nic innego jej nie wskazało)
            nrs = {nr for _, nr in ns if nr > 0} or {0}
            a.setdefault("zrodla", set()).update((i, nr) for nr in nrs)
            a["wynik"] += n
            a["najlepszy"] = max(a["najlepszy"], n)
            a["dowody"].append(i)
            a["sw_potw"] = a.get("sw_potw", False) or s in potwierdzone
            a["potw_trescia"] = True

    # rodzic vs podtechnika (gdy wskazało je to samo hasło): bardziej szczegółowa wygrywa, gdy ma >=75% wyniku
    # rodzica; w przeciwnym razie zostaje rodzic, a słabsza podtechnika odpada
    usun = set()
    for st in agg:
        rod = baza.tech[st]["rodzic"]
        if rod in agg:
            for x in agg:
                if baza.tech[x]["rodzic"] != rod or not (agg[x]["zrodla"] & agg[rod]["zrodla"]):
                    continue  # rywalizują tylko techniki wskazane przez to samo hasło
                usun.add(rod if agg[x]["wynik"] >= 0.75 * agg[rod]["wynik"] else x)
    kandydaci = sorted(((st, x) for st, x in agg.items() if st not in usun), key=lambda y: -y[1]["wynik"])[:ile]

    wynik = []
    for s, a in kandydaci:
        t = baza.tech[s]
        wynik.append({
            "id": t["id"], "nazwa": t["nazwa"], "taktyki": t["taktyki"], "url": t["url"],
            "wynik": round(a["wynik"], 2), "obserwacje": sorted(set(a["dowody"])),
            "narzedzia": sorted(narzedzia.get(s, [])),
            "pewnosc": ocen_pewnosc(a, s in jawne),
            "detekcja": detekcja(baza, s, platforma), "mitygacje_wszystkie": mitygacje(baza, s), "mitygacje": [],
        })
    for x in wynik:
        st = baza.po_id_techniki[x["id"].upper()]
        if st in jawne and x["pewnosc"] == "średnia" and not agg[st].get("potw_trescia"):
            ostrzezenia.append({"typ": "jawne_id", "tekst": f"{x['id']}: ID podano w opisie bez potwierdzenia w jego treści, "
                                "więc pewność ograniczono do średniej."})
    niezlosliwy, rodzaje = kontekst_niezlosliwy([o for i, o in enumerate(obserwacje) if i not in instrukcje])
    if niezlosliwy and wynik:
        for x in wynik:
            x["pewnosc"] = "niska"
        ostrzezenia.append({"typ": "kontekst", "tekst": "Opis wygląda na działanie planowe lub niezłośliwe (oznaki: "
                            + ", ".join(rodzaje) + ") i nie zawiera oznak ataku; dopasowania mogą wynikać wyłącznie z "
                            "podobieństwa słów, więc obniżono je do niskiej pewności."})
    uporzadkuj_mitygacje(wynik)  # po ewentualnym obniżeniu pewności, bo pokrycie liczą tylko techniki główne
    return {"obserwacje": obserwacje, "techniki": wynik, "platforma": platforma, "ostrzezenia": ostrzezenia,
            "pominiete_instrukcje": instrukcje}


def _z_rodzicem(baza, s):
    t = baza.tech[s]
    return [s] + ([t["rodzic"]] if t["rodzic"] else [])


def detekcja(baza, s, platforma, maks=2):
    """Analityki z bazy; gdy podtechnika nie ma własnych, bierze z technik nadrzędnych."""
    for kand in _z_rodzicem(baza, s):
        wyb = []
        for nazwa_str, a in baza.analityki(kand):
            if platforma and not (PLATFORMY[platforma] & {p.lower() for p in a.get("x_mitre_platforms", [])}):
                continue
            zrodla = []
            for ref in a.get("x_mitre_log_source_references", []):
                z = f"{ref['name']} ({ref['channel']})" if ref.get("channel") else ref["name"]
                if z not in zrodla:
                    zrodla.append(z)
            wyb.append({
                "strategia": nazwa_str, "opis": pierwsze_zdanie(a.get("description", ""), 300),
                "platformy": a.get("x_mitre_platforms", []), "zrodla_logow": zrodla[:4],
            })
        if wyb:
            return wyb[:maks]
    return []


MAKS_MITYGACJI = 4  # ile mitygacji pokazywać przy pojedynczej technice


def mitygacje(baza, s):
    """PEŁNA lista mitygacji z bazy (bez powtórzeń nazw, w kolejności z bazy); dla podtechniki bez własnych bierze z rodzica.
    Wybór tego, co pokazać, robi uporzadkuj_mitygacje na całym zestawie technik raportu."""
    for kand in _z_rodzicem(baza, s):
        m = baza.tech[kand]["mit"]
        if m:
            wynik, widziane = [], set()
            for n, o in m:
                if n not in widziane:
                    widziane.add(n)
                    wynik.append({"nazwa": n, "opis": pierwsze_zdanie(o, 200)})
            return wynik
    return []


def pokrycie_mitygacji(tech):
    """nazwa mitygacji -> liczba technik głównych (pewność co najmniej średnia), które ona ogranicza."""
    return collections.Counter(n for x in tech if x["pewnosc"] != "niska"
                               for n in {m["nazwa"] for m in x["mitygacje_wszystkie"]})


def uporzadkuj_mitygacje(tech, maks=MAKS_MITYGACJI):
    """Ustawia x['mitygacje'] = najwyżej `maks` mitygacji z pełnej listy, wybranych wg liczby technik raportu, które ograniczają
    (wspólna mitygacja wygrywa z pozycją z początku listy w bazie); przy remisie zostaje kolejność z bazy.
    Wywoływać po ustaleniu końcowego zestawu technik i ich pewności."""
    pokrycie = pokrycie_mitygacji(tech)
    for x in tech:
        wszystkie = x["mitygacje_wszystkie"]
        kolejnosc = sorted(range(len(wszystkie)), key=lambda i: (-pokrycie[wszystkie[i]["nazwa"]], i))
        x["mitygacje"] = [wszystkie[i] for i in kolejnosc[:maks]]


def pl_liczba(n):
    return f"{n} {'technika' if n == 1 else 'techniki' if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else 'technik'}"


def taktyki_kolejno(tech):
    """Taktyki występujące w technikach, w kolejności łańcucha ataku."""
    return [t for t in KOLEJNOSC + ["defense-evasion"] if any(t in x["taktyki"] for x in tech)]


def wniosek_tekst(tech, liczba_obserwacji):
    """Jednoakapitowy wniosek (użyty w raporcie Markdown i DOCX)."""
    taktyki = taktyki_kolejno(tech)
    top3 = ", ".join(f"{x['id']} {x['nazwa']}" for x in tech[:3])
    return (f"Z {liczba_obserwacji} obserwacji zmapowano {pl_liczba(len(tech))} w {len(taktyki)} taktykach. "
            f"Najsilniejsze dopasowania: {top3}. "
            f"Prawdopodobny przebieg: {' → '.join(TAKTYKI_PL.get(t, t) for t in taktyki)}.")


def _niskie_md(niskie):
    if not niskie:
        return []
    L = ["## Do rozważenia (niska pewność, pominięte w łańcuchu ataku)", "",
         "Słabsze dopasowania tekstowe; sprawdź, czy opis incydentu je faktycznie potwierdza.", ""]
    L += [f"- [{x['id']}]({x['url']}) {x['nazwa']} (obserwacje: {', '.join(str(i + 1) for i in x['obserwacje'])})" for x in niskie]
    return L + [""]


def raport_md(baza, w):
    obs = w["obserwacje"]
    tech = [x for x in w["techniki"] if x["pewnosc"] != "niska"]
    niskie = [x for x in w["techniki"] if x["pewnosc"] == "niska"]
    L = ["# Raport: mapowanie incydentu na MITRE ATT&CK", ""]
    if w.get("klient"):
        L += [f"**Klient:** {w['klient']} · **Data:** {w['data']} · **Wersja:** v{w['wersja']} · "
              f"**Tryb:** {'AI (' + w['model'] + ')' if w.get('tryb') == 'ai' else 'offline'}", ""]
    L.append(f"*Baza: ATT&CK Enterprise v{baza.wersja} (technik: {len(baza.tech)}, ostatnia zmiana {baza.zmodyfikowano[:10]})"
             + (f", filtr platformy: {w['platforma']}" if w["platforma"] else "") + "*")
    L.append("")
    if w.get("ostrzezenia"):
        L += ["## Ostrzeżenia", ""] + [f"- {o['tekst']}" for o in w["ostrzezenia"]] + [""]
    if not tech:
        return "\n".join(L + ["**Wniosek:** brak wiarygodnych dopasowań. Dodaj konkretne zachowania, narzędzia lub artefakty (najlepiej też po angielsku).", ""]
                         + _niskie_md(niskie))

    taktyki = taktyki_kolejno(tech)
    L += ["## Wniosek", "", wniosek_tekst(tech, len(obs)), ""]
    if w.get("podsumowanie"):
        L += [f"**Podsumowanie (model {w['model']}):** {w['podsumowanie']}", ""]

    L += ["## Obserwacje", ""] + [f"{i + 1}. {o}" for i, o in enumerate(obs)] + [""]

    L += ["## Zmapowane techniki", "", "| Taktyka | ID | Nazwa | Obserwacje | Pewność |", "|---|---|---|---|---|"]
    for x in sorted(tech, key=lambda x: (min((KOLEJNOSC.index(t) for t in x["taktyki"] if t in KOLEJNOSC), default=99), -x["wynik"])):
        tk = " / ".join(TAKTYKI_PL.get(t, t) for t in x["taktyki"])
        L.append(f"| {tk} | [{x['id']}]({x['url']}) | {x['nazwa']} | {', '.join(str(i + 1) for i in x['obserwacje']) or '–'} | {x['pewnosc']} |")
    L.append("")

    L += ["## Łańcuch ataku (wg kolejności taktyk)", ""]
    for t in taktyki:
        ids = ", ".join(x["id"] for x in tech if t in x["taktyki"])
        L.append(f"- **{TAKTYKI_PL.get(t, t)}**: {ids}")
    L += ["", "## Szczegóły: detekcja i mitygacje", ""]
    for x in tech:
        L += [f"### {x['id']} {x['nazwa']} (pewność: {x['pewnosc']})", ""]
        if x.get("uzasadnienie"):
            zr = " (dodana przez model, spoza listy kandydatów)" if x.get("zrodlo") == "ai-dodatkowa" else ""
            L.append(f"- **Ocena modelu{zr}:** {x['uzasadnienie']}")
            if x.get("cytat"):
                L.append(f"- **Cytat z opisu:** „{x['cytat']}”")
            for u in x.get("uwagi", []):
                L.append(f"- **Uwaga:** {u}")
        elif x["obserwacje"]:
            L.append("- **Dowody:** " + "; ".join(f"[{i + 1}] „{obs[i][:110]}{'…' if len(obs[i]) > 110 else ''}”" for i in x["obserwacje"]))
        if x["narzedzia"]:
            L.append(f"- **Narzędzia z opisu powiązane z techniką w bazie:** {', '.join(x['narzedzia'])}")
        if x["detekcja"]:
            L.append("- **Detekcja:**")
            for d in x["detekcja"]:
                zr = f" Źródła logów: {', '.join(d['zrodla_logow'])}." if d["zrodla_logow"] else ""
                op = d["opis"] if d["opis"][-1:] in ".!?…" else d["opis"] + "."
                L.append(f"  - *{d['strategia']}* ({', '.join(d['platformy'])}): {op}{zr}")
        else:
            L.append("- **Detekcja:** brak strategii w bazie dla tej techniki.")
        if x["mitygacje"]:
            L.append("- **Mitygacje:**")
            L += [f"  - **{m['nazwa']}**: {m['opis']}" for m in x["mitygacje"]]
        L.append("")
    L += _niskie_md(niskie)
    if w.get("odrzucone"):
        L += ["## Odrzucone przez model", "", "Kandydaci z wyszukiwarki, których model nie uznał za potwierdzonych:", ""]
        L += [f"- {x['id']} {x['nazwa']}: {x['powod']}" for x in w["odrzucone"]] + [""]
    if w.get("pominiete"):
        L += [f"*Pominięte (model nie wydał decyzji albo ID spoza bazy): {', '.join(w['pominiete'])}*", ""]
    if w.get("tryb") == "ai":
        stopka = (f"Oceny wydał model {w['model']}; ID i nazwy zweryfikowano względem bazy, a cytaty względem opisu. "
                  "Model może się mylić, a raport wymaga weryfikacji przez analityka na podstawie logów i artefaktów.")
    else:
        stopka = ("Pewność jest heurystyczna (dopasowanie tekstowe do bazy ATT&CK). Raport wymaga weryfikacji przez analityka "
                  "na podstawie logów i artefaktów.")
    L += ["---", f"*{stopka}*"]
    return "\n".join(L)


def slug(nazwa):
    """Bezpieczna nazwa katalogu z nazwy klienta (bez polskich znaków, tylko a-z0-9-)."""
    s = re.sub(r"[^a-z0-9]+", "-", norm(nazwa)).strip("-")
    if not s:
        raise ValueError("nazwa klienta nie zawiera liter ani cyfr")
    return s[:60]


def zapisz_dla_klienta(baza, w, tekst, klient, korzen=None, pdf=False):
    """Zapisuje raport (MD), wersję dla klienta (DOCX, opcjonalnie PDF), warstwę Navigator i opis wejściowy w raporty/<klient>/RRRR-MM-DD-vN-*.
    Kolejne uruchomienia tego samego dnia dostają wyższy numer wersji (nic nie jest nadpisywane)."""
    kat = Path(RAPORTY if korzen is None else korzen) / slug(klient)
    kat.mkdir(parents=True, exist_ok=True)
    data = datetime.date.today().isoformat()
    n = 1
    while (kat / f"{data}-v{n}-raport.md").exists():
        n += 1
    baza_nazwy = kat / f"{data}-v{n}"
    w = {**w, "klient": klient.strip(), "data": data, "wersja": n}
    sciezki = {"raport": Path(f"{baza_nazwy}-raport.md"), "docx": Path(f"{baza_nazwy}-raport.docx"),
               "navigator": Path(f"{baza_nazwy}-navigator.json"), "opis": Path(f"{baza_nazwy}-opis.txt")}
    sciezki["raport"].write_text(raport_md(baza, w) + "\n", encoding="utf-8")
    sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I nie dodaje katalogu skryptu
    import raport_docx
    sciezki["docx"].write_bytes(raport_docx.buduj(baza, w))
    if pdf:  # PDF z tego samego DOCX przez LibreOffice; brak soffice nie przerywa zapisu pozostałych plików
        wynik_pdf = raport_docx.docx_do_pdf(sciezki["docx"])
        if wynik_pdf:
            sciezki["pdf"] = wynik_pdf
        else:
            print("[PDF] pominięto: brak LibreOffice (soffice) albo konwersja się nie powiodła; plik DOCX zapisano.", file=sys.stderr)
    sciezki["navigator"].write_text(json.dumps(warstwa_navigator(baza, w, f"{klient.strip()} {data}"), ensure_ascii=False, indent=1), encoding="utf-8")
    sciezki["opis"].write_text(tekst.strip() + "\n", encoding="utf-8")
    return sciezki


def warstwa_navigator(baza, w, nazwa="Mapowanie incydentu"):
    techniki = []
    for x in w["techniki"]:
        for t in x["taktyki"]:
            techniki.append({"techniqueID": x["id"], "tactic": t, "score": min(100, int(x["wynik"] * 40)),
                             "comment": f"pewność: {x['pewnosc']}; obserwacje: {', '.join(str(i + 1) for i in x['obserwacje'])}",
                             "enabled": True})
    return {"name": nazwa, "versions": {"attack": str(baza.wersja).split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack", "description": "Wygenerowane przez incydent_raport.py",
            "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 0, "maxValue": 100}, "techniques": techniki}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("opis", nargs="*", help="opis incydentu (albo -f / stdin)")
    p.add_argument("-f", "--plik")
    p.add_argument("-n", type=int, default=12, help="maks. liczba technik (domyślnie 12)")
    p.add_argument("--platforma", choices=sorted(PLATFORMY))
    p.add_argument("-o", "--wyjscie", help="zapisz raport do pliku")
    p.add_argument("--json", action="store_true", help="wynik w JSON zamiast Markdown")
    p.add_argument("--navigator", metavar="PLIK", help="zapisz warstwę dla ATT&CK Navigator")
    p.add_argument("--klient", metavar="NAZWA", help="zapisz w raporty/<klient>/RRRR-MM-DD-vN-* (raport MD, wersja DOCX i PDF dla klienta, Navigator, opis)")
    p.add_argument("--bez-pdf", action="store_true", help="z --klient: nie twórz PDF (domyślnie powstaje, jeśli jest LibreOffice)")
    p.add_argument("--tlumacz", action="store_true", help="z --klient: przetłumacz opisy detekcji i mitygacji z bazy ATT&CK na polski "
                   "(wysyła do modelu tylko publiczne teksty z bazy, nie opis klienta; używa --model)")
    p.add_argument("--ai", action="store_true", help="oceń kandydatów modelem (claude -p); wysyła opis do API Anthropic")
    p.add_argument("--model", default="sonnet", help="model dla --ai (domyślnie sonnet)")
    a = p.parse_args()

    if a.plik:
        tekst = Path(a.plik).read_text(encoding="utf-8")
    elif a.opis:
        tekst = " ".join(a.opis)
    elif not sys.stdin.isatty():
        tekst = sys.stdin.read()
    else:
        p.error("podaj opis, -f plik albo przekaż tekst na stdin")
    if not tekst.strip():
        p.error("pusty opis")
    if a.klient and (a.wyjscie or a.json or a.navigator):
        p.error("--klient zapisuje pliki sam; nie łącz z -o, --json ani --navigator")
    if a.tlumacz and not a.klient:
        p.error("--tlumacz wymaga --klient (tłumaczenie trafia do raportu DOCX/PDF)")
    if a.klient:
        try:
            slug(a.klient)
        except ValueError as e:
            p.error(str(e))

    baza = Baza()
    if a.ai:
        sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I nie dodaje katalogu skryptu
        import incydent_ai
        w0 = analizuj(baza, tekst, max(a.n, 30), a.platforma)  # szersza lista kandydatów dla modelu
        print(f"[AI] wysyłam opis i {len(w0['techniki'])} kandydatów do modelu {a.model}...", file=sys.stderr)
        try:
            w = incydent_ai.ocen(baza, tekst, w0, a.model)
        except RuntimeError as e:
            print(f"[AI] błąd: {e}. Zwracam wynik offline (bez oceny modelu).", file=sys.stderr)
            w = analizuj(baza, tekst, a.n, a.platforma)
    else:
        w = analizuj(baza, tekst, a.n, a.platforma)
    if a.tlumacz:
        sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I nie dodaje katalogu skryptu
        import tlumaczenie
        teksty = tlumaczenie.zbierz_teksty(w)
        print(f"[TŁUM] tłumaczę {len(teksty)} tekstów z bazy ATT&CK modelem {a.model} (opis klienta nie jest wysyłany)...", file=sys.stderr)
        try:
            slownik, z_cache, brak = tlumaczenie.tlumacz(teksty, a.model)
            w = {**w, "tlumaczenia": slownik, "tlumaczenie_model": a.model}
            print(f"[TŁUM] gotowe: {len(slownik)} tłumaczeń ({z_cache} z cache), pozostało po angielsku: {brak}", file=sys.stderr)
        except RuntimeError as e:
            print(f"[TŁUM] błąd: {e}. Części z bazy ATT&CK zostaną po angielsku.", file=sys.stderr)
    if a.klient:
        for rodzaj, sc in zapisz_dla_klienta(baza, w, tekst, a.klient, pdf=not a.bez_pdf).items():
            print(f"{rodzaj:<10}{sc}")
        return
    if a.navigator:
        Path(a.navigator).write_text(json.dumps(warstwa_navigator(baza, w), ensure_ascii=False, indent=1), encoding="utf-8")
    wyj = json.dumps(w, ensure_ascii=False, indent=1) if a.json else raport_md(baza, w)
    if a.wyjscie:
        Path(a.wyjscie).write_text(wyj + "\n", encoding="utf-8")
        print(f"Zapisano: {a.wyjscie}")
    else:
        print(wyj)


if __name__ == "__main__":
    main()
