#!/usr/bin/env python3
"""Baza wiedzy do audytów: CAPEC, CWE, CVE (CISA KEV offline + NVD po ID), MITRE D3FEND (API + cache) i aspekty bezpieczeństwa.

Użycie (zawsze `python3 -I`, wyniki w Markdown; --json dla maszynowego):
  baza_wiedzy.py --techniki T1566.001,T1078          # dla każdej techniki ATT&CK: wzorce ataku CAPEC, słabości CWE, środki obronne D3FEND
  baza_wiedzy.py --cwe 502,798                       # opisy słabości CWE
  baza_wiedzy.py --cve CVE-2021-44228                # szczegóły CVE (KEV offline, potem NVD po ID); tylko ID jest wysyłane do NVD
  baza_wiedzy.py --szukaj-kev "Fortinet VPN"         # szukanie w katalogu CISA KEV (offline) po dostawcy/produkcie/nazwie
  baza_wiedzy.py --d3fend D3-MFA                     # definicja środka obronnego D3FEND (offline)
  baza_wiedzy.py --status-danych [--maks-dni 7]      # odświeża bazy starsze niż N dni i wypisuje wersje wszystkich baz (linia do sekcji 15 audytu)
  baza_wiedzy.py --aktualizuj                        # pobranie świeżych CAPEC, CWE, CISA KEV, D3FEND i ATT&CK do dane/

Prywatność: na zewnątrz trafiają wyłącznie publiczne identyfikatory (ID techniki ATT&CK do API D3FEND, ID CVE do NVD).
Opis incydentu nigdy nie jest wysyłany.
"""
import argparse
import datetime
import functools
import io
import json
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I nie dodaje katalogu skryptu
from wspolne import DANE

CACHE_D3 = DANE / "cache-d3fend"
POBIERZ = {
    "capec.xml": "https://capec.mitre.org/data/xml/capec_latest.xml",
    "cwe.xml": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    "cisa-kev.json": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "d3fend.json": "https://d3fend.mitre.org/ontologies/d3fend.json",
    "enterprise-attack.json": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
}
TAKTYKI_D3 = ["Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"]


def http(url, timeout=40):
    req = urllib.request.Request(url, headers={"User-Agent": "baza-wiedzy/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def ns_z(root):
    return {"n": root.tag.split("}")[0].strip("{")}


def tekst(el):
    return re.sub(r"\s+", " ", "".join(el.itertext())).strip() if el is not None else ""


def xml_korzen(plik):
    """(korzeń, przestrzeń nazw) pliku XML z dane/ albo (None, None), gdy pliku brak."""
    p = DANE / plik
    if not p.exists():
        return None, None
    root = ET.parse(p).getroot()
    return root, ns_z(root)


def json_baza(plik, domyslnie):
    """Plik JSON z dane/ albo wartość domyślna, gdy pliku brak."""
    p = DANE / plik
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else domyslnie


# ---------- CWE ----------
@functools.cache
def cwe_baza():
    root, ns = xml_korzen("cwe.xml")
    if root is None:
        return {}
    return {w.get("ID"): {
        "id": w.get("ID"), "nazwa": w.get("Name"), "abstrakcja": w.get("Abstraction"),
        "opis": tekst(w.find("n:Description", ns))[:400], "sprzetowa": _cwe_sprzetowa(w, ns),
    } for w in root.iter("{%s}Weakness" % ns["n"])}


def _cwe_sprzetowa(w, ns):
    """Słabość sprzętowa wg danych CWE: któraś technologia (Name/Class) zawiera 'hardware' albo 'system on chip'."""
    for t in w.findall("n:Applicable_Platforms/n:Technology", ns):
        opis = ((t.get("Name") or "") + " " + (t.get("Class") or "")).lower()
        if "hardware" in opis or "system on chip" in opis:
            return True
    return False


def cwe_nazwa(i):
    i = re.sub(r"\D", "", str(i))
    return cwe_baza().get(i, {}).get("nazwa", "(brak w bazie CWE)")


# ---------- CAPEC ----------
@functools.cache
def capec_baza():
    """Zwraca (wzorce_po_id, indeks_technika_ATTACK -> [id CAPEC])."""
    wzorce, po_tech = {}, {}
    root, ns = xml_korzen("capec.xml")
    if root is None:
        return wzorce, po_tech
    for a in root.iter("{%s}Attack_Pattern" % ns["n"]):
        if a.get("Status") == "Deprecated":
            continue
        i = a.get("ID")
        wzorce[i] = {
            "id": i, "nazwa": a.get("Name"), "abstrakcja": a.get("Abstraction"),
            "prawdopodobienstwo": tekst(a.find("n:Likelihood_Of_Attack", ns)),
            "dotkliwosc": tekst(a.find("n:Typical_Severity", ns)),
            "opis": tekst(a.find("n:Description", ns))[:300],
            "cwe": [w.get("CWE_ID") for w in a.findall("n:Related_Weaknesses/n:Related_Weakness", ns)],
        }
        for m in a.findall("n:Taxonomy_Mappings/n:Taxonomy_Mapping", ns):
            if m.get("Taxonomy_Name") == "ATTACK":
                po_tech.setdefault("T" + (m.find("n:Entry_ID", ns).text or "").strip(), []).append(i)
    return wzorce, po_tech


def capec_dla_techniki(tid):
    wzorce, po_tech = capec_baza()
    wynik, widziane = [], set()
    for t, rodzic in ((tid, False), (tid.split(".")[0], True)):
        if rodzic and t == tid:
            continue
        for i in po_tech.get(t, []):
            if i not in widziane:
                widziane.add(i)
                w = dict(wzorce[i])
                w["dopasowanie"] = "nadrzędna technika " + t if rodzic else "bezpośrednie"
                wynik.append(w)
    return wynik


# ---------- D3FEND ----------
def d3fend_dla_techniki(tid, maks=8):
    """Środki obronne D3FEND dla techniki ATT&CK: API (publiczne ID) z cache w dane/cache-d3fend/."""
    CACHE_D3.mkdir(exist_ok=True)
    plik = CACHE_D3 / (re.sub(r"[^A-Za-z0-9.]", "", tid) + ".json")
    surowe = None
    if plik.exists():
        try:
            surowe = json.loads(plik.read_text(encoding="utf-8"))
        except ValueError:
            surowe = None
    if surowe is None:
        try:
            surowe = json.loads(http(f"https://d3fend.mitre.org/api/offensive-technique/attack/{tid}.json"))
            plik.write_text(json.dumps(surowe), encoding="utf-8")
        except (urllib.error.URLError, ValueError, OSError) as e:
            return None, f"API D3FEND niedostępne: {e}"
    agg = {}
    for b in surowe.get("off_to_def", {}).get("results", {}).get("bindings", []):
        g = lambda k: b.get(k, {}).get("value", "")
        i = g("def_tech_id")
        if not i:
            continue
        r = agg.setdefault(i, {"id": i, "nazwa": g("def_tech_label"), "taktyka": g("def_tactic_label"), "artefakty": set()})
        if g("def_artifact_label"):
            r["artefakty"].add(g("def_artifact_label"))
    wynik = sorted(agg.values(), key=lambda r: (TAKTYKI_D3.index(r["taktyka"]) if r["taktyka"] in TAKTYKI_D3 else 99, -len(r["artefakty"]), r["id"]))
    # po najwyżej `maks` na taktykę, żeby nie zdominowała jedna
    licznik, wyb = {}, []
    for r in wynik:
        k = r["taktyka"]
        licznik[k] = licznik.get(k, 0) + 1
        if licznik[k] <= maks // 2:
            wyb.append({**r, "artefakty": sorted(r["artefakty"])[:3]})
    return wyb, None


@functools.cache
def d3fend_baza():
    return {g["d3f:d3fend-id"]: {"id": g["d3f:d3fend-id"], "nazwa": g.get("rdfs:label", ""), "definicja": g.get("d3f:definition", "")}
            for g in json_baza("d3fend.json", {}).get("@graph", []) if "d3f:d3fend-id" in g}


def d3fend_definicja(did):
    return d3fend_baza().get(did.upper())


# ---------- CVE ----------
def kev_baza():
    return json_baza("cisa-kev.json", {}).get("vulnerabilities", [])


def cve_szczegoly(cid):
    cid = cid.upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cid):
        return {"id": cid, "blad": "niepoprawny format ID CVE"}
    wynik = {"id": cid, "kev": None, "nvd": None}
    for v in kev_baza():
        if v.get("cveID") == cid:
            wynik["kev"] = {k: v.get(k) for k in ("vendorProject", "product", "vulnerabilityName", "dateAdded", "dueDate",
                                                  "knownRansomwareCampaignUse", "cwes", "requiredAction")}
            break
    try:
        d = json.loads(http(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cid}"))
        c = d["vulnerabilities"][0]["cve"] if d.get("vulnerabilities") else None
        if c:
            opis = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
            met = None
            for klucz in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if c.get("metrics", {}).get(klucz):
                    m = c["metrics"][klucz][0]["cvssData"]
                    met = {"wersja": klucz[-3:], "wynik": m.get("baseScore"), "poziom": m.get("baseSeverity") or c["metrics"][klucz][0].get("baseSeverity"), "wektor": m.get("vectorString")}
                    break
            cwes = [x["value"] for w in c.get("weaknesses", []) for x in w.get("description", []) if x.get("value", "").startswith("CWE-")]
            wynik["nvd"] = {"opis": opis[:500], "cvss": met, "cwe": cwes, "opublikowano": c.get("published", "")[:10]}
        else:
            wynik["nvd"] = {"blad": "nie znaleziono w NVD"}
    except (urllib.error.URLError, ValueError, OSError, KeyError) as e:
        wynik["nvd"] = {"blad": f"NVD niedostępne: {e}"}
    return wynik


def szukaj_kev(zapytanie, ile=10):
    slowa = [w.lower() for w in re.findall(r"\w+", zapytanie) if len(w) > 1]
    wyniki = []
    for v in kev_baza():
        tekst_v = " ".join(str(v.get(k, "")) for k in ("vendorProject", "product", "vulnerabilityName")).lower()
        punkty = sum(tekst_v.count(w) for w in slowa)
        if slowa and all(w in tekst_v for w in slowa):
            punkty += 10
        if punkty:
            wyniki.append((punkty, v))
    wyniki.sort(key=lambda x: (-x[0], x[1].get("dateAdded", "")))
    return [v for _, v in wyniki[:ile]]


# ---------- wyjście ----------
def md_tab(naglowki, wiersze):
    def c(x):
        return str(x).replace("|", "/").replace("\n", " ")
    return "\n".join(["| " + " | ".join(naglowki) + " |", "|" + "---|" * len(naglowki)] +
                     ["| " + " | ".join(c(x) for x in w) + " |" for w in wiersze])


def raport_technik(techniki, json_out):
    wynik = {}
    for t in techniki:
        t = t.strip().upper()
        capec = capec_dla_techniki(t)
        cwe_ids = []
        for p in capec:
            for c in p["cwe"]:
                if c not in cwe_ids:
                    cwe_ids.append(c)
        d3, blad = d3fend_dla_techniki(t)
        zrodlo_d3 = t
        if not d3 and "." in t:  # podtechnika bez środków: użyj środków techniki nadrzędnej i zaznacz to w raporcie
            rodzic = t.split(".")[0]
            d3_rodzica, blad_rodzica = d3fend_dla_techniki(rodzic)
            if d3_rodzica:
                d3, blad, zrodlo_d3 = d3_rodzica, None, rodzic
        # CWE sprzętowe (np. rejestry układów) nie dotyczą ataków na dane i oprogramowanie: pomijane, gdy są inne CWE
        cwe_wszystkie = [c for c in cwe_ids if c in cwe_baza()] + [c for c in cwe_ids if c not in cwe_baza()]
        cwe_prog = [c for c in cwe_wszystkie if not cwe_baza().get(c, {}).get("sprzetowa")]
        cwe_uzyte = cwe_prog or cwe_wszystkie
        pominiete_sprz = len(cwe_wszystkie) - len(cwe_prog) if cwe_prog else 0
        wynik[t] = {"capec": capec, "cwe": [{"id": "CWE-" + c, "nazwa": cwe_nazwa(c)} for c in cwe_uzyte[:8]],
                    "cwe_pominiete_sprzetowe": pominiete_sprz, "d3fend": d3, "d3fend_blad": blad, "d3fend_zrodlo": zrodlo_d3}
    if json_out:
        return json.dumps(wynik, ensure_ascii=False, indent=1)
    out = []
    for t, w in wynik.items():
        out.append(f"### {t}")
        if w["capec"]:
            out.append("**CAPEC (wzorce ataku):**\n" + md_tab(["ID", "Nazwa", "Dotkliwość", "Prawdopodobieństwo", "Dopasowanie"],
                       [[f"CAPEC-{p['id']}", p["nazwa"], p["dotkliwosc"] or "-", p["prawdopodobienstwo"] or "-", p["dopasowanie"]] for p in w["capec"][:6]]))
        else:
            out.append("**CAPEC:** brak mapowania na tę technikę w CAPEC")
        if w["cwe"]:
            out.append("**CWE (powiązane słabości, z CAPEC):**\n" + md_tab(["ID", "Nazwa"], [[c["id"], c["nazwa"]] for c in w["cwe"]]))
            if w["cwe_pominiete_sprzetowe"]:
                out.append(f"(Pominięto {w['cwe_pominiete_sprzetowe']} CWE dotyczących sprzętu/układów; nie odnoszą się do danych ani oprogramowania.)")
        else:
            out.append("**CWE:** brak powiązań (technika behawioralna, bez konkretnej słabości w oprogramowaniu)")
        if w["d3fend"]:
            zr = w["d3fend_zrodlo"]
            out.append(f"**D3FEND (środki obronne{'' if zr == t else ', z techniki nadrzędnej ' + zr + ': dla ' + t + ' D3FEND nie podaje własnych'}):**\n" + md_tab(["ID", "Nazwa", "Taktyka obrony", "Artefakty"],
                       [[d["id"], d["nazwa"], d["taktyka"], ", ".join(d["artefakty"])] for d in w["d3fend"]]))
        else:
            out.append("**D3FEND:** " + (w["d3fend_blad"] or "brak środków dla tej techniki"))
        out.append("")
    return "\n".join(out)


def aktualizuj():
    DANE.mkdir(exist_ok=True)
    for plik, url in POBIERZ.items():
        dane = http(url, timeout=120)
        if plik == "cwe.xml":
            z = zipfile.ZipFile(io.BytesIO(dane))
            dane = z.read(next(n for n in z.namelist() if n.endswith(".xml")))
        if plik == "d3fend.json" and "@graph" not in json.loads(dane):
            raise ValueError("pobrany d3fend.json nie zawiera @graph; plik nie został nadpisany")
        if plik == "enterprise-attack.json" and not any(o.get("type") == "attack-pattern" for o in json.loads(dane).get("objects", [])):
            raise ValueError("pobrany enterprise-attack.json nie zawiera technik; plik nie został nadpisany")
        (DANE / plik).write_bytes(dane)
        print("zapisano", plik, len(dane))
    for f in CACHE_D3.glob("*.json"):
        f.unlink()
    print("wyczyszczono cache D3FEND")


def _wersje_danych():
    """Wersje i daty pobrania lokalnych baz: {nazwa: (wersja/opis, data pobrania, wiek w dniach)}."""
    teraz = time.time()
    wyniki = {}

    def wiek(plik):
        m = (DANE / plik).stat().st_mtime
        return datetime.date.fromtimestamp(m).isoformat(), int((teraz - m) // 86400)

    for nazwa, plik in [("ATT&CK Enterprise", "enterprise-attack.json"), ("CAPEC", "capec.xml"), ("CWE", "cwe.xml"),
                        ("CISA KEV", "cisa-kev.json"), ("D3FEND", "d3fend.json")]:
        if not (DANE / plik).exists():
            wyniki[nazwa] = ("brak pliku", "-", None)
            continue
        data, dni = wiek(plik)
        opis = "?"
        try:
            if plik == "enterprise-attack.json":
                k = next(o for o in json.loads((DANE / plik).read_text(encoding="utf-8"))["objects"] if o.get("type") == "x-mitre-collection")
                opis = "v" + k.get("x_mitre_version", "?")
            elif plik in ("capec.xml", "cwe.xml"):
                kor = ET.parse(DANE / plik).getroot()
                opis = f"v{kor.get('Version', '?')} ({kor.get('Date', '?')})"
            elif plik == "cisa-kev.json":
                k = json.loads((DANE / plik).read_text(encoding="utf-8"))
                opis = f"katalog {k.get('catalogVersion', '?')}"
            else:
                opis = "ontologia z pliku (bez numeru wersji)"
        except (ValueError, OSError, StopIteration, ET.ParseError):
            opis = "nie udało się odczytać wersji"
        wyniki[nazwa] = (opis, data, dni)
    return wyniki


def status_danych(maks_dni):
    """Sprawdza wiek baz; jeśli któraś jest starsza niż maks_dni (lub brakuje), odświeża całość. Wypisuje gotową linię do sekcji 15 audytu."""
    w = _wersje_danych()
    stare = [n for n, (_, _, d) in w.items() if d is None or d > maks_dni]
    ostrzezenie = ""
    if stare:
        print(f"Bazy starsze niż {maks_dni} dni lub brakujące: {', '.join(stare)}; odświeżam.", file=sys.stderr)
        try:
            aktualizuj()
        except (urllib.error.URLError, ValueError, OSError, zipfile.BadZipFile) as e:
            ostrzezenie = f" UWAGA: odświeżenie nie powiodło się ({e}); użyto danych sprzed {', '.join(stare)}."
        w = _wersje_danych()
    czesci = [f"{n} {o}, pobrano {d}" for n, (o, d, _) in w.items()]
    print("Wersje baz: " + "; ".join(czesci) + "." + ostrzezenie)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--techniki", help="ID technik ATT&CK po przecinku")
    p.add_argument("--cwe", help="ID CWE po przecinku")
    p.add_argument("--cve", help="ID CVE po przecinku")
    p.add_argument("--szukaj-kev", metavar="ZAPYTANIE")
    p.add_argument("--d3fend", metavar="ID")
    p.add_argument("--aktualizuj", action="store_true")
    p.add_argument("--status-danych", action="store_true", help="odświeża bazy starsze niż --maks-dni i wypisuje ich wersje (do sekcji 15 audytu)")
    p.add_argument("--maks-dni", type=int, default=7, help="maksymalny wiek baz w dniach dla --status-danych (domyślnie 7)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.status_danych:
        return status_danych(a.maks_dni)
    if a.aktualizuj:
        return aktualizuj()
    if a.techniki:
        print(raport_technik(a.techniki.split(","), a.json))
    if a.cwe:
        for c in a.cwe.split(","):
            i = re.sub(r"\D", "", c)
            w = cwe_baza().get(i)
            print(f"CWE-{i}: {w['nazwa']} [{w['abstrakcja']}]\n{w['opis']}\n" if w else f"CWE-{i}: nie znaleziono\n")
    if a.cve:
        for c in a.cve.split(","):
            r = cve_szczegoly(c.strip())
            print(json.dumps(r, ensure_ascii=False, indent=1) if a.json else md_cve(r))
            time.sleep(0.7)
    if a.szukaj_kev:
        for v in szukaj_kev(a.szukaj_kev):
            print(f"{v['cveID']} | {v['vendorProject']} {v['product']} | {v['vulnerabilityName']} | dodano {v['dateAdded']} | ransomware: {v.get('knownRansomwareCampaignUse')}")
    if a.d3fend:
        d = d3fend_definicja(a.d3fend)
        print(f"{d['id']} {d['nazwa']}\n{d['definicja']}" if d else "nie znaleziono")
    if not any([a.techniki, a.cwe, a.cve, a.szukaj_kev, a.d3fend]):
        p.print_help()


def md_cve(r):
    l = [f"### {r['id']}"]
    if r.get("blad"):
        return l[0] + "\n" + r["blad"] + "\n"
    k, n = r.get("kev"), r.get("nvd") or {}
    if k:
        l.append(f"- CISA KEV: tak ({k['vendorProject']} {k['product']}), dodano {k['dateAdded']}, termin {k['dueDate']}, użycie w ransomware: {k['knownRansomwareCampaignUse']}")
    else:
        l.append("- CISA KEV: nie (brak na liście znanych wykorzystywanych podatności)")
    if n.get("blad"):
        l.append("- NVD: " + n["blad"])
    else:
        c = n.get("cvss")
        l.append(f"- CVSS: {c['wynik']} {c['poziom']} (v{c['wersja']}) {c['wektor']}" if c else "- CVSS: brak")
        l.append(f"- CWE: {', '.join(f'{x} ({cwe_nazwa(x)})' for x in n.get('cwe', [])) or 'brak'}")
        l.append(f"- Opis: {n.get('opis', '')}")
    return "\n".join(l) + "\n"


if __name__ == "__main__":
    main()
