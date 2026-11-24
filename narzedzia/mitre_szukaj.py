#!/usr/bin/env python3
"""Wyszukiwarka technik MITRE ATT&CK (lokalna kopia STIX) pod kątem objawów incydentów.

Użycie (szukanie po opisie objawów: ../mitre.sh -s "opis" albo mitre-incydent-raport/incydent.sh):
  mitre_szukaj.py --id T1486                               # szczegóły techniki
  mitre_szukaj.py --taktyka persistence                    # lista technik taktyki
  mitre_szukaj.py --uzywane-przez T1048.003                # grupy i oprogramowanie używające techniki
                                                           # (technika nadrzędna obejmuje podtechniki)
  mitre_szukaj.py --grupa APT38                            # techniki grupy/oprogramowania (nazwa, alias lub ID)
  mitre_szukaj.py --zapisz-pdf temat < audyt.md            # audyt (Markdown ze stdin) -> PDF i plik Word (.docx) w audtyt/ (źródło .md nie jest zapisywane)
                                                           # nazwa RRRR-MM-DD-temat.pdf, bez nadpisywania
"""
import argparse
import datetime
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I nie dodaje katalogu skryptu
from wspolne import DANE, KAT, wiersze_tabeli

OUT = str(KAT / "audtyt")
CSS = """
body{font-family:'Liberation Sans',Arial;font-size:10pt;}
h1{font-size:18pt;color:#1a3a5c;border-bottom:2px solid #1a3a5c;}
h2{font-size:13pt;color:#1a3a5c;margin-top:14pt;}
table{border-collapse:collapse;width:100%;margin:6pt 0;}
th{background:#1a3a5c;color:#fff;border:1px solid #888;padding:3pt;font-size:9pt;}
td{border:1px solid #888;padding:3pt;font-size:9pt;vertical-align:top;}
p.li{margin:2pt 0 2pt 12pt;}
code{font-family:'DejaVu Sans Mono';font-size:8.5pt;}
"""

def inline(t):
    t = html.escape(t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    return re.sub(r"`(.+?)`", r"<code>\1</code>", t)

KROTKIE = []  # dla kolejnych tabel dokumentu: True, jeśli (szacunkowo) mieści się na jednej stronie


def tabela_html(rows):
    """Tabela z atrybutami HTML (LibreOffice ignoruje CSS border/padding): obramowanie, szerokości kolumn
    proporcjonalne do treści, wyrównanie do góry, bez odstępów akapitów w komórkach."""
    n = max(len(r) for r in rows)
    rows = [r + [""] * (n - len(r)) for r in rows]
    # waga kolumny: długość najdłuższego słowa i średnia długość tekstu (z ograniczeniem), by wąskie kolumny (ID, Nr) nie rozciągały się
    wagi = []
    for k in range(n):
        teksty = [r[k] for r in rows]
        dl = max(len(t) for t in teksty)
        sr = sum(len(t) for t in teksty) / len(teksty)
        dlug_slowo = max((len(w) for t in teksty for w in t.split()), default=1)
        wagi.append(max(dlug_slowo * 1.2, min(dl, 40) * 0.5 + sr * 0.5, 4))
    suma = sum(wagi)
    proc = [max(6, round(100 * w / suma)) for w in wagi]
    # szacunek wysokości w liniach: zawinięcie tekstu wg szerokości kolumny (ok. 1,15 znaku na 1% szerokości przy 9 pt)
    linie = 0
    for r in rows:
        linie += max(-(-max(len(c), 1) // max(1, int(proc[k] * 1.15))) for k, c in enumerate(r)) + 1
    KROTKIE.append(linie <= 42)
    out = ['<table border="1" cellpadding="4" cellspacing="0" width="100%" bordercolor="#888888" style="border-collapse:collapse">']
    for i, r in enumerate(rows):
        if i == 0:
            out.append("<thead><tr>" + "".join(
                f'<th width="{proc[k]}%" bgcolor="#1a3a5c" align="left" valign="top"><font color="#ffffff" size="2"><b>{inline(c)}</b></font></th>'
                for k, c in enumerate(r)) + "</tr></thead><tbody>")
        else:
            out.append('<tr style="page-break-inside:avoid">' + "".join(
                f'<td width="{proc[k]}%" valign="top" style="font-size:9pt">{inline(c)}</td>' for k, c in enumerate(r)) + "</tr>")
    out.append("</tbody>")
    out.append("</table><br>")
    return "".join(out)


def to_html(md):
    KROTKIE.clear()
    lines, out, i = md.split("\n"), [], 0
    while i < len(lines):
        l = lines[i]
        if l.startswith("|"):
            j = i
            while j < len(lines) and lines[j].startswith("|"):
                j += 1
            out.append(tabela_html(wiersze_tabeli(lines[i:j])))
            i = j
            continue
        m = re.match(r"(#+) (.*)", l)
        if m:
            out.append(f"<h{len(m.group(1))}>{inline(m.group(2))}</h{len(m.group(1))}>")
        elif re.match(r"\s*(\d+\.|[-*]) ", l):
            out.append("<p class='li'>" + inline(l.strip()) + "</p>")
        elif l.strip():
            out.append("<p>" + inline(l) + "</p>")
        i += 1
    return f"<html><head><meta charset='utf-8'><style>{CSS}</style></head><body>{''.join(out)}</body></html>"


def trzymaj_z_tabela(xml, glebokosc=2):
    """Akapity (do `glebokosc` kolejnych) bezpośrednio przed tabelą dostają „trzymaj z następnym”, a razem z nimi, przez styl nagłówka,
    także nagłówek sekcji. Bez tego krótka tabela (której nie wolno dzielić) przechodzi w całości na następną stronę,
    a nagłówek i zdanie wprowadzające zostają same na dole poprzedniej. Zwraca (xml, definicje nowych stylów)."""
    sekcja = re.search(r"<office:automatic-styles>.*?</office:automatic-styles>", xml, re.S)
    wlasne = set(re.findall(r'<style:style style:name="([^"]+)" style:family="paragraph"', sekcja.group(0) if sekcja else ""))
    uzyte = set()

    def zamien(m):
        znacznik, nazwa, reszta, tresc = m.group(1), m.group(2), m.group(3), m.group(4)
        if nazwa in wlasne or nazwa.startswith("KeepNext_"):   # style własne dokumentu nie mają jawnego rodzica do dziedziczenia
            return m.group(0)
        uzyte.add(nazwa)
        return f'<text:{znacznik} text:style-name="KeepNext_{nazwa}"{reszta}>{tresc}</text:{znacznik}>'

    # akapit/nagłówek zaraz przed tabelą albo przed już oznaczonym akapitem (łańcuch o długości `glebokosc`)
    wzorzec = re.compile(r'<text:(p|h) text:style-name="([^"]+)"([^>/]*)>((?:(?!</text:(?:p|h)>).)*)</text:\1>'
                         r'(?=<table:table |<text:[ph] text:style-name="KeepNext_)', re.S)
    for _ in range(glebokosc):
        xml = wzorzec.sub(zamien, xml)
    definicje = "".join(f'<style:style style:name="KeepNext_{n}" style:family="paragraph" style:parent-style-name="{n}">'
                        '<style:paragraph-properties fo:keep-with-next="always"/></style:style>' for n in sorted(uzyte))
    return xml, definicje


def zapisz_pdf(temat):
    slug = re.sub(r"[^a-z0-9-]+", "-", temat.lower()).strip("-") or "audyt"
    md = sys.stdin.read()
    if not md.strip():
        sys.exit("Pusty audyt na stdin.")
    os.makedirs(OUT, exist_ok=True)
    base = f"{datetime.date.today():%Y-%m-%d}-{slug}"
    dst, n = os.path.join(OUT, base + ".pdf"), 1
    while os.path.exists(dst):
        n += 1
        dst = os.path.join(OUT, f"{base}-{n}.pdf")
    with tempfile.TemporaryDirectory() as tmp:
        h = os.path.join(tmp, "audyt.html")
        open(h, "w", encoding="utf-8").write(to_html(md))
        # HTML -> ODT (LibreOffice), w ODT wiersze tabel dostają keep-together (nie łamią się między stronami),
        # nagłówki tabel są powtarzane na kolejnych stronach (thead), potem ODT -> PDF
        subprocess.run(["libreoffice", "--headless", "--infilter=HTML (StarWriter)", "--convert-to", "odt:writer8",
                        "--outdir", tmp, h], check=True, capture_output=True)
        odt = os.path.join(tmp, "audyt.odt")
        nowy = os.path.join(tmp, "audyt2.odt")
        with zipfile.ZipFile(odt) as zin, zipfile.ZipFile(nowy, "w") as zout:
            for it in zin.infolist():
                dane = zin.read(it.filename)
                if it.filename == "content.xml":
                    x = dane.decode("utf-8")
                    x = x.replace("</office:automatic-styles>",
                                  '<style:style style:name="WierszKeep" style:family="table-row">'
                                  '<style:table-row-properties fo:keep-together="always"/></style:style></office:automatic-styles>', 1)
                    x = x.replace("<table:table-row>", '<table:table-row table:style-name="WierszKeep">')
                    x, nowe_style = trzymaj_z_tabela(x)       # nagłówek i wprowadzenie nie zostają same na dole strony, gdy tabela przechodzi dalej
                    x = x.replace("</office:automatic-styles>", nowe_style + "</office:automatic-styles>", 1)
                    # tabela mieszcząca się na jednej stronie nie jest dzielona (przechodzi w całości na następną stronę);
                    # dłuższa niż strona dzieli się między wierszami, z powtórzonym nagłówkiem na każdej stronie
                    def blokuj(m):
                        n = int(m.group(2)) - 1
                        if n < len(KROTKIE) and KROTKIE[n]:
                            return m.group(1) + ' style:may-break-between-rows="false"'
                        return m.group(1)
                    x = re.sub(r'(<style:style style:name="Table(\d+)" style:family="table"[^>]*>\s*<style:table-properties)', blokuj, x)
                    dane = x.encode("utf-8")
                zout.writestr(it, dane, compress_type=zipfile.ZIP_STORED if it.filename == "mimetype" else zipfile.ZIP_DEFLATED)
        subprocess.run(["libreoffice", "--headless", "--convert-to", "pdf:writer_pdf_Export", "--outdir", tmp, nowy],
                       check=True, capture_output=True)
        os.replace(os.path.join(tmp, "audyt2.pdf"), os.path.join(tmp, "audyt.pdf"))
        shutil.move(os.path.join(tmp, "audyt.pdf"), dst)
        # plik Word z tego samego HTML (obok PDF); jego brak nie unieważnia audytu, bo PDF jest podstawowym wynikiem
        try:
            subprocess.run(["libreoffice", "--headless", "--infilter=HTML (StarWriter)", "--convert-to", "docx:MS Word 2007 XML",
                            "--outdir", tmp, h], check=True, capture_output=True, timeout=180)
            shutil.move(os.path.join(tmp, "audyt.docx"), str(Path(dst).with_suffix(".docx")))
        except (subprocess.SubprocessError, OSError) as e:
            print(f"Uwaga: nie utworzono pliku Word ({e}); PDF jest zapisany.", file=sys.stderr)
    print(dst)


def wczytaj():
    obj = json.loads((DANE / "enterprise-attack.json").read_text(encoding="utf-8"))["objects"]
    tech = []
    for o in obj:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((e for e in o.get("external_references", []) if e.get("source_name") == "mitre-attack"), {})
        tech.append({
            "id": ext.get("external_id", "?"),
            "nazwa": o["name"],
            "opis": o.get("description", ""),
            "taktyki": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
            "detekcja": o.get("x_mitre_detection", ""),
            "url": ext.get("url", ""),
        })
    return tech


def _obiekty():
    """Obiekty STIX (bez wycofanych) i słownik id -> (ID ATT&CK, nazwa, typ, aliasy)."""
    obj = json.loads((DANE / "enterprise-attack.json").read_text(encoding="utf-8"))["objects"]
    opis = {}
    for o in obj:
        if o.get("type") not in ("attack-pattern", "intrusion-set", "malware", "tool") \
                or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((e for e in o.get("external_references", []) if e.get("source_name") == "mitre-attack"), {})
        opis[o["id"]] = (ext.get("external_id", "?"), o["name"], o["type"], o.get("x_mitre_aliases") or o.get("aliases") or [])
    return obj, opis


TYP = {"intrusion-set": "grupa", "malware": "malware", "tool": "narzędzie"}


def uzywane_przez(tid):
    """Grupy i oprogramowanie używające techniki (relacje 'uses'); nadrzędna obejmuje podtechniki."""
    obj, opis = _obiekty()
    cele = {k for k, v in opis.items() if v[2] == "attack-pattern"
            and (v[0].upper() == tid.upper() or v[0].upper().startswith(tid.upper() + "."))}
    if not cele:
        sys.exit("Nie znaleziono techniki")
    wyniki = {}
    for o in obj:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and o["target_ref"] in cele \
                and o["source_ref"] in opis and opis[o["source_ref"]][2] in TYP:
            wyniki.setdefault(o["source_ref"], set()).add(opis[o["target_ref"]][0])
    print(f"{tid.upper()}: {len(wyniki)} grup/programów (relacje z bazy ATT&CK; to przykłady użycia, nie dowód atrybucji)")
    for typ in ("intrusion-set", "malware", "tool"):
        for k in sorted((k for k in wyniki if opis[k][2] == typ), key=lambda k: opis[k][1].lower()):
            i, n, t, _ = opis[k]
            print(f"  {i:<8}{TYP[t]:<10}{n}  [{', '.join(sorted(wyniki[k]))}]")


def uzywa(nazwa):
    """Techniki używane przez grupę lub oprogramowanie (po nazwie, aliasie lub ID)."""
    obj, opis = _obiekty()
    q = nazwa.lower()
    ids = [k for k, v in opis.items() if v[2] in TYP and (v[0].lower() == q or v[1].lower() == q or q in (a.lower() for a in v[3]))]
    if not ids:
        ids = [k for k, v in opis.items() if v[2] in TYP and q in v[1].lower()]
    if not ids:
        sys.exit("Nie znaleziono grupy ani oprogramowania")
    for k in ids[:5]:
        i, n, t, al = opis[k]
        tech = sorted({opis[o["target_ref"]][0] + " " + opis[o["target_ref"]][1] for o in obj
                       if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and o["source_ref"] == k
                       and o["target_ref"] in opis and opis[o["target_ref"]][2] == "attack-pattern"})
        print(f"{i} {n} ({TYP[t]}){'; aliasy: ' + ', '.join(al[:6]) if al else ''}: {len(tech)} technik")
        for x in tech:
            print("  " + x)
    if len(ids) > 5:
        print(f"(pominięto {len(ids) - 5} dalszych dopasowań, podaj dokładniejszą nazwę lub ID)")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--id")
    p.add_argument("--taktyka")
    p.add_argument("--uzywane-przez", metavar="ID", help="grupy i oprogramowanie używające techniki")
    p.add_argument("--grupa", metavar="NAZWA", help="techniki grupy lub oprogramowania (nazwa, alias, ID)")
    p.add_argument("-n", type=int, default=10)
    p.add_argument("--zapisz-pdf", metavar="TEMAT", help="zapisz audyt z stdin jako PDF w katalogu audtyt")
    a = p.parse_args()
    if a.zapisz_pdf:
        return zapisz_pdf(a.zapisz_pdf)
    if a.uzywane_przez:
        return uzywane_przez(a.uzywane_przez)
    if a.grupa:
        return uzywa(a.grupa)
    tech = wczytaj()

    if a.id:
        for t in tech:
            if t["id"].upper() == a.id.upper():
                print(f"{t['id']} {t['nazwa']}  [{', '.join(t['taktyki'])}]\n{t['url']}\n")
                print(t["opis"][:2000], "\n\n--- DETEKCJA ---\n", t["detekcja"][:2000])
                if "." not in t["id"]:  # technika nadrzędna: wypisz podtechniki, by wybrać najdokładniejszą
                    pod = sorted((x for x in tech if x["id"].startswith(t["id"] + ".")), key=lambda x: x["id"])
                    if pod:
                        print("\n--- PODTECHNIKI ---")
                        for x in pod:
                            print(f"{x['id']:<12}{x['nazwa']}: {x['opis'].split(chr(10))[0][:200]}")
                return
        sys.exit("Nie znaleziono techniki")

    if a.taktyka:
        for t in sorted(tech, key=lambda x: x["id"]):
            if a.taktyka.lower() in t["taktyki"]:
                print(f"{t['id']:<12}{t['nazwa']}")
        return

    p.error("podaj --id, --taktyka, --uzywane-przez, --grupa albo --zapisz-pdf (szukanie po opisie: mitre.sh -s lub mitre-incydent-raport/incydent.sh)")


if __name__ == "__main__":
    main()
