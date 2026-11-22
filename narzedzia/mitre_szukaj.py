#!/usr/bin/env python3
"""Wyszukiwarka technik MITRE ATT&CK (lokalna kopia STIX) pod kątem objawów incydentów.

Użycie:
  mitre_szukaj.py "szyfrowanie plików żądanie okupu"      # szukanie po słowach (EN lepiej)
  mitre_szukaj.py --id T1486                               # szczegóły techniki
  mitre_szukaj.py --taktyka persistence                    # lista technik taktyki
  mitre_szukaj.py --zapisz-pdf temat < audyt.md            # audyt (Markdown ze stdin) -> TYLKO PDF w audtyt/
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


def punktuj(t, slowa):
    tekst_n = t["nazwa"].lower()
    tekst = (t["opis"] + " " + t["detekcja"]).lower()
    s = 0
    for w in slowa:
        s += 5 * tekst_n.count(w) + tekst.count(w)
    return s


def main():
    p = argparse.ArgumentParser()
    p.add_argument("zapytanie", nargs="?", default="")
    p.add_argument("--id")
    p.add_argument("--taktyka")
    p.add_argument("-n", type=int, default=10)
    p.add_argument("--zapisz-pdf", metavar="TEMAT", help="zapisz audyt z stdin jako PDF w katalogu audtyt")
    a = p.parse_args()
    if a.zapisz_pdf:
        return zapisz_pdf(a.zapisz_pdf)
    tech = wczytaj()

    if a.id:
        for t in tech:
            if t["id"].upper() == a.id.upper():
                print(f"{t['id']} {t['nazwa']}  [{', '.join(t['taktyki'])}]\n{t['url']}\n")
                print(t["opis"][:2000], "\n\n--- DETEKCJA ---\n", t["detekcja"][:2000])
                return
        sys.exit("Nie znaleziono techniki")

    if a.taktyka:
        for t in sorted(tech, key=lambda x: x["id"]):
            if a.taktyka.lower() in t["taktyki"]:
                print(f"{t['id']:<12}{t['nazwa']}")
        return

    slowa = [w for w in re.findall(r"\w+", a.zapytanie.lower()) if len(w) > 2]
    if not slowa:
        p.error("podaj zapytanie, --id lub --taktyka")
    wyniki = sorted(((punktuj(t, slowa), t) for t in tech), key=lambda x: -x[0])[: a.n]
    for s, t in wyniki:
        if s:
            print(f"{t['id']:<12}{t['nazwa']}  [{', '.join(t['taktyki'])}]  (trafność {s})")


if __name__ == "__main__":
    main()
