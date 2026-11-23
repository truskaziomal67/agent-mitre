#!/usr/bin/env python3
"""Ocena trafności mapowania ATT&CK na zbiorze opisów (testy/zbior-oceny/*.json: opis + oczekiwane techniki).

Użycie (z katalogu `koło cyber`):
  python3 -I testy/ocena_agenta.py --narzedzie              # samo narzędzie offline (bez agenta i bez --ai)
  python3 -I testy/ocena_agenta.py --pdf bec audtyt/X.pdf   # techniki z sekcji 4 gotowego audytu agenta vs oczekiwane

Pole „oczekiwane”: ID albo lista alternatyw (np. ["T1048.003", "T1071.004"]). Trafienie: ID dokładnie albo
tylko nadrzędna (liczone osobno jako „częściowe”). Nadmiarowe = techniki spoza oczekiwanych (nie muszą być błędem).
Opisy z `bec` i `sklep` pisał autor narzędzia, więc to test regresji, a nie dowód jakości; do pomiaru
dodaj zanonimizowane prawdziwe opisy jako kolejne pliki JSON (osobno oznaczając, które są walidacyjne).
Agenta (LLM) uruchamia się ręcznie na opisie z pliku JSON; skrypt ocenia jego wynik z PDF.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

KAT = Path(__file__).resolve().parent.parent
ZBIOR = KAT / "testy" / "zbior-oceny"
INCYDENT = Path.home() / "claude/programowanie/mitre-incydent-raport/incydent.sh"
RE_T = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def wczytaj(nazwa):
    return json.loads((ZBIOR / f"{nazwa}.json").read_text(encoding="utf-8"))


def ocen(oczekiwane, znalezione):
    """-> (dokładne, częściowe, brakujące, nadmiarowe); częściowe = tylko nadrzędna/podtechnika zamiast oczekiwanej."""
    zn = set(znalezione)
    dokl, czesc, brak, uzyte = [], [], [], set()
    for o in oczekiwane:
        alt = [o] if isinstance(o, str) else list(o)
        trafione = [a for a in alt if a in zn]
        if trafione:
            dokl.append(trafione[0])
            uzyte.add(trafione[0])
            continue
        pokrewne = [z for z in zn if any(z.split(".")[0] == a.split(".")[0] for a in alt)]
        if pokrewne:
            czesc.append(f"{'/'.join(alt)} (jest {pokrewne[0]})")
            uzyte.add(pokrewne[0])
        else:
            brak.append("/".join(alt))
    return dokl, czesc, brak, sorted(zn - uzyte)


def raport(nazwa, oczekiwane, znalezione):
    dokl, czesc, brak, nadm = ocen(oczekiwane, znalezione)
    n = len(oczekiwane)
    print(f"{nazwa}: dokładnie {len(dokl)}/{n}, częściowo {len(czesc)}, brak {len(brak)}, nadmiarowe {len(nadm)}")
    for etykieta, lista in (("częściowo", czesc), ("brak", brak), ("nadmiarowe", nadm)):
        if lista:
            print(f"  {etykieta}: {', '.join(lista)}")
    return len(dokl), n


def z_pdf(sciezka):
    tekst = subprocess.run(["pdftotext", "-layout", str(sciezka), "-"], capture_output=True, text=True, check=True).stdout
    m = re.search(r"Analiza techniczna MITRE ATT&CK(.*?)Wzorce ataku", tekst, re.S)
    if not m:
        sys.exit("Nie znaleziono sekcji 4 w PDF")
    # tylko wiersze tabeli: ID w osobnej kolumnie (poprzedzone i zakończone 2+ spacjami), nie z prozy pod tabelą
    return sorted({t.group(1) for l in m.group(1).splitlines() if (t := re.search(r"\s{2,}(T\d{4}(?:\.\d{3})?)\s{2,}", l))})


def z_narzedzia(opis):
    p = subprocess.run([str(INCYDENT), "--json", opis], capture_output=True, text=True, timeout=300)
    return sorted({t["id"] for t in json.loads(p.stdout)["techniki"]})


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--narzedzie", action="store_true", help="oceń samo narzędzie offline na wszystkich opisach")
    a.add_argument("--pdf", nargs=2, metavar=("PRZYPADEK", "PDF"), help="oceń techniki z sekcji 4 audytu PDF")
    o = a.parse_args()
    if o.pdf:
        d = wczytaj(o.pdf[0])
        raport(o.pdf[0], d["oczekiwane"], z_pdf(o.pdf[1]))
    elif o.narzedzie:
        suma = razem = 0
        for plik in sorted(ZBIOR.glob("*.json")):
            d = wczytaj(plik.stem)
            t, n = raport(plik.stem, d["oczekiwane"], z_narzedzia(d["opis"]))
            suma, razem = suma + t, razem + n
        print(f"RAZEM (narzędzie offline): {suma}/{razem}")
    else:
        a.print_help()


if __name__ == "__main__":
    main()
