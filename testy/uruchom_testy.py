#!/usr/bin/env python3
"""Test regresji narzędzi agenta mitre: uruchamia polecenia i porównuje wynik ze wzorcem w testy/wzorce/.

Użycie (zawsze `python3 -I`):
  python3 -I testy/uruchom_testy.py                    # porównanie ze wzorcami
  python3 -I testy/uruchom_testy.py --aktualizuj       # zapisanie obecnych wyników jako nowych wzorców (po świadomej zmianie)
Testy wymagające pobranych baz (dane/*.json, *.xml) są pomijane, gdy bazy brakuje; test PDF wymaga LibreOffice i pdfinfo.
Wynik: kod wyjścia 0 = wszystko OK, 1 = różnice. Niczego nie zmienia poza testy/wzorce/ (przy --aktualizuj) i katalogiem tymczasowym.
"""
import difflib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KAT = Path(__file__).resolve().parent.parent
WZORCE = KAT / "testy" / "wzorce"
PY = [sys.executable, "-I"]

# (nazwa, polecenie względem KAT, wymagane pliki w dane/)
PRZYPADKI = [
    ("techniki_cache", ["narzedzia/baza_wiedzy.py", "--techniki", "T1566.001,T1078,T1213.004"], ["capec.xml", "cwe.xml"]),
    ("cwe", ["narzedzia/baza_wiedzy.py", "--cwe", "502,798"], ["cwe.xml"]),
    ("kev", ["narzedzia/baza_wiedzy.py", "--szukaj-kev", "Fortinet VPN"], ["cisa-kev.json"]),
    ("d3fend", ["narzedzia/baza_wiedzy.py", "--d3fend", "D3-MFA"], ["d3fend.json"]),
    ("atak_id", ["narzedzia/mitre_szukaj.py", "--id", "T1486"], ["enterprise-attack.json"]),
    ("atak_taktyka", ["narzedzia/mitre_szukaj.py", "--taktyka", "persistence"], ["enterprise-attack.json"]),
    ("atak_podtechniki", ["narzedzia/mitre_szukaj.py", "--id", "T1048"], ["enterprise-attack.json"]),
    ("atak_uzywane_przez", ["narzedzia/mitre_szukaj.py", "--uzywane-przez", "T1048.003"], ["enterprise-attack.json"]),
    ("atak_grupa", ["narzedzia/mitre_szukaj.py", "--grupa", "Sapphire Sleet"], ["enterprise-attack.json"]),
    ("waliduj_szablon", ["narzedzia/waliduj_audyt.py", "szablony/audyt-iso27001-szablon.md"], ["enterprise-attack.json", "capec.xml"]),
]


def uruchom(polecenie):
    p = subprocess.run(PY + polecenie, cwd=KAT, capture_output=True, text=True, timeout=300)
    return f"{p.stdout}{p.stderr}[kod wyjścia {p.returncode}]\n"


def test_pdf():
    """Szablon -> PDF: tylko liczba stron i obecność nagłówka (wygląd zależy od wersji LibreOffice)."""
    if not (shutil.which("libreoffice") and shutil.which("pdfinfo") and shutil.which("pdftotext")):
        return "POMINIĘTO (brak libreoffice/pdfinfo/pdftotext)"
    sys.path.insert(0, str(KAT / "narzedzia"))
    import io
    import mitre_szukaj as m
    with tempfile.TemporaryDirectory() as tmp:
        m.OUT = tmp
        stdin_stary, sys.stdin = sys.stdin, io.StringIO((KAT / "szablony" / "audyt-iso27001-szablon.md").read_text(encoding="utf-8"))
        wyj_stary, sys.stdout = sys.stdout, io.StringIO()
        try:
            m.zapisz_pdf("test-regresji")
        finally:
            sys.stdin, sys.stdout = stdin_stary, wyj_stary
        pdf = next(Path(tmp).glob("*.pdf"))
        info = subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True).stdout
        tekst = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, text=True).stdout
    strony = next((int(l.split()[1]) for l in info.splitlines() if l.startswith("Pages:")), 0)
    ok = strony >= 3 and "Raport z audytu incydentu" in tekst and "Streszczenie zarządcze" in tekst
    return None if ok else f"PDF: stron {strony}, brak oczekiwanych nagłówków"


def main():
    aktualizuj = "--aktualizuj" in sys.argv
    WZORCE.mkdir(exist_ok=True)
    bledy = pomin = 0
    for nazwa, pol, wymagane in PRZYPADKI:
        brak = [f for f in wymagane if not (KAT / "dane" / f).exists()]
        if brak:
            print(f"POMINIĘTO {nazwa} (brak dane/{', dane/'.join(brak)})")
            pomin += 1
            continue
        wynik, plik = uruchom(pol), WZORCE / f"{nazwa}.txt"
        if aktualizuj or not plik.exists():
            plik.write_text(wynik, encoding="utf-8")
            print(f"ZAPISANO wzorzec {nazwa}")
            continue
        wzor = plik.read_text(encoding="utf-8")
        if wynik == wzor:
            print(f"OK        {nazwa}")
        else:
            bledy += 1
            print(f"RÓŻNICA   {nazwa}")
            print("".join(list(difflib.unified_diff(wzor.splitlines(True), wynik.splitlines(True), "wzorzec", "wynik"))[:25]))
    wynik_pdf = test_pdf()
    if wynik_pdf is None:
        print("OK        pdf_z_szablonu")
    elif wynik_pdf.startswith("POMINIĘTO"):
        print(wynik_pdf)
        pomin += 1
    else:
        bledy += 1
        print("RÓŻNICA   pdf_z_szablonu:", wynik_pdf)
    print(f"\nRazem: błędów {bledy}, pominiętych {pomin}")
    return 1 if bledy else 0


if __name__ == "__main__":
    sys.exit(main())
