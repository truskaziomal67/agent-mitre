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


def test_walidator_reguly():
    """Reguły walidatora: wartości sekcji 6 oraz technika nadrzędna podtechniki z sekcji 4 (na bazie szablonu)."""
    if not all((KAT / "dane" / f).exists() for f in ("enterprise-attack.json", "capec.xml")):
        return "POMINIĘTO (brak dane/enterprise-attack.json, dane/capec.xml)"
    sys.path.insert(0, str(KAT / "narzedzia"))
    import waliduj_audyt as v
    szablon = (KAT / "szablony" / "audyt-iso27001-szablon.md").read_text(encoding="utf-8")
    pole = "<tak / nie / brak danych / niepotwierdzone>"

    def blad_p(wartosc):
        w = v.waliduj(szablon.replace(pole, wartosc, 1))
        return any("Sekcja 6: aspekt P" in b for b in w.bledy)

    def ostrz_t(tid_w_5):
        md = szablon.replace("| <taktyka> | <Txxxx> |", "| initial-access | T1566.001 |", 1)
        md = md.replace("| <Txxxx> | <CAPEC-nnn", f"| {tid_w_5} | <CAPEC-nnn", 1)
        w = v.waliduj(md)
        return any(f"technika {tid_w_5} nie występuje" in o for o in w.ostrz)

    linia_szablon = "narzędzie zwróciło <N> technik; potwierdzono <A> (<ID, ...>), odrzucono <B> (<ID, ...>), dopisano <C> (<ID, ...>)."

    def bledy_bilansu(linia):
        md = szablon.replace("| <taktyka> | <Txxxx> | <nazwa> | <cytat> | <wysoka/średnia/niska> |",
                             "| initial-access | T1566.001 | Spearphishing Attachment | cytat | wysoka |", 1)
        md = md.replace(linia_szablon, linia, 1)
        return [b for b in v.waliduj(md).bledy if "bilans mapowania" in b.lower() or "Bilans mapowania" in b]

    problemy = []
    dobry = "narzędzie zwróciło 3 technik; potwierdzono 1 (T1566.001), odrzucono 2 (T1003.002, T1674), dopisano 0 (brak)."
    if bledy_bilansu(dobry):
        problemy.append("poprawny bilans mapowania nie powinien dawać błędu")
    for nazwa, zly in (("liczba ID", dobry.replace("odrzucono 2", "odrzucono 3")),
                       ("suma", dobry.replace("zwróciło 3", "zwróciło 4")),
                       ("tabela sekcji 4", dobry.replace("potwierdzono 1 (T1566.001)", "potwierdzono 1 (T1113)"))):
        if not bledy_bilansu(zly):
            problemy.append(f"bilans mapowania: niezgodność ({nazwa}) powinna dawać błąd")
    for ok in ("tak", "nie", "brak danych", "niepotwierdzone", "tak (niepotwierdzone: wg sprzedawcy)"):
        if blad_p(ok):
            problemy.append(f"sekcja 6: „{ok}” powinno być dozwolone")
    for zle in ("może", "do potwierdzenia", "tak, bo tak"):
        if not blad_p(zle):
            problemy.append(f"sekcja 6: „{zle}” powinno być błędem")
    if ostrz_t("T1566"):
        problemy.append("T1566 (nadrzędna T1566.001 z sekcji 4) nie powinna dawać ostrzeżenia")
    if not ostrz_t("T1567"):
        problemy.append("T1567 (spoza sekcji 4) powinna dawać ostrzeżenie")
    return None if not problemy else "; ".join(problemy)


def test_ocena_agenta():
    """Logika oceny trafności (testy/ocena_agenta.py): dokładne, częściowe (nadrzędna), alternatywy, brak, nadmiar."""
    sys.path.insert(0, str(KAT / "testy"))
    import ocena_agenta as o
    wyn = o.ocen(["T1190", ["T1048.003", "T1071.004"], "T1070.003", "T1496"], ["T1190", "T1048", "T1071.004", "T1005"])
    # T1190 dokładnie; T1071.004 (alternatywa) dokładnie; T1070.003 brak; T1496 brak; T1048 niewykorzystana (nadmiar razem z T1005)
    oczek = (["T1190", "T1071.004"], [], ["T1070.003", "T1496"], ["T1005", "T1048"])
    wyn2 = o.ocen(["T1048.003", "T1496"], ["T1048"])
    oczek2 = ([], ["T1048.003 (jest T1048)"], ["T1496"], [])
    ok = wyn == oczek and wyn2 == oczek2
    return None if ok else f"ocen(): {wyn} / {wyn2}"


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
    wynik_o = test_ocena_agenta()
    if wynik_o is None:
        print("OK        ocena_agenta")
    else:
        bledy += 1
        print("RÓŻNICA   ocena_agenta:", wynik_o)
    wynik_w = test_walidator_reguly()
    if wynik_w is None:
        print("OK        walidator_reguly")
    elif wynik_w.startswith("POMINIĘTO"):
        print(wynik_w)
        pomin += 1
    else:
        bledy += 1
        print("RÓŻNICA   walidator_reguly:", wynik_w)
    print(f"\nRazem: błędów {bledy}, pominiętych {pomin}")
    return 1 if bledy else 0


if __name__ == "__main__":
    sys.exit(main())
