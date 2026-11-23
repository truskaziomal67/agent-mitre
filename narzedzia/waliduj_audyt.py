#!/usr/bin/env python3
"""Walidator audytu ISO 27001 (Markdown wg szablonu) przed zapisem do PDF. Działa offline.

Użycie:
  waliduj_audyt.py audyt.md          # plik Markdown
  waliduj_audyt.py < audyt.md        # stdin
  waliduj_audyt.py --pdf audyt.pdf   # wstępna kontrola zapisanego PDF (pdftotext)
Kod wyjścia: 0 = brak błędów (ostrzeżenia dopuszczalne), 1 = są błędy, 2 = błąd użycia.
Nic nie zapisuje i nic nie wysyła na zewnątrz.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I nie dodaje katalogu skryptu
from wspolne import DANE, czytaj_baze, wiersze_tabeli

SEKCJE = {
    1: "Streszczenie", 2: "Zakres", 3: "Opis incydentu", 4: "Analiza techniczna",
    5: "Wzorce ataku", 6: "Aspekty", 7: "Ustalenia", 8: "Ocena zabezpieczeń",
    9: "Ocena zarządzania", 10: "Analiza przyczyn", 11: "Ocena ryzyka",
    12: "Środki obronne", 13: "Plan działań", 14: "Wnioski", 15: "Zakres i ograniczenia",
}
KLASY = ("NZ-W", "NZ-M", "UW")


class Wynik:
    def __init__(self):
        self.bledy, self.ostrz = [], []

    def blad(self, m):
        self.bledy.append(m)

    def ostrzez(self, m):
        self.ostrz.append(m)


def zbiory_id():
    """Zbiory ID z lokalnych baz (None, gdy bazy brak, wtedy kontrola jest pomijana)."""
    z = {}
    t = czytaj_baze("enterprise-attack.json")
    z["T"] = set(re.findall(r'"external_id":\s*"(T\d{4}(?:\.\d{3})?)"', t)) if t else None
    t = czytaj_baze("capec.xml")
    z["CAPEC"] = set(re.findall(r'Attack_Pattern ID="(\d+)"', t)) if t else None
    t = czytaj_baze("cwe.xml")
    z["CWE"] = set(re.findall(r'<(?:Weakness|Category|View) ID="(\d+)"', t)) if t else None
    t = czytaj_baze("d3fend.json")
    z["D3"] = set(re.findall(r'"(D3-[A-Z0-9]+)"', t)) if t else None
    cache = DANE / "cache-d3fend"
    if cache.is_dir():
        z["D3"] = (z["D3"] or set()) | {
            m for f in cache.glob("*.json")
            for m in re.findall(r'"(D3-[A-Z0-9]+)"', f.read_text(encoding="utf-8", errors="replace"))
        }
    t = czytaj_baze("iso27001-2022-zalacznik-a.md")
    if t:
        t = t.split("## Klauzule")[0]
        z["A"] = set(re.findall(r"(?<![\d.])([5-8]\.\d{1,2})\s+[A-ZĄĆĘŁŃÓŚŹŻ]", t))
    else:
        z["A"] = None
    return z


def d3_dozwolone_dla_technik(techniki):
    """(zbiór D3-ID zwróconych przez narzędzie dla podanych technik lub ich technik nadrzędnych, techniki bez cache).
    Źródło: dane/cache-d3fend/<T>.json zapisywane przez baza_wiedzy.py --techniki."""
    dozwolone, brak = set(), []
    for t in techniki:
        znalezione = False
        for klucz in {t, t.split(".")[0]}:
            f = DANE / "cache-d3fend" / (klucz + ".json")
            if f.exists():
                znalezione = True
                dozwolone |= set(re.findall(r'"(D3-[A-Z0-9]+)"', f.read_text(encoding="utf-8", errors="replace")))
        if not znalezione:
            brak.append(t)
    return dozwolone, brak


def dziel_sekcje(md):
    """{numer: tekst} dla '## N. ...' oraz klucze 'zatw', 'dodatek'."""
    s, klucz, buf = {}, None, []
    for l in md.splitlines():
        m = re.match(r"##\s+(\d+)\.\s", l)
        if m or re.match(r"##\s+(Zatwierdzenie|Dodatek A)", l):
            if klucz is not None:
                s[klucz] = "\n".join(buf)
            klucz = int(m.group(1)) if m else ("zatw" if "Zatwierdzenie" in l else "dodatek")
            buf = []
        elif klucz is not None:
            buf.append(l)
    if klucz is not None:
        s[klucz] = "\n".join(buf)
    return s


def wiersze(tekst):
    """Wiersze danych pierwszej tabeli w tekście (bez nagłówka i separatora)."""
    tab = []
    for l in tekst.splitlines():
        if l.strip().startswith("|"):
            tab.append(l)
        elif tab:
            break
    return wiersze_tabeli(tab)[1:]  # bez nagłówka


def waliduj(md):
    w = Wynik()
    z = zbiory_id()
    s = dziel_sekcje(md)

    # 1. Struktura
    if not re.match(r"#\s+Audyt bezpieczeństwa informacji", md.lstrip()):
        w.blad("Brak tytułu „# Audyt bezpieczeństwa informacji…” na początku.")
    for n in SEKCJE:
        if n not in s:
            w.blad(f"Brak sekcji {n} ({SEKCJE[n]}).")
    for k, nm in (("zatw", "Zatwierdzenie"), ("dodatek", "Dodatek A")):
        if k not in s:
            w.blad(f"Brak sekcji „{nm}”.")

    # 2. Pozostałości szablonu i puste pola
    bez_kodu = re.sub(r"`[^`\n]*`", "", md)
    for m in re.finditer(r"<[^<>\n]{1,120}>", bez_kodu):
        w.blad(f"Znacznik szablonu nie został wypełniony: {m.group(0)[:60]}")
    for i, l in enumerate(md.splitlines(), 1):
        if l.strip().startswith("|") and re.search(r"\|\s*\|", l.strip()[1:]) and not l.strip().startswith("| Audytor") \
                and not l.strip().startswith("| Przedstawiciel"):
            w.blad(f"Pusta komórka tabeli w linii {i}: {l.strip()[:70]}")
    m = re.search(r"Data audytu\s*\|\s*([^|]+)\|", md)
    if not m or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", m.group(1).strip()):
        w.blad("Pole „Data audytu” nie ma formatu RRRR-MM-DD.")
    if not s.get("dodatek", "").strip():
        w.blad("Dodatek A jest pusty (brak opisu incydentu).")

    # 3. Ustalenia (sekcja 7)
    ust = wiersze(s.get(7, ""))
    ids_u, licz = {}, {k: 0 for k in KLASY}
    for r in ust:
        if len(r) < 7:
            w.blad(f"Sekcja 7: wiersz ma {len(r)} kolumn zamiast 7: {r[0] if r else '?'}")
            continue
        if not re.fullmatch(r"U\d+", r[0]):
            w.blad(f"Sekcja 7: nieprawidłowy numer ustalenia „{r[0]}”.")
        if r[0] in ids_u:
            w.blad(f"Sekcja 7: zduplikowany numer {r[0]}.")
        if r[3] not in KLASY:
            w.blad(f"Sekcja 7: {r[0]} ma klasyfikację „{r[3]}” (dozwolone: {', '.join(KLASY)}).")
        else:
            licz[r[3]] += 1
        ids_u[r[0]] = r
    nr = sorted(int(u[1:]) for u in ids_u if re.fullmatch(r"U\d+", u))
    if nr and nr != list(range(1, len(nr) + 1)):
        w.ostrzez("Sekcja 7: numeracja ustaleń nie jest ciągła od U1.")

    # 4. Wskaźniki sekcji 1 a sekcja 7 i 4
    wsk = {r[0]: r[1] for r in wiersze(s.get(1, "")) if len(r) >= 2}

    def liczba(prefiks):
        for k, v in wsk.items():
            if k.startswith(prefiks):
                m2 = re.match(r"\d+", v)
                return int(m2.group(0)) if m2 else None
        return None

    for kl, pref in (("NZ-W", "Niezgodności większe"), ("NZ-M", "Niezgodności mniejsze"), ("UW", "Uwagi")):
        v = liczba(pref)
        if v is None:
            w.blad(f"Sekcja 1: brak liczbowego wskaźnika „{pref}”.")
        elif v != licz[kl]:
            w.blad(f"Sekcja 1: {kl} = {v}, a w sekcji 7 jest {licz[kl]}.")
    tech4 = wiersze(s.get(4, ""))
    t4 = [r[1] for r in tech4 if len(r) >= 2]
    v = liczba("Techniki ATT&CK")
    if v is None:
        w.blad("Sekcja 1: brak liczbowego wskaźnika „Techniki ATT&CK zmapowane”.")
    elif v != len(t4):
        w.blad(f"Sekcja 1: techniki = {v}, a w sekcji 4 jest {len(t4)} wierszy.")
    if len(set(t4)) != len(t4):
        w.ostrzez("Sekcja 4: ta sama technika występuje więcej niż raz.")
    for r in tech4:
        if len(r) >= 5 and r[4].lower() not in ("wysoka", "średnia", "niska"):
            w.blad(f"Sekcja 4: {r[1]} ma pewność „{r[4]}” (wysoka/średnia/niska).")

    # 4b. Bilans mapowania (sekcja 15): liczby muszą zgadzać się z wymienionymi ID i z tabelą sekcji 4
    m_b = re.search(r"Bilans mapowania:(.*)", s.get(15, ""))
    if not m_b:
        w.ostrzez("Sekcja 15: brak linii „Bilans mapowania: narzędzie zwróciło N technik; potwierdzono A (…), odrzucono B (…), dopisano C (…)”.")
    elif "<" not in m_b.group(1):
        wiersz = m_b.group(1)
        mn = re.search(r"zwróciło\s+(\d+)", wiersz)
        czesci = {k: re.search(rf"{k}\s+(\d+)\s*\(([^)]*)\)", wiersz) for k in ("potwierdzono", "odrzucono", "dopisano")}
        if not mn or not all(czesci.values()):
            w.blad("Sekcja 15: „Bilans mapowania” w innym formacie niż: zwróciło N technik; potwierdzono A (ID), odrzucono B (ID), dopisano C (ID).")
        else:
            idy = {k: re.findall(r"\bT\d{4}(?:\.\d{3})?\b", m.group(2)) for k, m in czesci.items()}
            licz_b = {k: int(m.group(1)) for k, m in czesci.items()}
            for k in czesci:
                if licz_b[k] != len(idy[k]):
                    w.blad(f"Sekcja 15: bilans mapowania: {k} {licz_b[k]}, a wymienionych ID jest {len(idy[k])}.")
            n = int(mn.group(1))
            if n != licz_b["potwierdzono"] + licz_b["odrzucono"]:
                w.blad(f"Sekcja 15: bilans mapowania: narzędzie zwróciło {n}, a potwierdzono + odrzucono = "
                       f"{licz_b['potwierdzono'] + licz_b['odrzucono']}.")
            if set(idy["potwierdzono"]) & set(idy["odrzucono"]):
                w.blad("Sekcja 15: bilans mapowania: ta sama technika jest jednocześnie potwierdzona i odrzucona.")
            if set(idy["potwierdzono"]) | set(idy["dopisano"]) != set(t4):
                w.blad("Sekcja 15: bilans mapowania: potwierdzone + dopisane technika nie są równe tabeli sekcji 4 "
                       f"(bilans: {', '.join(sorted(set(idy['potwierdzono']) | set(idy['dopisano'])))}; tabela: {', '.join(sorted(set(t4)))}).")

    # 4c. Podsekcja o podobnych incydentach z biblioteki (sekcja 15)
    if not re.search(r"^###\s+Podobne incydenty z biblioteki\s*$", s.get(15, ""), re.M):
        w.ostrzez("Sekcja 15: brak podsekcji „### Podobne incydenty z biblioteki” (wpisz „brak”, jeśli biblioteka nie była użyta).")

    # 5. Istnienie identyfikatorów w bazach
    def sprawdz(typ, ids, etykieta):
        baza = z.get(typ)
        if baza is None:
            w.ostrzez(f"Brak lokalnej bazy dla {etykieta}; kontrola istnienia pominięta.")
            return
        for i in sorted(set(ids)):
            if i not in baza:
                w.blad(f"{etykieta} {i} nie istnieje w lokalnej bazie (zmyślone lub błędne ID).")

    sprawdz("T", re.findall(r"\bT\d{4}(?:\.\d{3})?\b", md), "Technika")
    sprawdz("CAPEC", re.findall(r"\bCAPEC-(\d+)\b", md), "CAPEC")
    sprawdz("CWE", re.findall(r"\bCWE-(\d+)\b", md), "CWE")
    sprawdz("D3", re.findall(r"\bD3-[A-Z0-9]+\b", md), "D3FEND")
    sprawdz("A", re.findall(r"\bA\.([5-8]\.\d{1,2})\b", md), "Zabezpieczenie A.")
    # pochodzenie środków D3FEND z sekcji 12: powinny wynikać z wyniku narzędzia dla technik audytu (ostrzeżenie, nie błąd)
    d3_s12 = sorted(set(re.findall(r"\bD3-[A-Z0-9]+\b", s.get(12, ""))))
    if d3_s12 and t4:
        dozw, brak_cache = d3_dozwolone_dla_technik(t4)
        if brak_cache:
            w.ostrzez("Sekcja 12: pominięto kontrolę pochodzenia środków D3FEND (brak wyniku narzędzia w cache dla: "
                      + ", ".join(brak_cache) + "); uruchom baza_wiedzy.py --techniki dla tych technik.")
        else:
            for d in d3_s12:
                if d not in dozw:
                    w.ostrzez(f"Sekcja 12: {d} nie wynika z wyniku D3FEND dla technik z sekcji 4; jeśli dobrany ręcznie, "
                              "uzasadnij to w opisie albo zastąp środkiem zwróconym przez narzędzie.")
    # A.x.y z innej sekcji niż A.5–A.8 (np. A.9.1) jest błędem
    for x in sorted(set(re.findall(r"\bA\.(\d+\.\d+)\b", md))):
        if not x.startswith(("5.", "6.", "7.", "8.")):
            w.blad(f"Zabezpieczenie A.{x}: Załącznik A 2022 ma tylko A.5–A.8.")

    # 6. Odwołania krzyżowe
    for u in sorted(set(re.findall(r"\bU\d+\b", md))):
        if u not in ids_u:
            w.blad(f"Odwołanie do {u}, którego nie ma w sekcji 7.")
    plan = wiersze(s.get(13, ""))
    ids_d = {r[0] for r in plan if r}
    for d in sorted(set(re.findall(r"(?<![\w-])D\d+\b(?!-)", md))):
        if d not in ids_d:
            w.blad(f"Odwołanie do działania {d}, którego nie ma w sekcji 13.")
    pokryte = set()
    for r in plan:
        if len(r) >= 3:
            pokryte |= set(re.findall(r"\bU\d+\b", r[2]))
    for u, r in ids_u.items():
        if len(r) >= 4 and r[3].startswith("NZ") and u not in pokryte:
            w.blad(f"{u} ({r[3]}) nie ma działania korygującego w sekcji 13.")
    zbior_t = set(t4)
    # technika nadrzędna podtechniki z sekcji 4 (np. CAPEC dziedziczony „z techniki nadrzędnej”) nie jest błędem
    zbior_t |= {x.split(".")[0] for x in t4 if "." in x}
    for sek in (5, 12):
        for t in sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", s.get(sek, "")))):
            if t not in zbior_t:
                w.ostrzez(f"Sekcja {sek}: technika {t} nie występuje w tabeli sekcji 4.")
    for r in ust:
        for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", r[4] if len(r) > 4 else ""):
            if t not in zbior_t:
                w.ostrzez(f"{r[0]}: technika {t} nie występuje w tabeli sekcji 4.")
    for r in plan:
        if len(r) >= 6 and not re.search(r"natychmiast|mies", r[3]):
            w.ostrzez(f"{r[0]}: priorytet/termin „{r[3]}” poza wzorcem szablonu.")

    # RODO: sekcja 3 powinna mówić, czy w incydencie są dane osobowe (termin zgłoszenia 72 h jest krótki)
    if "dane osobowe" not in s.get(3, "").lower():
        w.ostrzez("Sekcja 3: brak linii „Dane osobowe w incydencie” (tak/nie/do potwierdzenia, termin 72 h z art. 33 RODO).")

    # 7. Sekcje 6 i 12
    asp = wiersze(s.get(6, ""))
    kody = [r[1] for r in asp if len(r) > 1]
    if sorted(kody) != sorted("PIDARN"):
        w.blad(f"Sekcja 6: oczekiwano aspektów P, I, D, A, R, N, jest: {', '.join(kody) or 'brak'}.")
    for r in asp:
        # dozwolone: tak / nie / brak danych / niepotwierdzone, opcjonalnie z zastrzeżeniem w nawiasie, np. „tak (niepotwierdzone: …)”
        if len(r) > 2 and not re.fullmatch(r"(tak|nie|brak danych|niepotwierdzone)(\s*\(.*\))?\.?", r[2].strip(), re.I | re.S):
            w.blad(f"Sekcja 6: aspekt {r[1]} ma wartość „{r[2]}” (tak/nie/brak danych/niepotwierdzone, zastrzeżenie w nawiasie).")
    n12 = len(wiersze(s.get(12, "")))
    if not 6 <= n12 <= 12:
        w.ostrzez(f"Sekcja 12: {n12} środków D3FEND (zalecane 6–12).")

    # 8. Literówki: powtórzone słowa
    for i, l in enumerate(md.splitlines(), 1):
        for m in re.finditer(r"\b([A-Za-zĄĆĘŁŃÓŚŹŻąćęłńóśźż]{3,})\s+\1\b", l):
            w.ostrzez(f"Linia {i}: powtórzone słowo „{m.group(1)}”.")
    return w


def md_z_pdf(sciezka):
    r = subprocess.run(["pdftotext", "-layout", sciezka, "-"], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"pdftotext zawiódł: {r.stderr.strip()}")
    return r.stdout


def kontrola_pdf(sciezka):
    w = Wynik()
    txt = md_z_pdf(sciezka)
    info = subprocess.run(["pdfinfo", sciezka], capture_output=True, text=True).stdout
    m = re.search(r"Pages:\s+(\d+)", info)
    print(f"Stron: {m.group(1) if m else '?'}")
    for m2 in re.finditer(r"<[^<>\n]{1,120}>", txt):
        w.blad(f"W PDF został znacznik: {m2.group(0)[:60]}")
    for n in SEKCJE:
        if not re.search(rf"^\s*{n}\.\s", txt, re.M):
            w.blad(f"W PDF nie znaleziono nagłówka sekcji {n}.")
    return w


def main():
    p = argparse.ArgumentParser(description="Walidator audytu ISO 27001")
    p.add_argument("plik", nargs="?", help="plik .md (domyślnie stdin)")
    p.add_argument("--pdf", metavar="PLIK", help="wstępna kontrola zapisanego PDF")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.pdf:
        w = kontrola_pdf(a.pdf)
    else:
        if a.plik:
            md = Path(a.plik).read_text(encoding="utf-8")
        elif not sys.stdin.isatty():
            md = sys.stdin.read()
        else:
            p.error("podaj plik albo przekaż Markdown na stdin")
        w = waliduj(md)
    if a.json:
        print(json.dumps({"bledy": w.bledy, "ostrzezenia": w.ostrz}, ensure_ascii=False, indent=1))
    else:
        for b in w.bledy:
            print(f"BŁĄD: {b}")
        for o in w.ostrz:
            print(f"OSTRZEŻENIE: {o}")
        print(f"\nWynik: {len(w.bledy)} błędów, {len(w.ostrz)} ostrzeżeń → "
              f"{'NIE ZAPISUJ, popraw' if w.bledy else 'OK do zapisu'}")
    sys.exit(1 if w.bledy else 0)


if __name__ == "__main__":
    main()
