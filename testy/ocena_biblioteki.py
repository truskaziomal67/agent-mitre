#!/usr/bin/env python3
"""Ocena, czy wspólna biblioteka przypadków pomaga w doborze technik (bez kosztów modelu, z wyłączaniem własnego przypadku).

Dla każdego przypadku w bibliotece udajemy, że go nie ma (leave-one-out): szukamy podobnych POZOSTAŁYCH przypadków i sprawdzamy,
czy ich zatwierdzone techniki pokrywają techniki tego przypadku. Bez wyłączenia przypadek znajdowałby sam siebie i wynik byłby
fałszywie doskonały.

Użycie (z katalogu głównego repozytorium):
  python3 -I testy/ocena_biblioteki.py                 # pokrycie i trafność samych podpowiedzi z biblioteki
  python3 -I testy/ocena_biblioteki.py --z-narzedziem  # dodatkowo: samo narzędzie offline i narzędzie + biblioteka (ok. 30 s na przypadek)
Baza: aplikacja-web/dane/aplikacja.db (zmienna MITRE_BAZA ją zastępuje). Odczyt tylko do pomiaru.
"""
import argparse
import sys
from pathlib import Path

KAT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KAT / "aplikacja-web"))
sys.path.insert(0, str(KAT / "testy"))
from aplikacja.magazyn import przypadki  # noqa: E402


def policz(k=3, z_narzedziem=False):
    """-> słownik z wynikami zbiorczymi i listą przypadków (id, oczekiwane, z biblioteki, z narzędzia)."""
    wszystkie = przypadki.lista(z_opisem=True)
    wiersze = []
    for p in wszystkie:
        oczekiwane = {t["id"] for t in p["techniki"]}
        trafienia = przypadki.podobne(p["opis"], k=k, wyklucz_id=p["id"])
        z_bib = {t for h in trafienia for t in h["techniki"]}
        w = {"id": p["id"], "tytul": p["tytul"], "oczekiwane": oczekiwane, "z_biblioteki": z_bib, "podobne": [h["id"] for h in trafienia]}
        if z_narzedziem:
            import ocena_agenta
            w["z_narzedzia"] = set(ocena_agenta.z_narzedzia(p["opis"]))
        wiersze.append(w)

    def pokrycie(klucz):
        n = sum(len(w["oczekiwane"]) for w in wiersze)
        return (sum(len(w["oczekiwane"] & w[klucz]) for w in wiersze) / n) if n else 0.0

    def precyzja(klucz):
        n = sum(len(w[klucz]) for w in wiersze)
        return (sum(len(w["oczekiwane"] & w[klucz]) for w in wiersze) / n) if n else 0.0

    wynik = {"przypadki": len(wiersze), "z_podobnymi": sum(1 for w in wiersze if w["podobne"]),
             "pokrycie_biblioteki": pokrycie("z_biblioteki"), "precyzja_biblioteki": precyzja("z_biblioteki"), "wiersze": wiersze}
    if z_narzedziem:
        for w in wiersze:
            w["narzedzie_plus_biblioteka"] = w["z_narzedzia"] | w["z_biblioteki"]
        wynik.update(pokrycie_narzedzia=pokrycie("z_narzedzia"), pokrycie_razem=pokrycie("narzedzie_plus_biblioteka"))
    return wynik


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--z-narzedziem", action="store_true")
    a.add_argument("-k", type=int, default=3, help="ile podobnych przypadków brać pod uwagę")
    o = a.parse_args()
    w = policz(o.k, o.z_narzedziem)
    if not w["przypadki"]:
        sys.exit("Biblioteka jest pusta: dodaj przypadki w aplikacji.")
    print(f"Przypadków: {w['przypadki']}, z podobnymi w bibliotece (po wyłączeniu siebie): {w['z_podobnymi']}")
    print(f"Pokrycie technik przez podpowiedzi z biblioteki: {w['pokrycie_biblioteki']:.0%}, trafność podpowiedzi: {w['precyzja_biblioteki']:.0%}")
    if o.z_narzedziem:
        print(f"Samo narzędzie offline: {w['pokrycie_narzedzia']:.0%}; narzędzie + biblioteka: {w['pokrycie_razem']:.0%}")
    if w["przypadki"] < 10:
        print("UWAGA: mało przypadków (<10), wynik jest tylko orientacyjny.")


if __name__ == "__main__":
    main()
