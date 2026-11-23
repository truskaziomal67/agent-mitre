#!/usr/bin/env python3
"""Zarządzanie administratorami aplikacji webowej (tylko z powłoki, tylko twórca ma do tego dostęp).

  ./admin.sh dodaj <login>         # hasło podajesz interaktywnie (nie jest widoczne ani zapisywane w historii)
  ./admin.sh lista
  ./admin.sh haslo <login>         # zmiana hasła, wylogowuje wszystkie sesje tego konta
  ./admin.sh wylacz <login> | wlacz <login> | usun <login>
  ./admin.sh odblokuj <login>      # zdjęcie blokady po nieudanych logowaniach
  ./admin.sh dziennik [N]          # ostatnie zdarzenia (logowania, audyty, pobrania)
  ./admin.sh przypadki             # lista przypadków we wspólnej bibliotece
  ./admin.sh przypadek-usun <nr>   # usunięcie przypadku (tylko twórca; administratorzy w aplikacji nie mogą usuwać)
  ./admin.sh eksportuj             # przypadki do ../testy/zbior-oceny/biblioteka-*.json (zbiór oceny, poza gitem)
  ./admin.sh audyty                # historia audytów wszystkich kont (stan, koszt, plik)
  ./admin.sh przypisz-audyty <login>   # przypisuje kontu pliki PDF z audtyt/ bez właściciela (np. sprzed historii); bez tego nikt ich nie widzi w aplikacji
  ./admin.sh kopia                 # kopia zapasowa bazy (konta, biblioteka, historia) do aplikacja-web/dane/kopie/
  ./admin.sh przywroc <plik.db>    # przywrócenie bazy z kopii (serwer musi być zatrzymany; stan bieżący zapisuje się jako kopia bezpieczeństwa)
  ./admin.sh wylacz-2fa <login>    # wyłącza logowanie dwuskładnikowe konta (np. po utracie telefonu i kodów zapasowych)
  ./admin.sh eksport-biblioteki <plik.json>   # cała biblioteka do pliku (wymiana z innymi instalacjami)
  ./admin.sh import-biblioteki <plik.json>    # wczytanie biblioteki z pliku (z pełną walidacją i blokadą danych wrażliwych)
"""
import getpass
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I nie dodaje katalogu skryptu
from aplikacja.magazyn import baza  # noqa: E402
from aplikacja.magazyn import przypadki  # noqa: E402
from aplikacja.magazyn import historia  # noqa: E402
from aplikacja import konfig  # noqa: E402


def czas(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else "-"


def haslo_dwa_razy():
    h1 = getpass.getpass("Hasło (min. 12 znaków, mała i wielka litera, cyfra): ")
    if h1 != getpass.getpass("Powtórz hasło: "):
        raise baza.BladAplikacji("Hasła się różnią.")
    return h1


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    kmd, arg = argv[1], argv[2] if len(argv) > 2 else None
    try:
        if kmd == "dodaj" and arg:
            baza.dodaj_admina(arg, haslo_dwa_razy())
            print(f"Dodano administratora „{arg.lower()}”.")
        elif kmd == "lista":
            for a in baza.lista_adminow():
                print(f"{a['login']:<20} {'aktywny' if a['aktywny'] else 'WYŁĄCZONY':<10} utworzony {czas(a['utworzono'])}  "
                      f"ostatnio {czas(a['ostatnie_logowanie'])}")
            print("(brak administratorów)" if not baza.lista_adminow() else "")
        elif kmd == "haslo" and arg:
            baza.ustaw_haslo(arg, haslo_dwa_razy())
            print("Hasło zmienione, sesje tego konta zamknięte.")
        elif kmd == "wylacz" and arg:
            baza.ustaw_aktywny(arg, False)
            print("Konto wyłączone, sesje zamknięte.")
        elif kmd == "wlacz" and arg:
            baza.ustaw_aktywny(arg, True)
            print("Konto włączone.")
        elif kmd == "usun" and arg:
            if input(f"Usunąć „{arg}” bezpowrotnie? Wpisz TAK: ") == "TAK":
                baza.usun_admina(arg)
                print("Usunięto.")
            else:
                print("Anulowano.")
        elif kmd == "odblokuj" and arg:
            baza.odblokuj(arg)
            print("Blokada zdjęta.")
        elif kmd == "dziennik":
            for z in reversed(baza.ostatnie_zdarzenia(int(arg) if arg else 50)):
                print(f"{czas(z['czas'])}  {z['login'] or '-':<14} {z['zdarzenie']:<22} {z['szczegoly'] or ''}")
        elif kmd == "przypadki":
            for p in przypadki.lista():
                print(f"#{p['id']:<4} {p['data']}  {p['autor']:<14} {p['tytul'][:50]:<50} {', '.join(t['id'] for t in p['techniki'])}")
            print("" if przypadki.lista() else "(biblioteka jest pusta)")
        elif kmd == "przypadek-usun" and arg and arg.isdigit():
            p = przypadki.pobierz(int(arg))
            if not p:
                raise baza.BladAplikacji(f"Nie ma przypadku o numerze {arg}.")
            if input(f"Usunąć przypadek #{arg} „{p['tytul']}” (autor {p['autor']}) bezpowrotnie? Wpisz TAK: ") == "TAK":
                przypadki.usun(int(arg))
                print("Usunięto.")
            else:
                print("Anulowano.")
        elif kmd == "eksportuj":
            katalog = Path(__file__).resolve().parent.parent / "testy" / "zbior-oceny"
            katalog.mkdir(parents=True, exist_ok=True)
            for p in przypadki.lista(z_opisem=True):
                import json
                (katalog / f"biblioteka-{p['id']}.json").write_text(json.dumps(
                    {"opis": p["opis"], "oczekiwane": [t["id"] for t in p["techniki"]], "uwaga": f"biblioteka #{p['id']} (zanonimizowany, zatwierdzony przez {p['autor']})"},
                    ensure_ascii=False, indent=1), encoding="utf-8")
                print(f"zapisano biblioteka-{p['id']}.json")
        elif kmd == "audyty":
            wiersze = historia.wszystkie_dla_cli()
            for a in wiersze:
                koszt = f"${a['koszt']:.2f}" if a["koszt"] is not None else "-"
                print(f"{a['id']:<14} {a['utworzono']}  {a['autor']:<14} {a['stan']:<12} {koszt:>7}  {', '.join(p['nazwa'] for p in a['pliki']) or '-'}")
            print("" if wiersze else "(brak audytów w historii)")
        elif kmd == "przypisz-audyty" and arg:
            n = historia.przypisz_nieprzypisane(arg)
            print(f"Przypisano kontu „{arg.lower()}” {n} plików PDF z audtyt/.")
        elif kmd == "kopia":
            print(f"Zapisano kopię: {baza.kopia()}")
        elif kmd == "przywroc" and arg:
            if input(f"Przywrócić bazę z „{arg}”? Bieżący stan zostanie zapisany jako kopia bezpieczeństwa. Wpisz TAK: ") != "TAK":
                print("Anulowano.")
                return 0
            kopia_bezp = baza.przywroc(arg, port=konfig.PORT)
            print(f"Przywrócono. Poprzedni stan zachowano w: {kopia_bezp}")
        elif kmd == "wylacz-2fa" and arg:
            baza.totp_wylacz_cli(arg)
            print("Logowanie dwuskładnikowe wyłączone dla tego konta.")
        elif kmd == "eksport-biblioteki" and arg:
            import json
            dane = przypadki.eksportuj()
            Path(arg).write_text(json.dumps(dane, ensure_ascii=False, indent=1), encoding="utf-8")
            print(f"Zapisano {len(dane['przypadki'])} przypadków do {arg}. Plik zawiera opisy z biblioteki: przekaż go tylko zaufanym osobom.")
        elif kmd == "import-biblioteki" and arg:
            import json
            if input("Czy wczytywane opisy są ZANONIMIZOWANE i pochodzą od zaufanej osoby? Wpisz TAK: ") != "TAK":
                print("Anulowano.")
                return 0
            try:
                dane = json.loads(Path(arg).read_text(encoding="utf-8"))
            except (OSError, ValueError) as e:
                raise baza.BladAplikacji(f"Nie można odczytać pliku: {e}")
            w = przypadki.importuj(dane)
            print(f"Dodano: {w['dodane']}, pominięto duplikaty: {w['duplikaty']}, odrzucono: {len(w['odrzucone'])}")
            for tytul, powod in w["odrzucone"]:
                print(f"  - „{tytul}”: {powod}")
        else:
            print(__doc__)
            return 2
    except baza.BladAplikacji as e:
        print(f"Błąd: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
