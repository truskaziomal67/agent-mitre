#!/usr/bin/env python3
"""Zarządzanie administratorami aplikacji webowej (tylko z powłoki, tylko twórca ma do tego dostęp).

  ./admin.sh dodaj <login>         # hasło podajesz interaktywnie (nie jest widoczne ani zapisywane w historii)
  ./admin.sh lista
  ./admin.sh haslo <login>         # zmiana hasła, wylogowuje wszystkie sesje tego konta
  ./admin.sh wylacz <login> | wlacz <login> | usun <login>
  ./admin.sh odblokuj <login>      # zdjęcie blokady po nieudanych logowaniach
  ./admin.sh dziennik [N]          # ostatnie zdarzenia (logowania, audyty, pobrania)
"""
import getpass
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I nie dodaje katalogu skryptu
import baza  # noqa: E402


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
        else:
            print(__doc__)
            return 2
    except baza.BladAplikacji as e:
        print(f"Błąd: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
