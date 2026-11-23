#!/usr/bin/env python3
"""Aktualizacja instalacji z nowej paczki (agent-mitre-*.tar.gz) z zachowaniem danych użytkownika.

  ./aktualizuj.sh agent-mitre-0.7.0-....tar.gz            # aktualizuje tę instalację
  ./aktualizuj.sh paczka.tar.gz --sucho                    # tylko pokazuje, co by się zmieniło
  ./aktualizuj.sh paczka.tar.gz --wymus                    # pozwala na tę samą lub starszą wersję

Zasady bezpieczeństwa:
- odmawia, gdy serwer działa (zatrzymaj go najpierw), a archiwum musi mieć strukturę paczki (katalog agent-mitre/, plik WERSJA, bez linków i ścieżek spoza katalogu);
- NIGDY nie rusza danych użytkownika: audtyt/, aplikacja-web/dane/ (konta, biblioteka, historia, kopie), .venv, pobrane bazy w dane/, incydent/raporty, incydent/cache,
  testy/zbior-oceny/biblioteka-*.json oraz .git;
- przed zmianą robi kopię bazy aplikacji, a każdy nadpisywany plik, który się różni (np. ręcznie zmieniony), zapisuje w .aktualizacja-kopia/<czas>/ (zostają 3 ostatnie);
- pliki, które zniknęły z paczki, usuwa tylko na podstawie listy z poprzedniej aktualizacji (.instalacja-manifest.json), więc nie skasuje nic Twojego.
"""
import argparse
import fnmatch
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

KAT = Path(__file__).resolve().parent
KORZEN = "agent-mitre"
MANIFEST = ".instalacja-manifest.json"
KOPIE = ".aktualizacja-kopia"
MAKS_ROZMIAR = 200 * 1024 * 1024
ZACHOWAJ = ["audtyt", "aplikacja-web/dane", "aplikacja-web/.venv", "dane/enterprise-attack.json", "dane/capec.xml", "dane/cwe.xml", "dane/cisa-kev.json",
            "dane/d3fend.json", "dane/cache-d3fend", "incydent/raporty", "incydent/cache", "dist", ".git", KOPIE, MANIFEST]
ZACHOWAJ_WZORCE = ["testy/zbior-oceny/biblioteka-*.json", "*/__pycache__/*", "*.pyc"]


class BladAktualizacji(Exception):
    pass


def wersja_liczbowa(w):
    return tuple(int(x) for x in w.split(".") if x.isdigit())


def zachowane(rel):
    rel = rel.replace(os.sep, "/")
    return (any(rel == z or rel.startswith(z + "/") for z in ZACHOWAJ) or any(fnmatch.fnmatch(rel, w) for w in ZACHOWAJ_WZORCE)
            or "__pycache__" in rel.split("/"))


def sprawdz_archiwum(archiwum):
    """Zwraca (nowa wersja, lista plików). Odrzuca wszystko, co nie wygląda jak paczka z zbuduj-paczke.sh."""
    try:
        tar = tarfile.open(archiwum, "r:*")
    except (tarfile.TarError, OSError) as e:
        raise BladAktualizacji(f"Nie można odczytać archiwum: {e}")
    with tar:
        czlonkowie = tar.getmembers()
        if sum(m.size for m in czlonkowie) > MAKS_ROZMIAR:
            raise BladAktualizacji("Archiwum jest podejrzanie duże.")
        pliki = []
        for m in czlonkowie:
            nazwa = m.name.rstrip("/")
            czesci = Path(nazwa).parts
            if nazwa.startswith("/") or ".." in czesci or not czesci or czesci[0] != KORZEN:
                raise BladAktualizacji(f"Archiwum zawiera niedozwoloną ścieżkę: {m.name}")
            if not (m.isfile() or m.isdir()):
                raise BladAktualizacji(f"Archiwum zawiera niedozwolony element (link lub plik specjalny): {m.name}")
            if m.isfile():
                pliki.append("/".join(czesci[1:]))
        for wymagany in ("WERSJA", "aplikacja-web/serwer.py"):
            if wymagany not in pliki:
                raise BladAktualizacji(f"To nie wygląda na paczkę agenta mitre (brak {wymagany}).")
        wersja = tar.extractfile(f"{KORZEN}/WERSJA").read().decode("utf-8").strip()
    if not wersja or not all(c.isdigit() or c == "." for c in wersja):
        raise BladAktualizacji(f"Niepoprawny numer wersji w paczce: {wersja!r}")
    return wersja, pliki


def serwer_dziala(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def rozpakuj(archiwum, cel):
    with tarfile.open(archiwum, "r:*") as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(cel, filter="data")
        else:                                        # starsze Pythony: elementy zostały już sprawdzone w sprawdz_archiwum
            tar.extractall(cel)
    return Path(cel) / KORZEN


def zawartosc_rowna(a, b):
    try:
        return a.stat().st_size == b.stat().st_size and a.read_bytes() == b.read_bytes()
    except OSError:
        return False


def kopia_bazy_przed(sciezka_bazy):
    """Spójna kopia (sqlite backup API) DOKŁADNIE tego pliku bazy, niezależna od stanu globalnego modułu aplikacji; prywatna (0600), katalog 0700."""
    import sqlite3
    katalog = sciezka_bazy.parent / "kopie"
    katalog.mkdir(parents=True, exist_ok=True)
    os.chmod(katalog, 0o700)
    cel, n = katalog / f"aplikacja-przed-aktualizacja-{time.strftime('%Y%m%d-%H%M%S')}.db", 1
    while cel.exists():
        n += 1
        cel = katalog / f"aplikacja-przed-aktualizacja-{time.strftime('%Y%m%d-%H%M%S')}-{n}.db"
    zrodlo = sqlite3.connect(f"file:{sciezka_bazy}?mode=ro", uri=True)
    try:
        docelowa = sqlite3.connect(cel)
        try:
            zrodlo.backup(docelowa)
        finally:
            docelowa.close()
    finally:
        zrodlo.close()
    os.chmod(cel, 0o600)
    return cel


def aktualizuj(katalog, archiwum, sucho=False, wymus=False, bez_pip=False, port=None, wyjscie=print):
    katalog = Path(katalog)
    wersja_nowa, pliki_nowe = sprawdz_archiwum(archiwum)
    plik_wersji = katalog / "WERSJA"
    wersja_stara = plik_wersji.read_text(encoding="utf-8").strip() if plik_wersji.is_file() else "nieznana"
    if not wymus and wersja_stara != "nieznana":
        if wersja_liczbowa(wersja_nowa) == wersja_liczbowa(wersja_stara):
            raise BladAktualizacji(f"Masz już wersję {wersja_stara}. Użyj --wymus, aby zainstalować ją ponownie.")
        if wersja_liczbowa(wersja_nowa) < wersja_liczbowa(wersja_stara):
            raise BladAktualizacji(f"Paczka ({wersja_nowa}) jest starsza niż zainstalowana wersja ({wersja_stara}). Użyj --wymus, aby cofnąć wersję.")
    port = port or int(os.environ.get("MITRE_PORT", "8765"))
    if serwer_dziala(port):
        raise BladAktualizacji(f"Serwer działa na porcie {port}. Zatrzymaj go przed aktualizacją (Ctrl+C albo systemctl --user stop agent-mitre).")

    with tempfile.TemporaryDirectory() as tmp:
        nowe = rozpakuj(archiwum, tmp)
        do_skopiowania, do_zachowania_wlasnych, zmienione = [], 0, []
        for rel in sorted(pliki_nowe):
            if zachowane(rel):
                do_zachowania_wlasnych += 1
                continue
            cel = katalog / rel
            nowy = not cel.exists()
            do_skopiowania.append(rel)
            if not nowy and not zawartosc_rowna(cel, nowe / rel):
                zmienione.append(rel)
        stary_manifest = []
        if (katalog / MANIFEST).is_file():
            try:
                stary_manifest = json.loads((katalog / MANIFEST).read_text(encoding="utf-8")).get("pliki", [])
            except ValueError:
                stary_manifest = []
        do_usuniecia = [r for r in stary_manifest if r not in set(pliki_nowe) and not zachowane(r) and (katalog / r).is_file()]
        wyjscie(f"Wersja: {wersja_stara} -> {wersja_nowa}. Nowych lub zmienionych plików: {len(zmienione) + sum(1 for r in do_skopiowania if not (katalog / r).exists())}, "
                f"do usunięcia (zniknęły z paczki): {len(do_usuniecia)}, danych użytkownika nietkniętych: wszystko w {', '.join(ZACHOWAJ[:4])}…")
        if sucho:
            for r in zmienione[:20]:
                wyjscie(f"  zmieni się: {r}")
            for r in do_usuniecia:
                wyjscie(f"  zostanie usunięty: {r}")
            return {"wersja_stara": wersja_stara, "wersja_nowa": wersja_nowa, "zmienione": zmienione, "usuniete": do_usuniecia, "sucho": True}

        kopia_bazy = None
        sciezka_bazy = Path(os.environ.get("MITRE_BAZA") or katalog / "aplikacja-web" / "dane" / "aplikacja.db")
        if sciezka_bazy.is_file():
            kopia_bazy = kopia_bazy_przed(sciezka_bazy)
            wyjscie(f"Kopia bazy przed aktualizacją: {kopia_bazy}")
        katalog_kopii = katalog / KOPIE / time.strftime("%Y%m%d-%H%M%S")
        for rel in do_skopiowania + do_usuniecia:
            stary = katalog / rel
            if stary.is_file() and (rel in do_usuniecia or not zawartosc_rowna(stary, nowe / rel)):
                (katalog_kopii / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(stary, katalog_kopii / rel)
        for rel in do_skopiowania:
            cel = katalog / rel
            cel.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(nowe / rel, cel)
        for rel in do_usuniecia:
            (katalog / rel).unlink()
            rodzic = (katalog / rel).parent
            while rodzic != katalog and rodzic.is_dir() and not any(rodzic.iterdir()):
                rodzic.rmdir()
                rodzic = rodzic.parent
        (katalog / MANIFEST).write_text(json.dumps({"wersja": wersja_nowa, "pliki": sorted(r for r in pliki_nowe if not zachowane(r))}, indent=1), encoding="utf-8")
        if katalog_kopii.exists():
            wyjscie(f"Poprzednie wersje zmienionych plików: {katalog_kopii}")
            kopie = sorted((katalog / KOPIE).iterdir())
            for stara in kopie[:-3]:
                shutil.rmtree(stara, ignore_errors=True)
        if not stary_manifest:
            wyjscie("Uwaga: to pierwsza aktualizacja z listą plików; pliki, które zniknęły z paczki, zostaną usunięte dopiero przy następnej.")
    venv_py = katalog / "aplikacja-web" / ".venv" / "bin" / "python"
    if venv_py.is_file() and not bez_pip:
        wyjscie("Aktualizuję pakiety Pythona…")
        p = subprocess.run([str(venv_py), "-m", "pip", "install", "--quiet", "-r", str(katalog / "aplikacja-web" / "requirements.txt")], capture_output=True, text=True)
        if p.returncode != 0:
            wyjscie(f"UWAGA: instalacja pakietów nie powiodła się: {p.stderr[-300:]}")
    return {"wersja_stara": wersja_stara, "wersja_nowa": wersja_nowa, "zmienione": zmienione, "usuniete": do_usuniecia, "kopia_bazy": kopia_bazy, "sucho": False}


def pokaz_zmiany(katalog, wyjscie=print):
    plik = Path(katalog) / "CHANGELOG.md"
    if plik.is_file():
        bloki = plik.read_text(encoding="utf-8").split("\n## ")
        if len(bloki) > 1:
            wyjscie("\nCo nowego:\n## " + bloki[1].strip()[:1500])


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("archiwum")
    a.add_argument("--sucho", action="store_true", help="tylko pokaż, co by się zmieniło")
    a.add_argument("--wymus", action="store_true", help="zezwól na tę samą lub starszą wersję")
    a.add_argument("--bez-pip", action="store_true", help="nie aktualizuj pakietów Pythona")
    o = a.parse_args()
    try:
        wynik = aktualizuj(KAT, o.archiwum, sucho=o.sucho, wymus=o.wymus, bez_pip=o.bez_pip)
    except BladAktualizacji as e:
        print(f"Błąd: {e}", file=sys.stderr)
        return 1
    if not wynik["sucho"]:
        pokaz_zmiany(KAT)
        subprocess.run([sys.executable, str(KAT / "aplikacja-web" / "sprawdz_srodowisko.py"), "--pelne"])
        print("\nGotowe. Uruchom aplikację: aplikacja-web/uruchom.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
