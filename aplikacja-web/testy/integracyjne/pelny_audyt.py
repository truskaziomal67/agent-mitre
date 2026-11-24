#!/usr/bin/env python3
"""Pełny audyt przez aplikację na PRAWDZIWYM agencie z włączoną piaskownicą oraz prawdziwe anulowanie (KOSZTUJE ok. 0,5 USD).

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python testy/integracyjne/pelny_audyt.py
Baza jest tymczasowa (konta testowe), ale PDF trafia do prawdziwego audtyt/ (generator zapisuje tam zawsze); skrypt wypisuje nazwy plików do usunięcia.
"""
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

APP = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(APP))
TMP = tempfile.TemporaryDirectory()
os.environ["MITRE_BAZA"] = str(Path(TMP.name) / "integracja.db")
os.environ.pop("MITRE_PIASKOWNICA", None)           # domyślnie włączona: o to chodzi w tym teście

from aplikacja.magazyn import baza  # noqa: E402
import httpx  # noqa: E402
from aplikacja import konfig  # noqa: E402
import serwer  # noqa: E402
import uvicorn  # noqa: E402

PORT = 8793
OCZEKIWANE = ["T1190", "T1505.003", "T1003.008", "T1021.004", "T1053.003", "T1496", "T1070.003", ["T1048.003", "T1071.004"]]
OPIS = ("W sklepie internetowym (8 pracowników, jeden serwer Linux z Apache i PHP, baza MySQL na tym samym serwerze) administrator zauważył, że serwer jest bardzo wolny. "
        "Okazało się, że obciąża go nieznany proces xmrig mielący kryptowaluty. Analiza logów Apache pokazała, że 12 dni wcześniej do formularza wyszukiwania wysłano "
        "złośliwe zapytanie SQL injection, które dało atakującemu dostęp do bazy. Następnie w katalogu uploads/ pojawił się plik shell.php, przez który atakujący wykonywał "
        "polecenia na serwerze. Dodał wpis w crontab uruchamiający koparkę co 5 minut i wyczyścił historię poleceń w .bash_history. Kopii zapasowych nikt nie testował od roku.")


def potomkowie(pid):
    """Procesy potomne (rekurencyjnie) danego procesu: (pid, polecenie)."""
    wyj = subprocess.run(["ps", "-eo", "pid=,ppid=,args="], capture_output=True, text=True).stdout.splitlines()
    dzieci, opis = {}, {}
    for l in wyj:
        czesci = l.split(None, 2)
        if len(czesci) == 3 and czesci[0].isdigit():
            dzieci.setdefault(int(czesci[1]), []).append(int(czesci[0]))
            opis[int(czesci[0])] = czesci[2]
    wynik, stos = [], [pid]
    while stos:
        for d in dzieci.get(stos.pop(), []):
            wynik.append((d, opis[d][:90]))
            stos.append(d)
    return wynik


def czekaj_stan(k, zid, koncowe, limit):
    koniec = time.time() + limit
    while time.time() < koniec:
        a = k.get(f"/api/audyt/{zid}").json()
        if a["stan"] in koncowe:
            return a
        time.sleep(1)
    raise SystemExit(f"audyt {zid} nie skończył się w {limit}s")


def main():
    baza.dodaj_admina("integracja", "Integracja-Haslo-1")
    with mock_port():
        serwer_uv = uvicorn.Server(uvicorn.Config(serwer.app, host="127.0.0.1", port=PORT, log_level="error"))
        threading.Thread(target=serwer_uv.run, daemon=True).start()
        while not serwer_uv.started:
            time.sleep(0.1)
        k = httpx.Client(base_url=f"http://127.0.0.1:{PORT}", timeout=30)
        assert k.post("/api/logowanie", json={"login": "integracja", "haslo": "Integracja-Haslo-1"}).status_code == 200
        wyniki, przed = [], {p.name for p in konfig.AUDYTY.glob("*")}

        print("== 1/2 pełny audyt z piaskownicą ==")
        t0 = time.time()
        zid = k.post("/api/audyt", json={"opis": OPIS, "uzyj_biblioteki": False}).json()["id"]
        a = czekaj_stan(k, zid, ("gotowe", "błąd", "bez-pdf", "limit-kosztu", "limit-tur", "anulowany", "przerwany"), 600)
        nowe = sorted({p.name for p in konfig.AUDYTY.glob("*")} - przed)
        wyniki.append(("audyt kończy się stanem „gotowe”", a["stan"] == "gotowe", f"stan={a['stan']}, błąd={a.get('blad')}"))
        wyniki.append(("powstał PDF i plik Word, bez źródła .md", any(n.endswith(".pdf") for n in nowe) and any(n.endswith(".docx") for n in nowe) and not any(n.endswith(".md") for n in nowe), str(nowe)))
        wyniki.append(("zapisano koszt i czas w historii", a["koszt"] is not None and a["czas_s"] is not None, f"koszt={a['koszt']}, czas={a['czas_s']} s"))
        kroki = [z for z in a["zdarzenia"] if z["typ"] == "narzedzie"]
        wyniki.append(("agent wykonywał polecenia w piaskownicy (są kroki)", len(kroki) >= 5, f"{len(kroki)} kroków"))
        wyniki.append(("żadnego zdarzenia „blad” w przebiegu", not any(z["typ"] == "blad" for z in a["zdarzenia"]), ""))
        pdfy = [n for n in nowe if n.endswith(".pdf")]
        if pdfy:
            w = subprocess.run(["python3", "-I", str(konfig.KAT / "narzedzia" / "waliduj_audyt.py"), "--pdf", str(konfig.AUDYTY / pdfy[0])], capture_output=True, text=True)
            wyniki.append(("walidator PDF: 0 błędów", "0 błędów" in w.stdout, w.stdout.strip().splitlines()[-1] if w.stdout.strip() else w.stderr[-200:]))
            sys.path.insert(0, str(konfig.KAT / "testy"))
            import ocena_agenta as oa
            dokladnie, czesciowo, brak, _ = oa.ocen(OCZEKIWANE, oa.z_pdf(konfig.AUDYTY / pdfy[0]))
            print(f"   trafność technik (informacyjnie, wynik modelu nie jest deterministyczny): dokładnie {len(dokladnie)}/{len(OCZEKIWANE)}, częściowo {len(czesciowo)}, brak {brak}")
        print(f"   audyt trwał {round(time.time() - t0)} s, koszt {a['koszt']}")

        print("== 2/2 prawdziwe anulowanie ==")
        zid2 = k.post("/api/audyt", json={"opis": OPIS, "uzyj_biblioteki": False}).json()["id"]
        koniec = time.time() + 120
        while time.time() < koniec and not any(d for d in potomkowie(os.getpid()) if "claude" in d[1].lower()):
            time.sleep(0.5)
        time.sleep(8)                                         # agent zdąży wykonać kilka kroków
        wyniki.append(("w trakcie pracy agent ma proces potomny claude", any("claude" in d[1].lower() for d in potomkowie(os.getpid())), ""))
        t1 = time.time()
        k.post(f"/api/audyt/{zid2}/anuluj")
        a2 = czekaj_stan(k, zid2, ("anulowany", "gotowe", "błąd"), 60)
        wyniki.append(("audyt kończy się stanem „anulowany”", a2["stan"] == "anulowany", f"stan={a2['stan']} po {round(time.time() - t1, 1)} s"))
        time.sleep(4)
        reszta = [d for d in potomkowie(os.getpid()) if any(s in d[1].lower() for s in ("claude", "bwrap", "mitre", "libreoffice", "soffice"))]
        wyniki.append(("po anulowaniu nie zostają procesy claude/bwrap/narzędzia", not reszta, str(reszta)))
        nowe2 = sorted({p.name for p in konfig.AUDYTY.glob("*")} - przed - set(nowe))
        wyniki.append(("anulowany audyt nie zostawił PDF-a", not any(n.endswith(".pdf") for n in nowe2), str(nowe2)))

        print()
        bledy = 0
        for opis, ok, szczegol in wyniki:
            bledy += not ok
            print(f"[{'OK ' if ok else 'BŁĄD'}] {opis}" + (f"  ({szczegol})" if szczegol else ""))
        pliki = sorted({p.name for p in konfig.AUDYTY.glob("*")} - przed)
        print(f"\nPliki utworzone w audtyt/ przez ten test (do usunięcia): {pliki}")
        serwer_uv.should_exit = True
        return 1 if bledy else 0


class mock_port:
    def __enter__(self):
        from unittest import mock
        self.p = mock.patch.object(konfig, "PORT", PORT)
        self.p.start()

    def __exit__(self, *a):
        self.p.stop()


if __name__ == "__main__":
    sys.exit(main())
