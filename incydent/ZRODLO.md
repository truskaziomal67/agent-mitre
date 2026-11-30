# Skąd jest ten kod
Kopia robocza modułu mapowania incydentu na MITRE ATT&CK (`incydent.sh`, `narzedzia/incydent_raport.py`, `incydent_ai.py`)
z projektu `mitre-incydent-raport` (commit `915ff88`, 2026-11-23).
Zawiera tylko to, czego używa agent mitre i aplikacja webowa. Pominięto testy, skrypty oceny, przykłady i raporty (dane klientów).
Zmiany: domyślna ścieżka bazy ATT&CK to `../dane/enterprise-attack.json` względem repozytorium (zamiast katalogu domowego). Usunięto raport dla klienta (`--klient`, `raport_docx.py`) i tłumaczenie (`--tlumacz`, `tlumaczenie.py`).
Od teraz kopia w tym repozytorium jest tą, której używa aplikacja; oryginał w `~/claude/programowanie/` nie jest już potrzebny do jej działania.
