# Skąd jest ten kod
Kopia robocza modułu mapowania incydentu na MITRE ATT&CK (`incydent.sh`, `narzedzia/incydent_raport.py`, `incydent_ai.py`,
`raport_docx.py`, `tlumaczenie.py`) z projektu `mitre-incydent-raport` (commit `915ff88`, 2026-11-23).
Zawiera tylko to, czego używa agent mitre i aplikacja webowa. Pominięto testy, skrypty oceny, przykłady i raporty (dane klientów).
Jedyna zmiana: domyślna ścieżka bazy ATT&CK to `../dane/enterprise-attack.json` względem repozytorium (zamiast katalogu domowego).
Od teraz kopia w tym repozytorium jest tą, której używa aplikacja; oryginał w `~/claude/programowanie/` nie jest już potrzebny do jej działania.
