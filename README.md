# Agent mitre

Agent AI (Claude), który z opisu incydentu cyberbezpieczeństwa przygotowuje wstępny audyt zgodny z **ISO/IEC 27001:2022** w PDF i Wordzie.
Mapuje zdarzenia na **MITRE ATT&CK**, **CAPEC**, **CWE**, **CVE** i **D3FEND**. Działa jako lokalna aplikacja webowa albo jako agent w Claude Code.

> Wynik jest materiałem roboczym, a nie certyfikacją. Musi go zweryfikować człowiek.

## Funkcje

### Audyt incydentu
- Mapowanie na techniki ATT&CK: wyszukiwarka offline (BM25 i słownik PL→EN) oraz obowiązkowa ocena modelu, z cytatem z opisu i poziomem pewności przy każdej technice.
- Wzorce ataku CAPEC, słabości CWE, podatności CVE (CISA KEV i NVD) oraz środki obronne D3FEND.
- Ocena poufności, integralności, dostępności, autentyczności, rozliczalności i niezawodności.
- Ustalenia audytowe (NZ-W, NZ-M, UW), ocena zabezpieczeń Załącznika A i plan działań korygujących.
- Walidator, który przed zapisem sprawdza strukturę, zgodność liczb i istnienie identyfikatorów.
- Wynik w PDF i Wordzie.

### Aplikacja webowa
- Opis wklejony albo wczytany z pliku `.txt`, `.md`, `.log`, `.docx` lub `.pdf`.
- Kolejka audytów, anulowanie, historia i podgląd PDF.
- Biblioteka zanonimizowanych przypadków; podobne przypadki są podpowiedzią dla agenta.
- Import alertów **Wazuh** (plik lub Indexer, tylko odczyt) z maskowaniem adresów, hostów i loginów.
- Konta administratorów, logowanie dwuskładnikowe (TOTP), sesje, dziennik zdarzeń i kopie zapasowe.
- Wybór modelu (Sonnet lub Opus), motyw jasny i ciemny.
- Polecenia agenta uruchamiane w piaskownicy systemu operacyjnego.

### Dodatki w repozytorium
- `agenty/agent-mitre-lata.md`: ćwiczebne łatanie zabezpieczeń w fikcyjnym środowisku `srodowisko-demo/`.
- `agenty/agent-ogolny-ai.md`: ogólny asystent analityka.
- `demo-siem/`: laboratorium Wazuh w Dockerze z symulowanymi incydentami ([opis](demo-siem/README.md)).

## Wymagania
- Linux lub macOS, Python 3.10 lub nowszy;
- [Claude Code](https://code.claude.com/docs/en/setup) zalogowany własnym kontem (`claude auth login`) albo własny `ANTHROPIC_API_KEY`;
- LibreOffice i `pdftotext` (pakiet `poppler-utils`);
- na Linuksie `bubblewrap` i `socat` (piaskownica; na macOS jest wbudowana);
- ok. 300 MB miejsca i internet przy instalacji (bazy MITRE i CISA).

Na Ubuntu i Debianie:

```bash
sudo apt install git python3-venv libreoffice-writer poppler-utils bubblewrap socat
```

## Instalacja aplikacji

Repozytorium jest prywatne: potrzebujesz zaproszenia od właściciela i zalogowanego `git` (np. `gh auth login`, potem `gh auth setup-git`).

```bash
git clone https://github.com/truskaziomal67/agent-mitre.git
cd agent-mitre/aplikacja-web
./instaluj.sh      # sprawdza system, instaluje pakiety, pobiera bazy, zakłada konto
./uruchom.sh       # potem otwórz http://127.0.0.1:8765/
```

Hasło administratora musi mieć co najmniej 12 znaków, małą i wielką literę oraz cyfrę.
Autostart po zalogowaniu do komputera (systemd, opcjonalnie): `./zainstaluj-usluge.sh --wlacz`.

## Instalacja samego agenta w Claude Code

Bez aplikacji webowej (piaskownica nie jest wtedy potrzebna):

```bash
git clone https://github.com/truskaziomal67/agent-mitre.git
cd agent-mitre
python3 -I narzedzia/baza_wiedzy.py --aktualizuj   # pobiera bazy wiedzy
./agenty/zainstaluj.sh                             # kopiuje agentów do ~/.claude/agents
./mitre.sh "Pliki zaszyfrowane, usunięte shadow copies, notatka z okupem"
```

`mitre.sh` przyjmuje też plik (`-f opis.txt`) i standardowe wejście. Opcja `-s` uruchamia samą wyszukiwarkę offline, bez modelu.
W sesji Claude Code można też po prostu poprosić o użycie agenta `agent-mitre`. Gotowe audyty trafiają do `audtyt/`.

`zainstaluj.sh` zastępuje agentów o tych samych nazwach (poprzednie wersje zapisuje jako `*.bak`).
Po przeniesieniu katalogu uruchom go ponownie.

## Aktualizacja

```bash
git pull
cd aplikacja-web && ./instaluj.sh --bez-konta      # po zatrzymaniu aplikacji
```

## Prywatność i bezpieczeństwo
- Opis incydentu przetwarzany przez agenta **trafia do API Anthropic** na Twoim koncie. Nie wklejaj danych, których nie wolno Ci tam wysłać.
- Typowy audyt w aplikacji to ok. 0,5 USD w przeliczeniu na tokeny (przy abonamencie zużywa jego limity).
- Aplikacja nasłuchuje tylko na `127.0.0.1` po zwykłym HTTP. Nie wystawiaj jej do sieci bez HTTPS.
- Opis incydentu jest daną niezaufaną: przejrzyj tekst z nieznanego źródła, zanim go wkleisz.
- Nazwy zabezpieczeń ISO w `dane/` to robocze tłumaczenie; przed użyciem u klienta sprawdź je z egzemplarzem normy.

## Testy

```bash
./testy.sh         # szybkie, bez kosztów; wymagają zainstalowanej aplikacji i pobranych baz
./testy.sh --e2e   # dodatkowo w przeglądarce (Playwright, requirements-dev.txt)
```

## Dokumentacja
- [INSTRUKCJA.md](INSTRUKCJA.md): obsługa aplikacji krok po kroku.
- [aplikacja-web/README.md](aplikacja-web/README.md): konfiguracja, zabezpieczenia, układ kodu.
- [CHANGELOG.md](CHANGELOG.md): historia zmian.
