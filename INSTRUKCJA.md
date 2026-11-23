# Agent mitre: instalacja i użycie (wersja dla testera)

Aplikacja działa **wyłącznie na Twoim komputerze** i korzysta z **Twojego własnego konta Claude**. Nie ma żadnych wspólnych poświadczeń,
a autor nie ma dostępu do Twoich opisów ani audytów. Wszystko, co wpiszesz, jest przetwarzane przez Twój Claude (API Anthropic).

## Czego potrzebujesz
- Linux lub macOS, Python 3.10+;
- **Claude Code** zalogowany Twoim kontem (abonament albo klucz API): https://code.claude.com/docs/en/setup , potem `claude auth login`;
- **LibreOffice** (zamiana audytu na PDF) i **pdftotext** (pakiet poppler-utils);
- ok. 300 MB miejsca (pobierane bazy MITRE ATT&CK, CAPEC, CWE, D3FEND, CISA KEV) i dostęp do internetu przy instalacji.

## Instalacja (raz)
```bash
tar xzf agent-mitre-*.tar.gz
cd agent-mitre/aplikacja-web
./instaluj.sh
```
Instalator sprawdza system i wypisuje, czego brakuje (z podpowiedzią, jak to doinstalować), tworzy środowisko Pythona, pobiera bazy wiedzy
i zakłada Twoje konto administratora (login + hasło min. 12 znaków, mała i wielka litera, cyfra).

## Uruchomienie
```bash
cd agent-mitre/aplikacja-web
./uruchom.sh
```
Otwórz w przeglądarce **http://127.0.0.1:8765/** i zaloguj się. W nagłówku strony widać, z którego konta Claude rozliczane są audyty
(adres jest zamaskowany). Aplikacja nie startuje, jeśli nie jesteś zalogowany do Claude. Zatrzymanie: `Ctrl+C`.

## Jak używać
1. Zakładka **Audyt**: wklej opis incydentu albo wczytaj plik (.txt, .md, .log, .docx, .pdf), zaznacz opcje, kliknij „Przygotuj audyt”.
   Audyt trwa zwykle 2–4 minuty (ok. 0,5 USD w przeliczeniu na tokeny; przy abonamencie zużywa jego limity). PDF pojawia się na liście i w `audtyt/`.
2. Zakładka **Biblioteka przypadków**: Twoja lokalna baza zanonimizowanych incydentów z zatwierdzonymi technikami ATT&CK. Agent szuka w niej
   podobnych przypadków. Nie wpisuj tu danych osobowych ani nazw firm (aplikacja blokuje PESEL, NIP, e-mail, IP, numery kart/kont/telefonów).
3. Zakładka **Ustawienia**: motyw jasny/ciemny/automatyczny, kolor akcentu, rozmiar tekstu, gęstość układu, animacje i domyślne opcje audytu. Zmiany działają od razu i są zapisane na Twoim koncie.
4. Wymiana biblioteki z autorem: `./admin.sh eksport-biblioteki plik.json` oraz `./admin.sh import-biblioteki plik.json`.

## Przydatne polecenia (w `aplikacja-web`)
- `./admin.sh lista | dodaj <login> | haslo <login> | dziennik` — konta i dziennik zdarzeń;
- `python3 sprawdz_srodowisko.py --pelne` — diagnostyka, gdy coś nie działa;
- `.venv/bin/python -m unittest discover -s testy` — testy (wymagają `pip install -r requirements-dev.txt`);
- aktualizacja baz wiedzy: `cd .. && python3 -I narzedzia/baza_wiedzy.py --aktualizuj`.

## Agent w Claude Code (opcjonalnie)
`./agenty/zainstaluj.sh` (z katalogu `agent-mitre`) instaluje agenta `agent-mitre` w `~/.claude/agents` z poprawną ścieżką Twojej instalacji.

## Ważne
- Aplikacja nasłuchuje tylko na `127.0.0.1`, po zwykłym HTTP. Nie wystawiaj jej do sieci bez HTTPS.
- Agent ma dostęp do poleceń powłoki ograniczony listą zakazów, a nie piaskownicą. Nie wklejaj opisów z niezaufanych źródeł bez przejrzenia.
- Wynik audytu to materiał roboczy wymagający weryfikacji przez człowieka.
