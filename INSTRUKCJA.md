# Agent mitre: instalacja i użycie (wersja dla testera)

Aplikacja działa **wyłącznie na Twoim komputerze** i korzysta z **Twojego własnego konta Claude**. Nie ma żadnych wspólnych poświadczeń,
a autor nie ma dostępu do Twoich opisów ani audytów. Wszystko, co wpiszesz, jest przetwarzane przez Twój Claude (API Anthropic).

## Czego potrzebujesz
- Linux lub macOS, Python 3.10+;
- **Claude Code** zalogowany Twoim kontem (abonament albo klucz API): https://code.claude.com/docs/en/setup , potem `claude auth login`;
- **LibreOffice** (zamiana audytu na PDF i eksport do Worda) i **pdftotext** (pakiet poppler-utils);
- **piaskownica agenta**: na Linuksie pakiety `bubblewrap` i `socat` (`sudo apt install bubblewrap socat`); na macOS jest wbudowana. Instalator to sprawdza;
- ok. 300 MB miejsca (pobierane bazy MITRE ATT&CK, CAPEC, CWE, D3FEND, CISA KEV) i dostęp do internetu przy instalacji.

## Instalacja (raz)
```bash
tar xzf agent-mitre-*.tar.gz        # albo, z archiwum zip:  unzip agent-mitre-*.zip
cd agent-mitre/aplikacja-web
./instaluj.sh                       # jeśli skrypty nie mają uprawnień do uruchomienia:  bash instaluj.sh
```
Instalator sprawdza system i wypisuje, czego brakuje (z podpowiedzią, jak to doinstalować), tworzy środowisko Pythona, pobiera bazy wiedzy
i zakłada Twoje konto administratora (login + hasło min. 12 znaków, mała i wielka litera, cyfra).

## Uruchomienie
```bash
cd agent-mitre/aplikacja-web
./uruchom.sh
```
Otwórz w przeglądarce **http://127.0.0.1:8765/** i zaloguj się. W nagłówku strony widać, z którego konta Claude rozliczane są audyty
(adres jest zamaskowany). Aplikacja nie startuje, jeśli nie jesteś zalogowany do Claude albo brakuje piaskownicy. Zatrzymanie: `Ctrl+C`.
Autostart po zalogowaniu do komputera (opcjonalnie): `./zainstaluj-usluge.sh --wlacz`.

## Jak używać
1. Zakładka **Audyt**: wklej opis incydentu albo wczytaj plik (.txt, .md, .log, .docx, .pdf), zaznacz opcje, kliknij „Przygotuj audyt”.
   Audyt trwa zwykle 2–4 minuty (ok. 0,5 USD w przeliczeniu na tokeny; przy abonamencie zużywa jego limity). Możesz go anulować, a po odświeżeniu strony wrócisz do trwającego.
   Gotowe audyty są w „Moich audytach”: PDF, podgląd, Word, szczegóły i przycisk „Do biblioteki”. Widzisz tylko własne.
   Opis incydentu możesz też utworzyć z alertów systemu SIEM (Wazuh): trzecia zakładka **Z SIEM** wczytuje alerty z pliku JSON/NDJSON albo, po skonfigurowaniu
   zmiennych `MITRE_WAZUH_*` (patrz `aplikacja-web/README.md`), prosto z Wazuh Indexera. To funkcja opcjonalna: aplikacja tylko czyta alerty (niczego w SIEM nie zmienia),
   pozwala wybrać alerty i zamaskować adresy IP, hosty i loginy przed wysłaniem do modelu. Sprawdź powstały opis przed uruchomieniem audytu.
2. Zakładka **Biblioteka przypadków**: Twoja lokalna baza zanonimizowanych incydentów z zatwierdzonymi technikami ATT&CK. Agent szuka w niej podobnych przypadków. Nie wpisuj tu danych
   osobowych ani nazw firm (aplikacja blokuje PESEL, NIP, e-mail, IP, numery kart/kont/telefonów). Własne wpisy możesz zmieniać i usuwać.
3. Zakładka **Ustawienia**: wygląd (motyw, kolor akcentu, rozmiar tekstu), model agenta, a także konto: zmiana hasła, logowanie dwuskładnikowe (zalecane), aktywne sesje i Twoja aktywność.
4. Wymiana biblioteki z autorem: `./admin.sh eksport-biblioteki plik.json` oraz `./admin.sh import-biblioteki plik.json`.

## Przydatne polecenia (w `aplikacja-web`)
- `./admin.sh lista | dodaj <login> | haslo <login> | wylacz-2fa <login> | dziennik | kopia` — konta, kopia zapasowa bazy i dziennik zdarzeń;
- `python3 sprawdz_srodowisko.py --pelne` — diagnostyka, gdy coś nie działa;
- `../testy.sh` — testy (wymagają `pip install -r requirements-dev.txt`);
- aktualizacja baz wiedzy: `cd .. && python3 -I narzedzia/baza_wiedzy.py --aktualizuj`.

## Aktualizacja do nowej wersji
Zatrzymaj aplikację i w katalogu `agent-mitre` uruchom `./aktualizuj.sh nowa-paczka.tar.gz` (najpierw `--sucho`, żeby zobaczyć zmiany). Twoje konta, audyty, biblioteka, ustawienia i pobrane bazy zostają,
przed zmianą powstaje kopia bazy, a zmienione przez Ciebie pliki trafiają do `.aktualizacja-kopia/`. Co nowego: `CHANGELOG.md`.

## Agent w Claude Code (opcjonalnie)
`./agenty/zainstaluj.sh` (z katalogu `agent-mitre`) instaluje agenta `agent-mitre` w `~/.claude/agents` z poprawną ścieżką Twojej instalacji.

## Ważne
- Aplikacja nasłuchuje tylko na `127.0.0.1`, po zwykłym HTTP. Nie wystawiaj jej do sieci bez HTTPS (opis pracy za reverse proxy w `aplikacja-web/README.md`).
- Polecenia agenta działają w piaskownicy (zapis tylko w `audtyt/` i `dane/`, brak dostępu do reszty katalogu domowego, sieć tylko do źródeł danych), ale opis incydentu jest daną niezaufaną:
  nie wklejaj tekstów z nieznanych źródeł bez przejrzenia.
- Wynik audytu to materiał roboczy wymagający weryfikacji przez człowieka.
