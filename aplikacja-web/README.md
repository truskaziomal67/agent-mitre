# Agent mitre: aplikacja webowa (lokalna, z logowaniem administratorów)

Strona, na której zalogowany administrator wkleja opis incydentu albo wczytuje własny plik (.txt, .md, .log, .docx, .pdf), a agent
mitre (Claude, Agent SDK) przygotowuje audyt ISO/IEC 27001:2022 w PDF. Instrukcja agenta to `../agenty/agent-mitre.md`
(jedno źródło prawdy), narzędzia to te same skrypty z `../narzedzia/`.

## Instalacja i uruchomienie (lokalnie, na własnym koncie Claude)
Aplikacja jest przeznaczona do pracy **lokalnej**: każdy użytkownik instaluje własną kopię i korzysta z **własnego konta Claude** zalogowanego
na swoim komputerze. Nie ma wspólnych poświadczeń ani udostępniania czyjegoś abonamentu (zgodnie z zasadami Anthropic: logowanie abonamentem
Free/Pro/Max w cudzej aplikacji sieciowej jest niedozwolone, lokalne `claude auth login` na własnym komputerze jest dozwolone).

    ./instaluj.sh              # raz: sprawdzenie systemu, pakiety, pobranie baz wiedzy, konto administratora
    ./uruchom.sh               # potem http://127.0.0.1:8765/

- Serwer **nie startuje**, jeśli komputer nie ma zalogowanego Claude Code (albo własnego `ANTHROPIC_API_KEY`), LibreOffice, `pdftotext`
  i pobranych baz; wypisuje, czego brakuje i jak to naprawić (`python3 sprawdz_srodowisko.py --pelne` robi to samo na żądanie).
- Nagłówek strony pokazuje, z którego konta Claude (zamaskowanego) rozliczane są audyty.
- Zmienne: `MITRE_PORT` (domyślnie 8765), `MITRE_MODEL` (domyślnie `sonnet`), `MITRE_BAZA` (ścieżka bazy).
- Aplikacja nie zależy od nazwy ani położenia katalogu: wszystkie ścieżki są względne. Instrukcje agentów w `../agenty/*.md` są szablonami
  ze znacznikiem `{{KAT}}`, który aplikacja podstawia przy każdym audycie (`../agenty/zainstaluj.sh` robi to samo dla agentów w Claude Code).
- Paczka dla testera: `../zbuduj-paczke.sh` (tylko zacommitowane pliki, bez audytów, kont, bibliotek i baz); instrukcja w `../INSTRUKCJA.md`.

## Administratorzy (tylko Ty jako twórca)
Konta zakłada wyłącznie twórca z powłoki; aplikacja webowa nie ma rejestracji ani zarządzania kontami (to sprawdza test).
    ./admin.sh dodaj <login> | lista | haslo <login> | wylacz <login> | wlacz <login> | usun <login>
    ./admin.sh odblokuj <login>  # po zablokowaniu przez nieudane logowania
    ./admin.sh dziennik [N]      # kto się logował, jakie pliki wczytał, jakie audyty uruchomił i pobrał
Baza SQLite: `dane/aplikacja.db` (katalog 0700, plik 0600, poza gitem). Hasła: scrypt z solą, min. 12 znaków, mała i wielka litera, cyfra.
Zmiana hasła i wyłączenie konta zamykają jego sesje. Sesja: ciasteczko `HttpOnly`, `SameSite=Strict`, w bazie tylko skrót tokenu;
wygasa po 2 h bezczynności lub 12 h. Po 5 nieudanych próbach logowanie konta jest blokowane na 15 min.

## Dostęp i zabezpieczenia
- serwer słucha wyłącznie na `127.0.0.1`; odrzucane są żądania z obcym `Host` lub `Origin`;
- każde żądanie (poza stroną logowania i plikami CSS/JS) wymaga zalogowania;
- CSP bez kodu inline (`script-src 'self'; style-src 'self'`), `X-Frame-Options: DENY`, `no-store`;
- pobieranie PDF tylko z `audtyt/`; wczytywane pliki nie są zapisywane (tekst trafia do pola, które możesz poprawić).
- Aplikacja działa po zwykłym HTTP na localhoście. Udostępnienie innym osobom w sieci wymaga HTTPS (reverse proxy), `Secure` na ciasteczku
  i zmiany nasłuchu. Nie rób tego bez tego.

## Ustawienia użytkownika (zakładka „Ustawienia”)
Każdy administrator ma własne ustawienia, zapisane na jego koncie (obowiązują na każdym urządzeniu) i stosowane od razu, z podglądem na żywo.
- **Wygląd:** motyw (automatyczny wg systemu / jasny / ciemny), kolor akcentu (granatowy, zielony, fioletowy, bordowy, turkusowy, grafitowy),
  rozmiar tekstu (4 stopnie), gęstość układu (standardowa / zwarta), animacje (wg systemu / wyłączone).
- **Audyt:** domyślny stan opcji „Użyj biblioteki przypadków” i rozwijanie szczegółów kroków agenta.
- „Przywróć domyślne” czyści ustawienia konta. Ostatni wygląd jest też zapamiętywany w przeglądarce (`localStorage`), żeby motyw
  stosował się przed wyświetleniem strony (bez migania) także na ekranie logowania.
- **Jak dodać nowe ustawienie:** w `ustawienia.py` (słownik `SCHEMAT`: typ, wartości, etykiety, domyślna). Formularz i walidacja biorą dane
  stamtąd. Jeśli ustawienie zmienia wygląd, dopisz regułę `:root[data-<klucz>="<wartość>"]` w `statyczne/styl.css` oraz wartość w `statyczne/motyw.js`
  i `STYLOWE` w `app.js`; testy (`testy/test_ustawienia.py`) wykryją brakujący styl lub rozjazd.
- Każda paleta akcentu ma kontrast co najmniej 4,5:1 (WCAG AA) w obu motywach, co sprawdza test.

## Wczytywanie plików
Limit 2 MB i 20 000 znaków (dłuższy opis jest odrzucany z komunikatem, nie ucinany po cichu). `.docx` czytany bez parsera XML (ochrona
przed bombami XML/zip), `.pdf` przez `pdftotext` (limit 40 stron i 30 s; skan bez warstwy tekstowej da błąd). Pliki są niezaufane.

## Wspólna biblioteka przypadków
Zakładka „Biblioteka przypadków”: każdy administrator może dodać zanonimizowany opis incydentu wraz z zatwierdzonymi technikami ATT&CK
(opcjonalnie z audytem w PDF, do 5 MB). Wpisy widzą wszyscy administratorzy; z aplikacji nie można ich edytować ani usuwać
(`./admin.sh przypadki`, `./admin.sh przypadek-usun <nr>` robi to tylko twórca).
- **Dane wrażliwe:** wymagane potwierdzenie anonimizacji oraz automatyczna blokada wykrytego PESEL, NIP, e-maila, adresu IP (poza
  dokumentacyjnymi), numeru karty, konta (IBAN PL) i telefonu, także w załączonym PDF. Wartości nie są zwracane, tylko typ i liczba.
  Nazw firm i instytucji maszyna nie wykryje, to odpowiedzialność autora.
- **Jak agent z tego korzysta:** model nie jest douczany. Serwer wyszukuje do 3 najbardziej podobnych przypadków (TF-IDF, próg
  podobieństwa) i podaje je w zadaniu jako dane pomocnicze (bez dostępu agenta do bazy). Agent traktuje je jako podpowiedzi kandydatów
  i musi potwierdzić każdą technikę cytatem z NOWEGO opisu. Audyt ma podsekcję „Podobne incydenty z biblioteki” (nr, tytuł,
  podobieństwo, techniki wspólne, bez przepisywania opisów). Opcję można wyłączyć przy uruchamianiu audytu.
- **Wymiana między instalacjami:** każda instalacja ma własną bibliotekę (widoczną dla jej administratorów). Przypadki można przekazać
  plikiem: `./admin.sh eksport-biblioteki plik.json` i `./admin.sh import-biblioteki plik.json` (import przechodzi tę samą walidację i blokadę
  danych wrażliwych, duplikaty są pomijane, autor oznaczany jako `import/<autor>`).
- **Poufność:** fragmenty użytych przypadków (do 700 znaków każdy) trafiają do modelu razem z nowym opisem.
- **Pomiar:** `./admin.sh eksportuj` zapisuje przypadki do `../testy/zbior-oceny/biblioteka-*.json` (poza gitem), a
  `python3 -I ../testy/ocena_biblioteki.py` liczy pokrycie technik z wyłączaniem własnego przypadku (leave-one-out). Przy <10
  przypadkach wynik jest tylko orientacyjny.

## Szablon raportu (po stronie serwera)
Szablon audytu jest dołączony do aplikacji: `szablony/audyt-iso27001-szablon.md`. Agent dostaje jego pełną ścieżkę z serwera w każdym
zadaniu, a użytkownicy strony nie potrzebują go u siebie (strona tylko wysyła opis i pobiera PDF). Oryginał jest w `../szablony/`
(używa go też agent w CLI). Po zmianie oryginału uruchom `./synchronizuj-szablon.sh`; test wykrywa rozjazd obu kopii, a serwer nie
wystartuje bez szablonu. Po zmianie kodu aplikacji lub szablonu uruchom serwer ponownie (działający serwer nie widzi zmian).

## Ograniczenia agenta (bramka w `serwer.py`)
Narzędzia: Bash, Read, Grep, Glob. Zapis, WebFetch/WebSearch i podagenci wyłączone; agent nie ma dostępu do `dane/` (baza haseł) ani `.venv`.
Bash: zablokowane m.in. `curl`, `wget`, `ssh`, `sudo`, `pip`, `sqlite3`, `.claude/`, `rm` poza `/tmp`. Treść zapisywana przez
`cat <<'EOF'` (opis incydentu, tekst audytu) jest traktowana jako dane i nie jest sprawdzana listą zakazów, bo opisy ataków naturalnie
zawierają te słowa. Heredoc dla interpretera, niecytowany lub z potokiem do powłoki jest sprawdzany w całości.
To lista zakazów, NIE piaskownica: Bash może w zasadzie więcej, niż wymienia lista. Opis incydentu jest daną niezaufaną.
Przy większych wymaganiach uruchom całość w kontenerze.

## Poufność i koszt
Opis jest przetwarzany przez model Claude (API Anthropic), bo model jest agentem. Pole „--ai” to dodatkowe, osobne wywołanie drugiego
modelu. Audyt: ok. 2–4 minuty i ok. $0,5. Naraz działa jeden audyt. Gdy agent nie zapisze PDF, aplikacja pokazuje to jako błąd.

## Testy
    .venv/bin/python -m unittest discover -s testy      # baza, logowanie, pliki, bramka agenta; nie uruchamia agenta (bez kosztów)
(Do testów: `.venv/bin/pip install -r requirements-dev.txt`.)

## Układ plików
`serwer.py` (API) · `baza.py` (konta, sesje, dziennik) · `przypadki.py` (biblioteka) · `ustawienia.py` · `sprawdz_srodowisko.py` · `instaluj.sh` · `pliki.py` (wczytywanie) · `admin.py` (CLI) · `strony/*.html` ·
`statyczne/styl.css`, `motyw.js`, `app.js`, `logowanie.js`
