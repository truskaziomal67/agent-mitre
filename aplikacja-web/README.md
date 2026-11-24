# Agent mitre: aplikacja webowa (lokalna, z logowaniem administratorów)

Strona, na której zalogowany administrator wkleja opis incydentu albo wczytuje własny plik (.txt, .md, .log, .docx, .pdf), a agent mitre (Claude, Agent SDK)
przygotowuje audyt ISO/IEC 27001:2022 w PDF. Instrukcja agenta to `../agenty/agent-mitre.md` (jedno źródło prawdy), narzędzia to skrypty z `../narzedzia/` i `../incydent/`.
Wersja: plik `../WERSJA`, zmiany: `../CHANGELOG.md`.

## Instalacja i uruchomienie (lokalnie, na własnym koncie Claude)
Aplikacja jest przeznaczona do pracy **lokalnej**: każdy użytkownik instaluje własną kopię i korzysta z **własnego konta Claude** zalogowanego na swoim komputerze.
Nie ma wspólnych poświadczeń ani udostępniania czyjegoś abonamentu (zgodnie z zasadami Anthropic logowanie abonamentem Free/Pro/Max w cudzej aplikacji sieciowej jest
niedozwolone, lokalne `claude auth login` na własnym komputerze jest dozwolone).

    ./instaluj.sh              # raz: sprawdzenie systemu, pakiety, pobranie baz wiedzy, konto administratora
    ./uruchom.sh               # potem http://127.0.0.1:8765/

- Serwer **nie startuje**, jeśli komputer nie ma zalogowanego Claude Code (albo własnego `ANTHROPIC_API_KEY`), LibreOffice, `pdftotext`, piaskownicy (bubblewrap i socat) i pobranych
  baz; wypisuje, czego brakuje i jak to naprawić (`python3 sprawdz_srodowisko.py --pelne` robi to samo na żądanie).
- Nagłówek strony pokazuje, z którego konta Claude (zamaskowanego) rozliczane są audyty, a stopka wersję aplikacji.
- Zmienne: `MITRE_PORT` (domyślnie 8765), `MITRE_BAZA` (ścieżka bazy), `MITRE_PIASKOWNICA=wylaczona` (niezalecane, patrz niżej), `MITRE_HOSTY`, `MITRE_COOKIE_SECURE`, `MITRE_ZAUFANY_PROXY`, `MITRE_WAZUH_*` (import z SIEM, patrz niżej).
- Aplikacja nie zależy od nazwy ani położenia katalogu: ścieżki są względne, a instrukcje agentów to szablony ze znacznikiem `{{KAT}}` (`../agenty/zainstaluj.sh` instaluje je w Claude Code).
- **Autostart:** `./zainstaluj-usluge.sh --wlacz` (usługa systemd użytkownika, bez uprawnień administratora; bez `--wlacz` tylko zapisuje plik usługi). Usunięcie: `--usun`.

## Audyty
- **Kolejka:** jeden agent pracuje naraz; kolejne zgłoszenia czekają z widoczną pozycją. Limit: 2 audyty w toku lub w kolejce na użytkownika, 6 łącznie, ograniczenie częstotliwości zgłoszeń.
- **Anulowanie:** przycisk „Anuluj audyt” zatrzymuje agenta i jego procesy (sprawdzone na prawdziwym agencie: po anulowaniu nie zostają procesy `claude`, `bwrap` ani narzędzia, a PDF nie powstaje).
- **Powrót:** po odświeżeniu strony widok wraca do trwającego audytu (przebieg odtwarzany od początku). Po restarcie serwera audyty, które trwały, oznaczane są jako „przerwany”.
- **Historia:** „Moje audyty” w bazie: stan, koszt, czas, pliki, przebieg; każdy widzi tylko własne (cudze dają 404). Istniejące pliki PDF bez właściciela przypisuje twórca:
  `./admin.sh przypisz-audyty <login>` (bez tego nikt ich nie widzi w aplikacji).
- **Pliki wynikowe:** PDF, podgląd PDF w oknie aplikacji i Word (.docx tworzony od razu przez generator obok PDF; dla audytów bez pliku Word aplikacja zwraca komunikat o braku). Źródło Markdown nie jest zapisywane w `audtyt/`.
- **Koszt i model:** w Ustawieniach wybierasz model (Sonnet domyślnie, Opus). Aplikacja nie ogranicza kosztu audytu (typowy audyt to ok. 0,5 USD w przeliczeniu na tokeny; Opus kosztuje kilka razy więcej).
- **Do biblioteki:** z gotowego audytu jednym kliknięciem powstaje szkic przypadku (opis i techniki z tabeli audytu); techniki wskazał agent, więc człowiek je zatwierdza.

## Administratorzy i konto
Konta zakłada wyłącznie twórca z powłoki; aplikacja nie ma rejestracji ani zarządzania cudzymi kontami (sprawdza to test).

    ./admin.sh dodaj <login> | lista | haslo <login> | wylacz <login> | wlacz <login> | usun <login> | odblokuj <login> | wylacz-2fa <login>
    ./admin.sh dziennik [N] | audyty | przypisz-audyty <login> | kopia | przywroc <plik.db>
    ./admin.sh przypadki | przypadek-usun <nr> | eksportuj | eksport-biblioteki <plik> | import-biblioteki <plik>

- **Baza:** SQLite `dane/aplikacja.db` (katalog 0700, plik 0600, poza gitem). Hasła: scrypt z solą, min. 12 znaków, mała i wielka litera, cyfra. Stara baza jest migrowana automatycznie (dane zostają).
- **Sesje:** ciasteczko `HttpOnly`, `SameSite=Strict`, w bazie tylko skrót tokenu; wygasa po 2 h bezczynności lub 12 h. Po 5 nieudanych próbach logowanie konta jest blokowane na 15 minut.
- **Zakładka Ustawienia → „Konto i bezpieczeństwo”:** zmiana własnego hasła (zamyka pozostałe sesje), lista i zamykanie sesji, wylogowanie z pozostałych urządzeń, własna aktywność (pełny dziennik tylko `./admin.sh dziennik`).
- **Logowanie dwuskładnikowe (TOTP, RFC 6238):** zgodne z Google Authenticator, Aegis, Authy, 1Password. Konfiguracja przez wpisanie klucza (bez QR), 10 jednorazowych kodów zapasowych (w bazie tylko skróty),
  kod z danego kroku czasowego działa raz, błędne kody są limitowane. Wyłączenie wymaga hasła i kodu; po utracie telefonu i kodów twórca robi `./admin.sh wylacz-2fa <login>`.
  Sekret TOTP leży w bazie jawnie (chroniony uprawnieniami pliku), tak jak w większości aplikacji.
- **Kopie zapasowe:** `./admin.sh kopia` (spójna, także przy działającym serwerze; zostaje 10 ostatnich), `./admin.sh przywroc <plik>` (odmawia przy działającym serwerze, zapisuje kopię bezpieczeństwa).

## Dostęp i zabezpieczenia
- Serwer słucha wyłącznie na `127.0.0.1`; odrzucane są żądania z obcym `Host` lub `Origin`; każde żądanie (poza stroną logowania i plikami CSS/JS) wymaga zalogowania.
- CSP bez kodu inline (`script-src 'self'; style-src 'self'`), `X-Frame-Options: DENY` (wyjątek: podgląd PDF w ramce tej samej strony), `no-store`.
- **Praca za reverse proxy z HTTPS** (tylko do własnych urządzeń; udostępnianie cudzym osobom przez swoje poświadczenia Claude jest niedozwolone): serwer nadal słucha lokalnie, a proxy (np. Caddy, `tailscale serve`)
  przekazuje ruch. Ustaw `MITRE_HOSTY=nazwa.twojej.maszyny` (dozwolony nagłówek Host), `MITRE_ZAUFANY_PROXY=1` (ufaj `X-Forwarded-Proto` i `X-Forwarded-For`) lub `MITRE_COOKIE_SECURE=1`; wtedy ciasteczko
  dostaje flagę `Secure`, a odpowiedzi nagłówek HSTS. Bez HTTPS nie wystawiaj aplikacji poza `127.0.0.1`.

## Piaskownica agenta
Polecenia powłoki agenta działają w izolacji systemu operacyjnego (wbudowana piaskownica Claude Code: bubblewrap + socat na Linuksie, Seatbelt na macOS), zdefiniowanej w `piaskownica.py`:
- **Zapis** tylko w `audtyt/`, `dane/` i prywatnym katalogu tymczasowym `dane/.agent-tmp/`; reszta repozytorium (kod, baza haseł, szablony) jest tylko do odczytu.
- **Odczyt**: cały katalog domowy jest zakazany poza repozytorium (poświadczenia, klucze, profile przeglądarek, cudze dokumenty); baza haseł aplikacji i `.venv` pozostają zakazane mimo że leżą w repozytorium;
  hostowy `/tmp` jest ukryty (pełen gniazd X11, baz danych, menedżera logowania i cudzych plików); logowanie Claude (`~/.claude`) jest odblokowane tylko dla zadania ze świadomą zgodą na `--ai`.
- **Gniazda Unix:** dozwolone technicznie (wbudowany filtr `apply-seccomp` nie działa w zagnieżdżonej przestrzeni nazw na tym systemie), więc katalogi z gniazdami (`/run/user`, D-Bus, Docker) są ukryte,
  a zmienne `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS`, `GPG_AGENT_INFO`, `DOCKER_HOST` puste.
- **Sieć** tylko do źródeł danych używanych przez narzędzia (MITRE, GitHub raw, NVD, CISA), a przy zgodzie na `--ai` także do `api.anthropic.com`; żądania do innych domen odrzuca bramka.
- **Fail-closed:** gdy piaskownica nie może wystartować, polecenia nie uruchamiają się bez izolacji (zamiast ciszy jest błąd), a obejście przez agenta (`dangerouslyDisableSandbox`) jest wyłączone.
  Druga warstwa to lista zakazów i bramka narzędzi (`bramka.py`). Wyłączenie piaskownicy (`MITRE_PIASKOWNICA=wylaczona`) zostawia tylko tę drugą warstwę.
- **Weryfikacja na prawdziwym agencie** (`testy/integracyjne/sprawdz_piaskownice.py`, kilka centów): 19 sprawdzeń (20 z `--ai`), w tym zapis poza dozwolonymi miejscami, odczyt ukrytych katalogów, gniazda D-Bus/Docker/X11/PostgreSQL,
  sieć do dowolnej domeny, zamiana na PDF przez LibreOffice, `claude -p` przy `--ai`. Pierwsza wersja konfiguracji tych testów nie przechodziła (LibreOffice nie działał, a gniazda hostowego `/tmp` były osiągalne);
  obecna przechodzi wszystkie.
- Nie jest to gwarancja: to izolacja procesów poleceń agenta, a nie ochrona przed każdym atakiem. Opis incydentu jest daną niezaufaną, więc nie wklejaj tekstu z nieznanych źródeł bez przejrzenia.

## Wspólna biblioteka przypadków
Zakładka „Biblioteka przypadków”: zanonimizowany opis incydentu z zatwierdzonymi technikami ATT&CK (opcjonalnie z PDF audytu do 5 MB), widoczny dla wszystkich administratorów instalacji.
- **Własne wpisy** możesz zmieniać (z ponowną walidacją) i usuwać; cudze oraz zaimportowane usuwa tylko twórca (`./admin.sh przypadek-usun <nr>`).
- **Dane wrażliwe:** wymagane potwierdzenie anonimizacji oraz automatyczna blokada PESEL, NIP, e-maila, adresu IP (poza dokumentacyjnymi), numeru karty, konta (IBAN PL) i telefonu, także w załączonym PDF.
  Wartości nie są zwracane, tylko typ i liczba. Nazw firm i instytucji maszyna nie wykryje, to odpowiedzialność autora.
- **Jak agent korzysta:** model nie jest douczany. Serwer wyszukuje do 3 najbardziej podobnych przypadków (TF-IDF) i podaje je w zadaniu jako dane pomocnicze (agent nie ma dostępu do bazy). Agent musi potwierdzić
  każdą technikę cytatem z NOWEGO opisu. Audyt ma podsekcję „Podobne incydenty z biblioteki”. Fragmenty użytych przypadków (do 700 znaków) trafiają do modelu razem z nowym opisem; opcję można wyłączyć.
- **Wymiana między instalacjami:** `./admin.sh eksport-biblioteki plik.json` i `import-biblioteki` (ta sama walidacja, duplikaty pomijane, autor jako `import/<autor>`).
- **Pomiar:** `./admin.sh eksportuj` zapisuje przypadki do `../testy/zbior-oceny/biblioteka-*.json` (poza gitem), `python3 -I ../testy/ocena_biblioteki.py` liczy pokrycie technik z wyłączaniem własnego przypadku.

## Import z SIEM (Wazuh)
Opis incydentu można zbudować z alertów Wazuha: z pliku albo zapytaniem do Wazuh Indexera. Kod: `aplikacja/siem/` (wazuh.py, maskowanie.py, opis.py), API `/api/siem/*`.
- **Pliki** (do 5 MB, do 5000 alertów, nadmiar ucinany z ostrzeżeniem): `alerts.json` z menedżera (NDJSON, jeden alert w linii; uszkodzone linie są pomijane i liczone),
  tablica JSON, pojedynczy obiekt albo zapisana odpowiedź OpenSearch (`hits.hits[]._source`). Przykład (syntetyczny): `testy/dane/wazuh-alerty-przyklad.ndjson`.
- **Wazuh Indexer** (OpenSearch, zwykle port 9200; serwerowe API Wazuha na porcie 55000 alertów nie udostępnia): `POST <adres>/wazuh-alerts-*/_search`, zakres czasu
  (czas lokalny serwera, maks. 7 dni), minimalna waga reguły, opcjonalnie host (`agent.name`), do 500 alertów. Konfiguracja wyłącznie zmiennymi środowiskowymi
  (np. w `Environment=` usługi): `MITRE_WAZUH_URL` (np. `https://indexer.lan:9200`, bez poświadczeń w adresie), `MITRE_WAZUH_UZYTKOWNIK`, `MITRE_WAZUH_HASLO`
  (konto tylko do odczytu indeksów `wazuh-alerts-*`), `MITRE_WAZUH_TLS` (`weryfikuj` domyślnie; `pomin` tylko świadomie, dla certyfikatu samopodpisanego).
  Adres nigdy nie pochodzi z przeglądarki, przekierowania i proxy są wyłączone, poświadczenia nie trafiają do bazy, odpowiedzi API ani komunikatów błędów.
- **Tylko odczyt:** aplikacja niczego do SIEM nie wysyła ani w nim nie zmienia. Dziennik zdarzeń dostaje samo źródło i liczby (`siem_import`, `siem_opis`), nigdy treść alertów.
- **Maskowanie** (domyślnie włączone): adresy IPv4/IPv6 → `[IP-n]`, hosty agentów → `[HOST-n]`, loginy (pola srcuser/dstuser i wzorce w logach) → `[UŻYTKOWNIK-n]`,
  e-maile → `[EMAIL-n]`, PESEL, NIP, karty, IBAN, telefony (wzorce z biblioteki przypadków) → `[DANE-n]`; ta sama wartość ma ten sam znacznik w całym opisie.
  Konta systemowe i typowo zgadywane (`root`, `admin`, `test`…) zostają jawne. Domen w adresach URL, nazw plików i nazw firm maszyna nie rozpozna: przejrzyj opis przed wysłaniem.
- **Opis** to zwykły tekst chronologicznie (wstęp, lista zdarzeń, techniki wskazane przez SIEM), tylko z treści alertów, w limicie 20 000 znaków. Techniki z reguł Wazuha
  można przekazać do audytu (`techniki_siem` w `POST /api/audyt`): agent dostaje je jako podpowiedź do weryfikacji, nie jako fakt.

## Ustawienia użytkownika
Wygląd (motyw automatyczny/jasny/ciemny, 6 palet akcentu z kontrastem co najmniej 4,5:1 w obu motywach, rozmiar tekstu, gęstość, animacje) oraz audyt (model, domyślne opcje) zapisują się na koncie
i obowiązują na każdym urządzeniu. Ostatni wygląd jest też w `localStorage`, żeby motyw stosował się przed wyświetleniem strony. **Nowe ustawienie** dodajesz w `ustawienia.py` (słownik `SCHEMAT`: formularz i walidacja
biorą dane stamtąd); jeśli zmienia wygląd, dopisz regułę `:root[data-<klucz>="<wartość>"]` w `statyczne/styl.css` oraz wartość w `statyczne/motyw.js` i `STYLOWE` w `statyczne/ustawienia.js` (testy wykryją rozjazd).

## Wczytywanie plików i szablon
Limit 2 MB i 20 000 znaków (dłuższy opis jest odrzucany, nie ucinany po cichu). `.docx` czytany bez parsera XML (ochrona przed bombami), `.pdf` przez `pdftotext` (40 stron, 30 s). Pliki są niezaufane i nie są zapisywane.
Szablon raportu jest dołączony do aplikacji (`szablony/audyt-iso27001-szablon.md`), agent dostaje jego ścieżkę z serwera; po zmianie oryginału w `../szablony/` uruchom `./synchronizuj-szablon.sh`.

## Aktualizacje
`../zbuduj-paczke.sh` buduje paczkę z zacommitowanych plików (bez audytów, kont, baz i promptów). W zainstalowanej kopii `../aktualizuj.sh <paczka>` aktualizuje kod z zachowaniem danych: odmawia przy działającym
serwerze i przy archiwum spoza paczki (linki, ścieżki spoza katalogu), robi kopię bazy, zapisuje nadpisywane różniące się pliki w `.aktualizacja-kopia/`, usuwa pliki tylko według listy z poprzedniej aktualizacji
i nigdy nie rusza `audtyt/`, `aplikacja-web/dane/`, `.venv`, pobranych baz ani eksportów biblioteki. Tryb próbny: `--sucho`.

## Testy
    ../testy.sh                 # szybkie (ok. 40 s): jednostkowe, API, statyczne interfejsu, narzędzia; bez kosztów
    ../testy.sh --e2e           # dodatkowo 22 testy w prawdziwej przeglądarce (Playwright; pip install -r requirements-dev.txt, python -m playwright install chromium)
    .venv/bin/python testy/integracyjne/sprawdz_piaskownice.py [--ai]   # prawdziwy agent: izolacja piaskownicy, KOSZTUJE kilka centów
    .venv/bin/python testy/integracyjne/pelny_audyt.py                   # prawdziwy agent: pełny audyt + anulowanie, KOSZTUJE ok. 0,5 USD
Hak `git` (`../.githooks/pre-commit`, włączony przez `git config core.hooksPath .githooks`) uruchamia szybkie testy przed każdym commitem; konfiguracja CI jest w `../.github/workflows/testy.yml`
(nie była uruchamiana, bo repozytorium nie ma zdalnego serwera).

## Układ plików
    serwer.py  admin.py  sprawdz_srodowisko.py     wejścia (uruchamiane z powłoki: uruchom.sh, admin.sh, instaluj.sh)
    aplikacja/                                      kod aplikacji (pakiet Pythona)
      konfig.py  dostep.py  srodowisko.py           ścieżki i środowisko · logowanie i limity · kontrola systemu
      agent/        zadania.py (kolejka, uruchamianie agenta) · bramka.py + piaskownica.py (ograniczenia agenta)
      magazyn/      baza.py (konta, sesje, 2FA, kopie) · historia.py · przypadki.py (biblioteka) · ustawienia.py · totp.py
      dokumenty/    pliki.py (wczytywanie) · eksport.py (plik Word) · audyt_pdf.py (techniki z PDF)
      siem/         wazuh.py (pliki i Wazuh Indexer) · maskowanie.py · opis.py (opis incydentu z alertów)
      trasy/        API podzielone tematycznie (konto, audyty, biblioteka, ustawienia, pliki, siem, strony)
    strony/ statyczne/ szablony/                    HTML, CSS i JS (styl.css, motyw.js, wspolne.js, audyt.js, biblioteka.js, ustawienia.js, app.js, logowanie.js), szablon raportu
    testy/  dane/                                   testy · dane lokalne (baza, kopie; poza gitem)
