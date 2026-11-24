# Demo SIEM: Wazuh z symulowanymi incydentami

Laboratorium do pokazania funkcji „Z SIEM” w aplikacji agenta mitre na **prawdziwym Wazuh**, ale z **symulowanymi** incydentami.
To narzędzie pomocnicze: nie jest potrzebne do działania aplikacji (zakładka „Z SIEM” działa też z plikiem JSON) i **nie trafia do paczki dla testera**.

## Co to jest, a czego nie
- Wazuh (SIEM) działa w kontenerach Dockera, wszystkie jego porty są przypięte do `127.0.0.1`.
- Dwa agenty Wazuha w kontenerach udają serwery: `ofiara-web01` (WWW) i `ofiara-db01` (baza danych).
- **Incydenty to symulacja logów**: skrypt `symulacja.sh` dopisuje do plików w `logi/` wiersze takie, jakie zapisałyby sshd, sudo czy serwer WWW
  przy ataku. Nie generuje żadnego ruchu sieciowego i niczego nie atakuje. Dla Wazuha wyglądają jak prawdziwe zdarzenia, więc alerty i techniki ATT&CK są prawdziwe.
- Adresy „napastników” to adresy dokumentacyjne (203.0.113.0/24, 198.51.100.0/24), wewnętrzny 192.0.2.10 to „przejęty” serwer WWW.

## Wymagania
Docker z wtyczką Compose (na Ubuntu: `sudo apt install docker.io docker-compose-v2`), ok. 4 GB wolnej pamięci i kilka GB dysku na obrazy,
`vm.max_map_count` co najmniej 262144 (sprawdź: `sysctl vm.max_map_count`), dostęp do internetu przy pierwszym uruchomieniu (obrazy i zestaw `wazuh-docker`).
Polecenia Dockera wymagają `sudo` (albo członkostwa w grupie `docker`, co w praktyce daje uprawnienia roota).

## Uruchomienie
1. **Przygotuj Wazuha** (bez sudo): `cd wazuh && ./przygotuj.sh`. Pobiera zestaw `wazuh-docker` w stałej wersji i przypina porty do 127.0.0.1.
2. **Uruchom Wazuha**: `sudo ./uruchom.sh` (w katalogu `wazuh`). Pierwsze pobranie obrazów trwa kilka minut, Indexer wstaje 1-3 minuty.
   Panel: `https://127.0.0.1:8443` (certyfikat samopodpisany; konto `admin` z hasłem domyślnym z dokumentacji Wazuh: zmień po pierwszym wejściu).
3. **Uruchom agentów** (w katalogu `demo-siem`): `sudo ./uruchom.sh`. Powinny zarejestrować się jako `ofiara-web01` i `ofiara-db01`.
4. **Załóż konto tylko do odczytu dla aplikacji** (bez sudo): `python3 konto-odczytu.py`. Tworzy w Indexerze konto z prawem odczytu wyłącznie `wazuh-alerts-*`
   i zapisuje dane do `aplikacja.env` (uprawnienia 600, plik jest w `.gitignore`).
5. **Podłącz aplikację**: usługa `agent-mitre` musi dostać te zmienne środowiskowe, np. przez `systemctl --user edit agent-mitre` i wpis
   `[Service]` + `EnvironmentFile=<pełna ścieżka do demo-siem/aplikacja.env>`, potem `systemctl --user restart agent-mitre`.
   W zakładce „Z SIEM” powinno być widać „Połączenie skonfigurowane”.
6. **Wywołaj incydenty** (bez sudo): `./symulacja.sh <scenariusz>`, poczekaj ok. minutę i pobierz alerty w aplikacji.

## Scenariusze (`./symulacja.sh <nazwa>`)
| Scenariusz | Host | Co symuluje |
|---|---|---|
| `ssh` | web01 | zgadywanie haseł SSH, udane logowanie, sudo, nowe konto `svc_backup` (trwałość) |
| `web` | web01 | skanowanie serwera WWW, SQL injection (sqlmap), XSS, przechodzenie katalogów, wgranie i użycie web shella |
| `sudo` | db01 | nadużycie sudo przez pracownika (3 błędne hasła, odczyt `/etc/shadow`, zmiana hasła roota) |
| `ruch-boczny` | db01 | logowanie kluczem z przejętego web01 kontem `svc_backup`, zrzut bazy, usuwanie logów |
| `wszystko` | oba | wszystkie po kolei z przerwą (domyślnie 120 s, `PRZERWA=60 ./symulacja.sh wszystko`) |

Incydenty na tym samym hoście rozdzielisz zakresem czasu. Domyślna minimalna waga w aplikacji to 3, bo ruch boczny i nadużycie sudo mają w Wazuh niskie wagi.
Wazuh z domyślnymi regułami nie oznacza zrzutu bazy ani usuwania logów jako podejrzanych, więc ocenę zostawia się agentowi w audycie.

## Częste problemy
- **„permission denied … docker.sock”**: polecenie trzeba uruchomić z `sudo`.
- **Agent nie rejestruje się („Duplicated agent name”)**: po odtworzeniu kontenera menedżer odrzuca tę samą nazwę przez godzinę. Usuń starą rejestrację
  przez API menedżera (`DELETE /agents?agents_list=<id>&status=all&older_than=0s`, port 55000 na 127.0.0.1) albo poczekaj.
- **Zapytanie zwraca 0 alertów**: sprawdź zakres czasu, minimalną wagę i opcję pomijania skanów zgodności (SCA); nowy agent wysyła ich setki.
- **Konto tylko do odczytu zwraca błąd 401/403 w aplikacji**: uruchom `konto-odczytu.py` ponownie (zapisze nowe hasło) i zrestartuj usługę.

## Zatrzymanie i sprzątanie
`sudo ./zatrzymaj.sh` (agenty) oraz `sudo ./wazuh/zatrzymaj.sh` (Wazuh); dane zostają w woluminach Dockera. Pełne usunięcie danych:
`docker compose down -v` w odpowiednim katalogu. Usuń też wpis `EnvironmentFile` z usługi aplikacji.

## Bezpieczeństwo
Wszystkie porty tylko na 127.0.0.1. Konto `admin` ma publiczne hasło demonstracyjne, więc nie wystawiaj tego zestawu poza komputer lokalny bez zmiany haseł.
Aplikacja łączy się kontem tylko do odczytu `mitre_odczyt`, a nie kontem administratora. Dane dostępowe nie trafiają do repozytorium.
