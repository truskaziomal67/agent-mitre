# Dziennik zmian

Format: najnowsze na górze. Wersja jest w pliku `WERSJA` i wypisywana w stopce aplikacji oraz w nazwie paczki.

## Nieopublikowane
**Pliki wynikowe**
- Generator audytu nie zapisuje już źródła `.md` w `audtyt/`; usunięto pobieranie Markdown z aplikacji (API `?format=md`, przycisk „Markdown”).
- Plik Word powstaje od razu przy tworzeniu PDF (obok niego), a aplikacja tylko go wydaje; dla audytów bez pliku Word zwraca komunikat o braku.
**Interfejs**
- Opis nowego audytu wymienia także CVE.
**Ustawienia**
- Usunięto ustawienie „Limit kosztu jednego audytu” (audyt nie ma już limitu kosztu).
**SIEM**
- Import alertów Wazuha z pliku (`alerts.json`/NDJSON, tablica JSON, odpowiedź OpenSearch) i zapytaniem do Wazuh Indexera (zmienne `MITRE_WAZUH_*`, tylko odczyt).
- Maskowanie danych wrażliwych w alertach (IP, hosty, loginy, e-maile, PESEL/NIP/karty/IBAN/telefony) ze spójnymi znacznikami i statystyką.
- Opis incydentu z alertów (chronologicznie, w limicie pola opisu); techniki z reguł Wazuha trafiają do agenta jako podpowiedź do weryfikacji (`techniki_siem`).
**Porządek w kodzie**
- Moduły aplikacji przeniesione do pakietu `aplikacja/` (agent, magazyn, dokumenty, trasy); w katalogu głównym zostały tylko wejścia `serwer.py`, `admin.py`, `sprawdz_srodowisko.py`. Zachowanie bez zmian.

## 0.6.0 (2026-11-23)
**Audyty**
- Historia audytów w bazie, prywatna dla każdego użytkownika (stan, koszt, czas, pliki, przebieg); wynik przeżywa restart serwera.
- Kolejka (jeden agent naraz) z pozycją, przycisk „Anuluj audyt” (zatrzymuje agenta i jego procesy), powrót do trwającego audytu po odświeżeniu strony.
- Limit kosztu jednego audytu i wybór modelu (Sonnet/Opus) w ustawieniach; limity liczby zgłoszeń na użytkownika.
- Podgląd PDF w aplikacji, eksport do Markdown i Worda, szkic przypadku do biblioteki z gotowego audytu.
**Bezpieczeństwo**
- Piaskownica poleceń agenta (bubblewrap): zapis tylko w `audtyt/` i `dane/`, odczyt katalogu domowego zakazany poza repozytorium, hostowy `/tmp`
  ukryty (prywatny katalog tymczasowy), gniazda D-Bus/Docker niedostępne, sieć tylko do źródeł danych. Zweryfikowana na prawdziwym agencie.
- Logowanie dwuskładnikowe (TOTP, kody zapasowe), zmiana własnego hasła, lista i zamykanie sesji, własna aktywność.
- Konfiguracja pracy za reverse proxy z HTTPS (`MITRE_HOSTY`, `MITRE_COOKIE_SECURE`, `MITRE_ZAUFANY_PROXY`), HSTS.
**Biblioteka**: edycja i usuwanie własnych wpisów.
**Operacje**: kopie zapasowe i przywracanie bazy, migracja bazy ze starszych wersji, usługa systemowa użytkownika, skrypt aktualizacji paczki z zachowaniem danych.
**Jakość**: serwer podzielony na moduły; testy jednostkowe, testy w przeglądarce (Playwright), testy integracyjne na prawdziwym agencie; hak przed commitem i konfiguracja CI.
**Poprawki**: kopie zapasowe w tej samej sekundzie nie nadpisują się; kody zapasowe przyjmują spację zamiast myślnika; pozycja w kolejce nie miga przy wolnym agencie; przewijanie poziome na telefonie; zmiana adresu `#…` przełącza widok.

## 0.5.0 (2026-11-23)
Ustawienia użytkownika (motyw, akcent, rozmiar tekstu, gęstość, animacje), szablon raportu dołączony do aplikacji, wariant instalacji lokalnej na własnym koncie Claude, paczka dla testera.

## 0.4.0 (2026-11-23)
Wspólna biblioteka przypadków (podobne incydenty jako kontekst agenta, blokada danych wrażliwych), eksport i import biblioteki.

## 0.3.0 (2026-11-23)
Logowanie administratorów (SQLite, scrypt, sesje, blokada po błędach), wczytywanie plików, nowy interfejs.

## 0.1.0 (2026-11-22)
Pierwsza lokalna aplikacja webowa dla agenta mitre (FastAPI + Claude Agent SDK).
