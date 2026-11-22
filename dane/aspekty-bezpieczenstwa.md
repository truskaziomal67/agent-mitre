# Aspekty bezpieczeństwa informacji (ISO/IEC 27000:2018, pkt 3)

Kody używane w audycie (kolumna „Aspekty”): P, I, D, A, R, N.

| Kod | Aspekt | Znaczenie (naruszenie oznacza…) | Typowe objawy w incydencie | Przykładowe zabezpieczenia A |
|---|---|---|---|---|
| P | Poufność (confidentiality) | ujawnienie informacji osobom lub systemom nieuprawnionym | kradzież i wyciek danych, eksfiltracja, kopiowanie z udziałów, przejęcie poświadczeń, podsłuch | A.5.15, A.8.3, A.8.12, A.8.24, A.5.34 |
| I | Integralność (integrity) | nieuprawniona zmiana lub zniszczenie informacji lub systemu | szyfrowanie przez ransomware, modyfikacja plików/konfiguracji, wyłączenie antywirusa, wstrzyknięcie kodu | A.8.7, A.8.9, A.8.19, A.8.32 |
| D | Dostępność (availability) | brak dostępu do informacji i usług wtedy, gdy są potrzebne | ransomware, DoS, usunięte kopie zapasowe, zablokowane konta, awaria usług | A.8.13, A.8.14, A.5.29, A.5.30 |
| A | Autentyczność (authenticity) | podmiot lub zasób nie jest tym, za kogo się podaje | phishing i podszycie pod dostawcę, użycie cudzego konta, fałszywe domeny, spoofing e-mail | A.5.16, A.5.17, A.8.5, A.5.14 |
| R | Rozliczalność (accountability) | brak możliwości przypisania działań podmiotowi | brak/usunięte logi, konta współdzielone, brak monitoringu, anonimowy dostęp administracyjny | A.8.15, A.8.16, A.8.17, A.5.16 |
| N | Niezawodność (reliability) | system lub proces nie działa konsekwentnie i zgodnie z założeniem | nieskuteczne kopie zapasowe/odtwarzanie, zawodna detekcja (SIEM bez alertu), niedziałające zabezpieczenia | A.8.13, A.8.14, A.8.16, A.5.30 |

Nie utożsamiaj aspektów: ten sam incydent zwykle narusza kilka (np. ransomware: D i I, a przy podwójnym wymuszeniu także P).
Przypisuj aspekt tylko z dowodem w opisie incydentu; gdy opis nie pozwala ocenić, wpisz „brak danych”.

## Orientacyjne mapowanie taktyk ATT&CK na aspekty
| Taktyka ATT&CK | Aspekty |
|---|---|
| Credential Access, Initial Access (konta/phishing) | A, P |
| Collection, Exfiltration | P |
| Impact (szyfrowanie, usuwanie, DoS) | D, I |
| Defense Evasion / Stealth (wyłączanie narzędzi, czyszczenie logów) | R, I, N |
| Persistence, Privilege Escalation | A, I |
| Discovery, Lateral Movement | P (przygotowanie) |
| Inhibit System Recovery / niszczenie kopii | D, N |
