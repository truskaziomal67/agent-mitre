# Audyt bezpieczeństwa informacji zgodny z ISO/IEC 27001:2022
## Raport z audytu incydentu: <KRÓTKI TYTUŁ INCYDENTU>

| Pole | Wartość |
|---|---|
| Organizacja | <klient lub „Audyt wewnętrzny”> |
| Data audytu | <RRRR-MM-DD> |
| Wersja raportu | v1 |
| Typ audytu | Audyt incydentowy (desk review na podstawie opisu zdarzenia) |
| Kryteria audytu | ISO/IEC 27001:2022 (klauzule 4–10 i Załącznik A), wytyczne ISO/IEC 27002:2022, RODO (jeśli dotyczy) |
| Metoda | Analiza opisu incydentu; mapowanie na MITRE ATT&CK Enterprise v20; wzorce ataku CAPEC, słabości CWE, podatności CVE (CISA KEV, NVD), środki obronne MITRE D3FEND; ocena aspektów bezpieczeństwa i zgodności z Załącznikiem A |
| Klasyfikacja | POUFNE |

## 1. Streszczenie zarządcze
<3–5 zdań: co się stało, główna przyczyna, skutek, ocena ogólna zgodności z ISO 27001.>

| Wskaźnik | Wartość |
|---|---|
| Niezgodności większe (NZ-W) | <liczba> |
| Niezgodności mniejsze (NZ-M) | <liczba> |
| Uwagi / możliwości doskonalenia (UW) | <liczba> |
| Techniki ATT&CK zmapowane | <liczba> |
| Naruszone aspekty bezpieczeństwa | <np. poufność, integralność, dostępność> |
| Ocena ryzyka incydentu | <wysokie / średnie / niskie> |

Najważniejsze działania (priorytet 1): <3 pozycje, odwołania do nr ustaleń i działań>.

## 2. Zakres, kryteria i metoda
- Zakres: <incydent, systemy i procesy, których dotyczy>.
- Kryteria: ISO/IEC 27001:2022 klauzule 4–10 i Załącznik A (93 zabezpieczenia); numery wg `dane/iso27001-2022-zalacznik-a.md`.
- Źródła wiedzy: MITRE ATT&CK, CAPEC, CWE, CISA KEV i NVD (CVE), MITRE D3FEND; aspekty bezpieczeństwa wg ISO/IEC 27000 (`dane/aspekty-bezpieczenstwa.md`).
- Dowody: wyłącznie dostarczony opis incydentu (Dodatek A). Nie przeprowadzono wizji lokalnej, przeglądu dokumentacji SZBI ani analizy logów.
- Klasyfikacja ustaleń: **NZ-W** = brak lub całkowita nieskuteczność zabezpieczenia, które bezpośrednio umożliwiło incydent; **NZ-M** = zabezpieczenie częściowe lub nieskuteczne; **UW** = możliwość doskonalenia lub brak danych do oceny.
- Aspekty w tabelach oznaczono kodami: P poufność, I integralność, D dostępność, A autentyczność, R rozliczalność, N niezawodność.
- Ocena ma charakter wstępny: klasyfikacja wymaga potwierdzenia dowodami (polityki, rejestry, logi).

## 3. Opis incydentu i oś czasu
| Lp. | Zdarzenie | Źródło w opisie |
|---|---|---|
| 1 | <zdarzenie> | <cytat> |

- Dane osobowe w incydencie: <tak / nie / do potwierdzenia>. Jeśli tak lub do potwierdzenia: moment stwierdzenia naruszenia <data i godzina>, termin zgłoszenia do UODO (art. 33 RODO, 72 godziny) <termin>, status zgłoszenia <wykonane / planowane / nie dotyczy>, decyzję podejmuje <rola>.

## 4. Analiza techniczna MITRE ATT&CK
| Taktyka | ID | Technika | Dowód w opisie | Pewność |
|---|---|---|---|---|
| <taktyka> | <Txxxx> | <nazwa> | <cytat> | <wysoka/średnia/niska> |

Techniki o niskiej pewności i możliwe luki (niezmapowane): <lista>.

## 5. Wzorce ataku, słabości i podatności (CAPEC, CWE, CVE)
Wzorce ataku (CAPEC) i powiązane słabości (CWE) dla zmapowanych technik. Nie wiąż techniki z CAPEC/CWE, jeśli baza nie zwróciła mapowania.

| Technika ATT&CK | Wzorzec ataku (CAPEC) | Dotkliwość | Powiązane słabości (CWE) |
|---|---|---|---|
| <Txxxx> | <CAPEC-nnn Nazwa> | <poziom> | <CWE-nnn Nazwa> |

Podatności (CVE): <jeśli opis wymienia CVE lub konkretne oprogramowanie, tabela: CVE | produkt | CVSS | w CISA KEV | CWE | związek z incydentem; w przeciwnym razie wpisz: „Opis incydentu nie wskazuje konkretnej podatności CVE; incydent wynika z <słabości procesowych/konfiguracyjnych>.”>

## 6. Aspekty bezpieczeństwa informacji
| Aspekt | Kod | Naruszony | Dowód w opisie | Powiązane ustalenia i techniki |
|---|---|---|---|---|
| Poufność | P | <tak / nie / brak danych / niepotwierdzone> | <cytat lub uzasadnienie> | <U?, Txxxx> |
| Integralność | I | <tak / nie / brak danych / niepotwierdzone> | <cytat lub uzasadnienie> | <U?, Txxxx> |
| Dostępność | D | <tak / nie / brak danych / niepotwierdzone> | <cytat lub uzasadnienie> | <U?, Txxxx> |
| Autentyczność | A | <tak / nie / brak danych / niepotwierdzone> | <cytat lub uzasadnienie> | <U?, Txxxx> |
| Rozliczalność | R | <tak / nie / brak danych / niepotwierdzone> | <cytat lub uzasadnienie> | <U?, Txxxx> |
| Niezawodność | N | <tak / nie / brak danych / niepotwierdzone> | <cytat lub uzasadnienie> | <U?, Txxxx> |

## 7. Ustalenia audytowe
| Nr | Ustalenie i dowód | Wymaganie ISO 27001 | Klasyfikacja | Techniki | Aspekty | Ryzyko |
|---|---|---|---|---|---|---|
| U1 | <co stwierdzono, z cytatem z opisu> | <np. A.8.5, klauzula 6.1.2> | <NZ-W / NZ-M / UW> | <Txxxx> | <P, I...> | <krytyczne/wysokie/średnie/niskie> |

## 8. Ocena zabezpieczeń Załącznika A (istotne dla incydentu)
| Zabezpieczenie | Nazwa | Ocena | Uzasadnienie |
|---|---|---|---|
| A.<x.y> | <nazwa> | <zgodne / częściowo / niezgodne / brak danych> | <powód, nr ustalenia> |

## 9. Ocena zarządzania incydentem (A.5.24–A.5.28, A.6.8, A.5.31, A.5.34)
| Obszar | Ocena | Uwagi |
|---|---|---|
| Wykrycie (A.8.15, A.8.16, A.6.8) | <ocena> | <uwagi, czas wykrycia> |
| Ocena zdarzenia i klasyfikacja (A.5.25) | <ocena> | <uwagi> |
| Reagowanie i ograniczenie skutków (A.5.26) | <ocena> | <uwagi> |
| Gromadzenie dowodów (A.5.28) | <ocena> | <uwagi> |
| Odtworzenie i ciągłość (A.5.29, A.5.30, A.8.13) | <ocena> | <uwagi> |
| Zgłoszenia prawne: UODO/RODO art. 33–34, inne (A.5.31, A.5.34) | <ocena> | <uwagi> |
| Wnioski z incydentu (A.5.27) | <ocena> | <uwagi> |

## 10. Analiza przyczyn źródłowych
- Przyczyna bezpośrednia: <...>
- Przyczyny leżące u podstaw (technologia, proces, ludzie): <...>
- Czynniki, które pogłębiły skutki: <...>

## 11. Ocena ryzyka
| Ryzyko | Prawdopodobieństwo | Skutek | Poziom | Zabezpieczenia A powiązane |
|---|---|---|---|---|
| <ryzyko> | <1–5> | <1–5> | <poziom> | <A.x.y> |

Wpływ na SZBI: <czy należy zaktualizować ocenę ryzyka (6.1.2), plan postępowania z ryzykiem i Deklarację stosowania (6.1.3)>.

## 12. Środki obronne MITRE D3FEND
Wybrane środki D3FEND dla zmapowanych technik (po taktykach obrony: Harden, Detect, Isolate, Evict, Restore). Wybierz te, które odpowiadają ustaleniom; nie przepisuj całej listy.

| ID D3FEND | Środek | Taktyka obrony | Techniki ATT&CK | Zabezpieczenie A | Działanie |
|---|---|---|---|---|---|
| <D3-xxx> | <nazwa> | <taktyka> | <Txxxx> | <A.x.y> | <D?> |

## 13. Plan działań korygujących (klauzula 10.2)
| Nr | Działanie | Ustalenie | Priorytet / termin | Właściciel (rola) | Kryterium skuteczności |
|---|---|---|---|---|---|
| D1 | <działanie> | <U1> | <natychmiast 0–7 dni / 1–3 mies. / 3–12 mies.> | <rola> | <jak sprawdzić> |

## 14. Wnioski dla SZBI
| Klauzula | Wniosek |
|---|---|
| 6.1 Działania związane z ryzykiem | <...> |
| 7.3 Świadomość | <...> |
| 8.1 Planowanie i kontrola operacyjna | <...> |
| 9.1 Monitorowanie i pomiary | <...> |
| 9.2 / 9.3 Audyt wewnętrzny i przegląd zarządzania | <...> |
| 10.1 / 10.2 Doskonalenie i działania korygujące | <...> |

## 15. Zakres i ograniczenia
- Raport powstał wyłącznie na podstawie opisu incydentu; nie jest analizą powłamaniową logów, dysków ani ruchu sieciowego, ani certyfikacyjnym audytem SZBI.
- Mapowanie na ATT&CK, CAPEC, CWE, D3FEND i ocenę zgodności wykonał model językowy z użyciem publicznych baz; ID zweryfikowano w bazach, numery zabezpieczeń ISO wg listy roboczej. CAPEC i CWE opisują ogólne wzorce i słabości, a nie potwierdzoną przyczynę tego incydentu. Wynik wymaga weryfikacji przez audytora.
- Wersje i daty pobrania baz: <linia z `baza_wiedzy.py --status-danych`>.
- Bilans mapowania: narzędzie zwróciło <N> technik; potwierdzono <A> (<ID, ...>), odrzucono <B> (<ID, ...>), dopisano <C> (<ID, ...>).
- Tryb analizy: <offline (opis nie opuścił komputera; rekomendacje AI nie były generowane, można je włączyć flagą --ai za zgodą użytkownika) albo z --ai (opis wysłany do API Anthropic za zgodą użytkownika)>.
- Do potwierdzenia: <lista luk w wiedzy>.

### Podobne incydenty z biblioteki
- <nr i tytuł przypadku, podobieństwo oraz techniki wspólne z tym audytem; albo „brak” (biblioteka nie była użyta lub nie zawierała podobnych przypadków). Bez ujawniania treści opisów.>

## Zatwierdzenie
| Rola | Imię i nazwisko | Data | Podpis |
|---|---|---|---|
| Audytor | | | |
| Przedstawiciel kierownictwa | | | |

## Dodatek A. Analizowany opis incydentu
<pełny opis, jedno zdanie w punkcie>
