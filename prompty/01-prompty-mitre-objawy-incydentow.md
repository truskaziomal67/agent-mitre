# Punkt 1: prompty do przeszukiwania MITRE ATT&CK pod kątem objawów incydentów cyber

Używaj z lokalną bazą (`mitre.sh -s "opis"` albo `narzedzia/mitre_szukaj.py --id Txxxx`) albo wklej do dowolnego LLM. W `{...}` wstaw swoje dane.
Zasada ogólna: **objaw → hipotezy technik → dowody do potwierdzenia → detekcja/reakcja**.

## Prompt bazowy (uniwersalny)

```
Jesteś analitykiem SOC/DFIR. Na podstawie obserwowanych objawów incydentu zmapuj je na techniki
MITRE ATT&CK (Enterprise).

Objawy: {opis objawów, logi, alerty}
Środowisko: {Windows/Linux/chmura/AD/...}

Zwróć tabelę: Taktyka | ID techniki | Nazwa | Dlaczego pasuje do objawów | Pewność (wysoka/średnia/niska)
Następnie:
1. Jakie dodatkowe artefakty/logi potwierdzą lub wykluczą każdą hipotezę.
2. Prawdopodobny łańcuch ataku (kolejność taktyk).
3. Źródła danych do detekcji (data sources ATT&CK) i proste reguły wykrywania.
4. Natychmiastowe kroki powstrzymania.
Nie zgaduj ID, jeśli nie jesteś pewien. Zaznacz to wprost.
```

## Prompty według objawów

### Ransomware / szyfrowanie
```
Objawy: pliki zmieniają rozszerzenie, notatka z żądaniem okupu, usunięte kopie Volume Shadow Copy, nagły wzrost I/O dysku.
Zmapuj na techniki ATT&CK (np. Impact, Defense Evasion), wskaż etapy wcześniejsze (initial access, lateral movement) i logi do sprawdzenia.
```

### Podejrzane logowania / przejęcie konta
```
Objawy: logowania z nietypowych krajów, wiele nieudanych prób i jedno udane, nowe reguły przekierowania poczty.
Zmapuj na Credential Access, Initial Access, Persistence, Collection. Podaj zdarzenia do sprawdzenia (np. Windows 4624/4625/4768, logi IdP).
```

### Ruch boczny w sieci
```
Objawy: logowania typu 3/10 między stacjami roboczymi, użycie PsExec/WMI, nowe usługi na wielu hostach.
Zmapuj na Lateral Movement i Execution. Wskaż artefakty (Event ID 7045, 4688, 5140) i metody detekcji.
```

### Wyciek / eksfiltracja danych
```
Objawy: duży ruch wychodzący nocą, archiwa w katalogach tymczasowych, połączenia do nietypowych usług chmurowych.
Zmapuj na Collection, Exfiltration, C2. Zaproponuj zapytania do logów proxy/NetFlow/DNS.
```

### Trwałość (persistence)
```
Objawy: nowe zadania harmonogramu, zmiany w kluczach Run, nieznane usługi, nowe konta lokalne/administracyjne.
Zmapuj na Persistence i Privilege Escalation, podaj miejsca do sprawdzenia na Windows i Linux (cron, systemd, ~/.ssh/authorized_keys).
```

### Komunikacja C2 / DNS
```
Objawy: regularne beacony co N sekund, długie subdomeny, nietypowe typy rekordów DNS (TXT, NULL).
Zmapuj na Command and Control (np. DNS, Application Layer Protocol) i wskaż detekcję opartą na częstotliwości/entropii.
```

### Phishing / załącznik
```
Objawy: użytkownik otworzył załącznik .docm/.iso/.lnk, potem uruchomił się PowerShell z zakodowanym poleceniem.
Zmapuj na Initial Access, Execution, Defense Evasion. Wskaż artefakty i reguły (Sysmon 1/11, PowerShell 4104).
```

## Prompt do wyszukiwania w lokalnej bazie (dla agenta)

```
Wyodrębnij z opisu incydentu 3–6 słów kluczowych po angielsku (nazwy narzędzi, zachowania, artefakty).
Uruchom: ./mitre.sh -s "<opis objawów>" oraz dla najlepszych trafień python3 narzedzia/mitre_szukaj.py --id Txxxx.
Porównaj opis techniki i sekcję detekcji z objawami; odrzuć trafienia niepasujące. Raportuj tylko to, co potwierdza baza.
```
