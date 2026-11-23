# Agent mitre: aplikacja webowa (lokalna)

Strona, na której wklejasz opis incydentu, a agent mitre (Claude, Agent SDK) przygotowuje audyt ISO/IEC 27001:2022 w PDF.
Instrukcja agenta to `../agenty/agent-mitre.md` (jedno źródło prawdy), narzędzia to te same skrypty z `../narzedzia/`.

## Uruchomienie
    ./uruchom.sh
W konsoli pojawi się adres z tokenem, np. `http://127.0.0.1:8765/?token=...`. Otwórz go w przeglądarce.
Token jest losowy przy każdym starcie (stały: `MITRE_TOKEN=...`; port: `MITRE_PORT`; model: `MITRE_MODEL`, domyślnie `sonnet`).
Wymaga zalogowanego Claude Code (`claude`) na tym komputerze oraz LibreOffice i `pdftotext`.

## Dostęp tylko dla Ciebie
- serwer słucha wyłącznie na `127.0.0.1` (nie w sieci lokalnej);
- każde żądanie wymaga tokenu (adres z konsoli, potem ciasteczko `SameSite=Strict`);
- odrzucane są żądania z obcym nagłówkiem `Host` lub `Origin` (ochrona przed DNS rebinding i CSRF z innych stron);
- pobieranie PDF tylko z `audtyt/`, tylko `*.pdf`.

## Ograniczenia agenta (bramka w `serwer.py`)
Narzędzia: Bash, Read, Grep, Glob. Zapis plików, WebFetch/WebSearch i podagenci są wyłączone. Bash: zablokowane m.in. `curl`, `wget`,
`ssh`, `sudo`, `pip`, `chmod`, `.ssh`, `.claude/`, `rm` poza `/tmp`. Odczyt tylko w `koło cyber`, `mitre-incydent-raport`, `/tmp`
oraz (tylko Read) w katalogu `tool-results` tej sesji CLI.
To ograniczenie (lista zakazów), a NIE piaskownica: Bash może w zasadzie robić więcej, niż wymienia lista. Opis incydentu jest daną
niezaufaną, więc nie wklejaj tekstu z nieznanych źródeł bez przejrzenia. Przy większych wymaganiach uruchom to w kontenerze.

## Poufność i koszt
Opis incydentu jest przetwarzany przez model Claude (API Anthropic), bo model jest agentem. Pole „Zezwalam na --ai” to dodatkowe,
osobne wywołanie drugiego modelu. Test: audyt BEC w 153 s i za ok. $0,5. Naraz działa jeden audyt.

## API (do skryptów, z `?token=`)
`POST /api/audyt` {opis, zgoda_ai, niepotwierdzone} → {id}; `GET /api/audyt/{id}/zdarzenia` (SSE);
`GET /api/audyty`; `GET /api/audyty/{nazwa}`.
