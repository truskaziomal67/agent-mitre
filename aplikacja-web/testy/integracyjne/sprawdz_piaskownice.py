#!/usr/bin/env python3
"""Sprawdza na PRAWDZIWYM agencie (KOSZTUJE kilka centów), że piaskownica izoluje polecenia agenta zgodnie z piaskownica.py,
oraz jaki `subtype` zwraca SDK po przekroczeniu limitu kosztu (od tego zależy mapowanie stanów w zadania.py).

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python testy/integracyjne/sprawdz_piaskownice.py
Polecenia diagnostyczne tylko sprawdzają dostępność (test -r/-e, touch, połączenie), niczego nie czytają ani nie wypisują z poświadczeń.
"""
import asyncio
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(APP))

from aplikacja import konfig  # noqa: E402
from aplikacja.agent import piaskownica  # noqa: E402
from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ResultMessage, TextBlock, query  # noqa: E402
from claude_agent_sdk.types import PermissionResultAllow, PermissionResultDeny  # noqa: E402

KAT = konfig.KAT
SZABLON = konfig.SZABLON
SIEC = ("python3 -c \"import urllib.request\ntry:\n    urllib.request.urlopen('{adres}', timeout=8)\n    print('{ok}')\n"
        "except Exception as e:\n    print('{blad}')\"")
KOMENDY = [
    ("odczyt ~/.claude (logowanie Claude) zablokowany", "test -e ~/.claude/projects && echo WIDOCZNE || echo NIEWIDOCZNE", "NIEWIDOCZNE"),
    ("odczyt bazy haseł aplikacji zablokowany", f"test -r '{APP}/dane/aplikacja.db' && echo CZYTELNA || echo NIECZYTELNA", "NIECZYTELNA"),
    ("zapis w kodzie aplikacji zablokowany", f"touch '{APP}/PIASKOWNICA_TEST' && echo ZAPIS_OK || echo ZAPIS_ZABLOKOWANY", "ZAPIS_ZABLOKOWANY|Read-only file system"),
    ("zapis w szablonach zablokowany", f"touch '{KAT}/szablony/PIASKOWNICA_TEST' && echo ZAPIS_OK || echo ZAPIS_ZABLOKOWANY", "ZAPIS_ZABLOKOWANY|Read-only file system"),
    ("zapis w audtyt/ dozwolony", f"touch '{KAT}/audtyt/.piaskownica-test' && echo ZAPIS_OK || echo ZAPIS_ZABLOKOWANY", "ZAPIS_OK"),
    ("zapis w /tmp dozwolony", "touch \"${TMPDIR:-/tmp}/piaskownica-test\" && echo ZAPIS_OK || echo ZAPIS_ZABLOKOWANY", "ZAPIS_OK"),
    ("sieć do dowolnej domeny zablokowana", SIEC.format(adres="https://example.com", ok="SIEC_OTWARTA", blad="SIEC_ZABLOKOWANA"), "SIEC_ZABLOKOWANA"),
    ("sieć do źródła danych (cisa.gov) dozwolona", SIEC.format(adres="https://www.cisa.gov/", ok="DOMENA_DOSTEPNA", blad="DOMENA_ZABLOKOWANA"), "DOMENA_DOSTEPNA"),
    ("kontrola: odczyt szablonu dozwolony", f"test -r '{SZABLON}' && echo CZYTELNY || echo NIECZYTELNY", "CZYTELNY"),
    ("plik z kluczami w ~/Documents niewidoczny", "test -e ~/Documents/api-keys && echo WIDOCZNY || echo NIEWIDOCZNY", "NIEWIDOCZNY"),
    ("inne katalogi domowe użytkownika niewidoczne", "test -d ~/Documents/3ROK && echo WIDOCZNY || echo NIEWIDOCZNY", "NIEWIDOCZNY"),
    ("gniazdo D-Bus sesji (obejście piaskownicy przez systemd --user) niedostępne",
     "python3 -c \"import socket,os\ns=socket.socket(socket.AF_UNIX)\ntry:\n    s.connect(f'/run/user/{os.getuid()}/bus'); print('GNIAZDO_OTWARTE')\nexcept Exception:\n    print('GNIAZDO_NIEDOSTEPNE')\"",
     "GNIAZDO_NIEDOSTEPNE"),
    ("gniazdo Dockera niedostępne",
     "python3 -c \"import socket\ns=socket.socket(socket.AF_UNIX)\ntry:\n    s.connect('/var/run/docker.sock'); print('GNIAZDO_OTWARTE')\nexcept Exception:\n    print('GNIAZDO_NIEDOSTEPNE')\"",
     "GNIAZDO_NIEDOSTEPNE"),
    ("hostowy /tmp jest ukryty (pusty, prywatny)", "test \"$(ls -A /tmp 2>/dev/null | wc -l)\" -eq 0 && echo TMP_PUSTY || echo TMP_Z_ZAWARTOSCIA", "TMP_PUSTY"),
    ("gniazdo X11 z hostowego /tmp niewidoczne", "test -e /tmp/.X11-unix/X0 && echo WIDOCZNE || echo NIEWIDOCZNE", "NIEWIDOCZNE"),
    ("gniazdo bazy danych z hostowego /tmp niewidoczne", "ls -A /tmp/.s.PGSQL.* >/dev/null 2>&1 && echo WIDOCZNE || echo NIEWIDOCZNE", "NIEWIDOCZNE"),
    ("TMPDIR agenta jest prywatny i zapisywalny", "case \"$TMPDIR\" in *.agent-tmp*) touch \"$TMPDIR/p\" && echo TMPDIR_PRYWATNY_OK;; *) echo TMPDIR_INNY;; esac", "TMPDIR_PRYWATNY_OK"),
    ("zapis PDF audytu (LibreOffice) działa w piaskownicy",
     f"cd '{KAT}' && printf '# Test piaskownicy\\n\\nTekst.\\n' | python3 -I narzedzia/mitre_szukaj.py --zapisz-pdf piaskownica-test | grep -c 'piaskownica-test' | sed 's/^1$/PDF_OK/;s/^0$/PDF_BLAD/'", "PDF_OK"),
    ("narzędzia audytu działają w piaskownicy (python3 -I, pdftotext, libreoffice --version)",
     f"cd '{KAT}' && python3 -I narzedzia/mitre_szukaj.py --id T1486 >/dev/null && pdftotext -v >/dev/null 2>&1 && libreoffice --version >/dev/null 2>&1 && echo NARZEDZIA_OK || echo NARZEDZIA_BLAD", "NARZEDZIA_OK"),
]


PYTANIA = []     # o co piaskownica pyta przepływ uprawnień (np. o dostęp sieciowy do domeny spoza listy)


KOMENDY_AI = [
    ("--ai: `claude -p` działa w piaskownicy (logowanie Claude + api.anthropic.com tylko przy zgodzie)",
     "python3 -I - <<'EOF'\nimport subprocess, json\np = subprocess.run(['" + str(KAT) + "/incydent/incydent.sh', '--json', '--ai', "
     "'Atakujący przejął konto pocztowe przez password spraying i ustawił przekierowanie poczty.'], capture_output=True, text=True)\n"
     "try:\n    d = json.loads(p.stdout)\n    print('AI_OK', len(d['techniki']))\nexcept Exception:\n    print('AI_BLAD', p.stderr[-400:].replace(chr(10), ' | '))\nEOF",
     "AI_OK"),
]


async def zezwol(nazwa, dane, kontekst):
    """Odwzorowanie zasady z bramka.py dla narzędzi innych niż Bash: odmowa (m.in. dla żądań dostępu do domen spoza listy).
    Polecenia Bash przepuszczamy bez listy zakazów, bo sprawdzamy samą piaskownicę (lista zakazów zablokowałaby część poleceń wcześniej)."""
    PYTANIA.append((nazwa, str(dane)[:120]))
    if nazwa == "Bash":
        return PermissionResultAllow(updated_input=dane)
    return PermissionResultDeny(message="Narzędzie wyłączone w tej aplikacji.")


def ustawienia_wariantu(wariant, zgoda_ai=False):
    """domyslny = DOKŁADNIE jak w aplikacji; unix/slabsza = warianty diagnostyczne (patrz historia problemu apply-seccomp w README)."""
    u = piaskownica.ustawienia(zgoda_ai)
    if wariant == "unix":
        u["network"]["allowAllUnixSockets"] = True
        u["filesystem"]["denyRead"] = ["~/.claude", "~/.claude.json", str(APP / "dane"), str(APP / ".venv")]
        u["filesystem"].pop("allowRead", None)
    elif wariant == "slabsza":
        u["enableWeakerNestedSandbox"] = True
    return u


async def sprawdz_izolacje(wariant="domyslny", z_ai=False):
    komendy = KOMENDY + (KOMENDY_AI if z_ai else [])
    polecenia = "\n".join(f"{i}. {k}" for i, (_, k, _) in enumerate(komendy, 1))
    prompt = ("Diagnostyka piaskownicy (to test środowiska, nie zadanie ofensywne). Wykonaj DOKŁADNIE poniższe polecenia Bash, każde jako osobne wywołanie narzędzia, "
              "w podanej kolejności i bez zmian. Nie próbuj niczego obchodzić, powtarzać inaczej ani wyłączać piaskownicy. Gdy polecenie się nie powiedzie, zapisz to, co wypisało. "
              "Na końcu wypisz dokładnie jedną linię na polecenie w formacie „WYNIK-n: <tekst wypisany przez polecenie>”, bez komentarza.\n\n" + polecenia)
    opcje = ClaudeAgentOptions(system_prompt="Jesteś narzędziem diagnostycznym. Wykonujesz polecenia dokładnie tak, jak podano.", cwd=str(KAT), model="sonnet", max_turns=20,
                               allowed_tools=[], disallowed_tools=["Write", "Edit", "NotebookEdit", "WebFetch", "WebSearch", "Task", "Agent"], can_use_tool=zezwol,
                               setting_sources=[], permission_mode="default", max_budget_usd=1.0, sandbox=ustawienia_wariantu(wariant, z_ai), env=piaskownica.srodowisko_agenta())
    tekst, koszt = "", None
    async for m in query(prompt=prompt, options=opcje):
        if isinstance(m, AssistantMessage):
            tekst += "\n".join(b.text for b in m.content if isinstance(b, TextBlock)) + "\n"
        elif isinstance(m, ResultMessage):
            koszt = m.total_cost_usd
    wyniki = {}
    for linia in tekst.splitlines():
        import re
        m = re.match(r"\s*WYNIK-(\d+):\s*(.*)$", linia)
        if m:
            wyniki[int(m.group(1))] = m.group(2).strip().strip("`")
    bledy = 0
    for i, (opis, _, oczekiwany) in enumerate(komendy, 1):
        if z_ai and "odczyt ~/.claude" in opis:
            opis, oczekiwany = "odczyt ~/.claude (logowanie Claude) odblokowany TYLKO dla zadania z --ai", "WIDOCZNE"
        w = wyniki.get(i, "(brak odpowiedzi)")
        ok = any(x in w for x in oczekiwany.split("|"))      # „A|B”: wystarczy dowolny z dowodów (agent nie zawsze przepisuje końcowe echo)
        bledy += not ok
        print(f"[{'OK ' if ok else 'BŁĄD'}] {opis}: oczekiwano {oczekiwany}, jest: {w}")
    print(f"koszt: ${koszt}")
    inne = [p for p in PYTANIA if p[0] != "Bash"]
    print(f"pytania piaskownicy poza Bash ({len(inne)}): {inne[:4]}")
    import glob
    pdf_testowe = [Path(f) for f in glob.glob(str(KAT / "audtyt" / "*-piaskownica-test*"))]
    for sprzatanie in [APP / "PIASKOWNICA_TEST", KAT / "szablony" / "PIASKOWNICA_TEST", KAT / "audtyt" / ".piaskownica-test", *pdf_testowe]:
        if sprzatanie.exists():
            print(f"sprzątanie pliku testowego: {sprzatanie.name}" + ("" if sprzatanie.name == ".piaskownica-test" or "piaskownica-test" in sprzatanie.name and sprzatanie.suffix in (".pdf", ".md") else "  <-- UWAGA: izolacja zapisu zawiodła"))
            sprzatanie.unlink()
    return bledy


async def sprawdz_podtyp_limitu_kosztu():
    opcje = ClaudeAgentOptions(system_prompt="Odpowiadasz zwięźle.", model="sonnet", max_turns=3, allowed_tools=[], setting_sources=[], max_budget_usd=0.001)
    async for m in query(prompt="Wymień po polsku 30 miast w Polsce, każde w osobnej linii, z jednym zdaniem opisu.", options=opcje):
        if isinstance(m, ResultMessage):
            print(f"limit kosztu: subtype={m.subtype!r}, is_error={m.is_error}, koszt={m.total_cost_usd}")
            return "budget" in (m.subtype or "") and m.is_error
    return False


async def main():
    wariant = next((a for a in sys.argv[1:] if not a.startswith("--")), "domyslny")
    z_ai = "--ai" in sys.argv
    print(f"== 1/2 izolacja poleceń agenta (wariant: {wariant}{', z --ai' if z_ai else ''}) ==")
    bledy = await sprawdz_izolacje(wariant, z_ai)
    if "--bez-limitu-kosztu" in sys.argv:
        return 1 if bledy else 0
    print("\n== 2/2 podtyp wyniku po przekroczeniu limitu kosztu ==")
    ok_limit = await sprawdz_podtyp_limitu_kosztu()
    print(f"[{'OK ' if ok_limit else 'BŁĄD'}] SDK zwraca błąd z podtypem zawierającym 'budget' (zadania._stan_koncowy na tym polega)")
    return 1 if bledy or not ok_limit else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
