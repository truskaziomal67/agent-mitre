"""Ograniczenia narzędzi agenta: lista zakazów dla Basha, dostęp do plików tylko w repozytorium i /tmp (to NIE jest piaskownica, patrz piaskownica.py)."""
import os
import re
import shlex
from pathlib import Path

from claude_agent_sdk.types import PermissionResultAllow, PermissionResultDeny

from aplikacja import konfig
from aplikacja.agent import piaskownica

ZAKAZ_BASH = re.compile(
    r"\b(curl|wget|ssh|scp|sftp|nc|ncat|socat|telnet|sudo|su|chmod|chown|mkfs|dd|crontab|systemctl|apt|apt-get|pip|pip3|npm|"
    r"git\s+push|kill|pkill|shutdown|reboot|sqlite3)\b|\.ssh|\.gnupg|\.aws|id_rsa|\.claude/|/proc/|/dev/tcp|aplikacja\.db|aplikacja-web(?!/szablony/)")
ZAKAZANE_SCIEZKI = [(konfig.APP / "dane").resolve(), (konfig.APP / ".venv").resolve()]


def _rozwiaz(p):
    try:
        return Path(os.path.expanduser(p)).resolve()
    except Exception:
        return None


def dozwolone_sciezki():
    """Repozytorium oraz katalog tymczasowy agenta: prywatny przy włączonej piaskownicy, w przeciwnym razie systemowy /tmp."""
    tmp = piaskownica.KATALOG_TMP if piaskownica.wlaczona() else Path("/tmp")
    return [konfig.KAT.resolve(), tmp.resolve()]


def sciezka_ok(p):
    r = _rozwiaz(p)
    if r is None or any(z == r or z in r.parents for z in ZAKAZANE_SCIEZKI):
        return False   # baza z hasłami i środowisko wirtualne są niedostępne dla agenta
    return any(r == d or d in r.parents for d in dozwolone_sciezki())


def wyniki_narzedzi(p):
    """Tylko odczyt: duże wyniki narzędzi CLI trafiają do ~/.claude/projects/<katalog repozytorium jako slug>/<sesja>/tool-results/."""
    r = _rozwiaz(p)
    katalog = Path.home() / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(konfig.KAT))   # Claude Code: znaki spoza [A-Za-z0-9] -> "-"
    return r is not None and katalog.resolve() in r.parents and "tool-results" in r.parts


# Heredoc z CYTOWANYM ogranicznikiem (<<'EOF') nie rozwija zmiennych ani $(...), więc to czyste dane. Jeśli zapisuje je `cat`
# (opis incydentu, treść audytu), nie sprawdzamy ich listą zakazów: opisy ataków naturalnie zawierają curl, ssh, sudo, crontab.
# Heredoc dla interpretera (python3 - <<'EOF', bash) lub z potokiem do niego to KOD i zostaje sprawdzany w całości.
HEREDOC = re.compile(r"^(?P<linia>[^\n]*<<-?\s*(?P<c>['\"])(?P<znacznik>[A-Za-z_][A-Za-z0-9_]*)(?P=c)[^\n]*)\n(?P<tresc>.*?)\n[ \t]*(?P=znacznik)[ \t]*$",
                     re.S | re.M)


def bez_danych_heredoc(cmd):
    def zamien(m):
        linia = m["linia"]
        if re.search(r"\bcat\b", linia) and not re.search(r"\|\s*(ba|z|da)?sh\b|\|\s*python|\|\s*perl|\|\s*source|\bsource\b|\beval\b", linia):
            return linia + "\n" + m["znacznik"]
        return m[0]
    return HEREDOC.sub(zamien, cmd)


def _argument_tymczasowy(arg):
    """Czy argument rm jednoznacznie wskazuje plik w katalogu tymczasowym agenta: bezwzględna ścieżka w /tmp lub w prywatnym katalogu, albo $TMPDIR/…, bez `..`."""
    arg = arg.replace("${TMPDIR}", "$TMPDIR")
    if ".." in arg.split("/") or "~" in arg:
        return False
    if arg.startswith("/"):
        sciezka, tmp_agenta = Path(arg), piaskownica.KATALOG_TMP
        if konfig.KAT in sciezka.parents and tmp_agenta not in sciezka.parents:
            return False       # wewnątrz repozytorium wolno usuwać tylko w prywatnym katalogu tymczasowym (repozytorium może leżeć pod /tmp)
    return (arg.startswith(("/tmp/", "$TMPDIR/", str(piaskownica.KATALOG_TMP) + "/")) or "/.agent-tmp/" in arg) and not arg.startswith("$TMPDIR/..")


def rm_dozwolone(cmd):
    """Każde użycie rm w poleceniu (po rozdzieleniu na `;`, `&&`, `||`, `|`) musi mieć co najmniej jeden argument i wszystkie argumenty w katalogu tymczasowym."""
    for fragment in re.split(r"[;&|\n]+", cmd):
        try:
            tokeny = shlex.split(fragment)
        except ValueError:
            return False if re.search(r"\brm\b", fragment) else True
        for i, t in enumerate(tokeny):
            if t == "rm":
                argumenty = [x for x in tokeny[i + 1:] if not x.startswith("-")]
                if not argumenty or not all(_argument_tymczasowy(x) for x in argumenty):
                    return False
    return not (re.search(r"\brm\b", cmd) and not re.search(r"(^|[;&|\s])rm\s", cmd))


async def bramka(nazwa, dane, kontekst):
    """Wywoływana dla narzędzi spoza allowed_tools. Druga warstwa obrony obok piaskownicy."""
    if nazwa == "Bash":
        cmd = bez_danych_heredoc(dane.get("command", ""))
        if ZAKAZ_BASH.search(cmd):
            return PermissionResultDeny(message="Polecenie zablokowane przez aplikację (sieć, system, dane uwierzytelniające).")
        if re.search(r"\brm\b", cmd) and not rm_dozwolone(cmd):
            return PermissionResultDeny(message="rm dozwolone tylko dla jednoznacznie wskazanych plików tymczasowych (/tmp/…, $TMPDIR/…).")
        return PermissionResultAllow(updated_input=dane)
    if nazwa in ("Read", "Grep", "Glob"):
        sciezka = dane.get("file_path") or dane.get("path") or str(konfig.KAT)
        if sciezka_ok(sciezka) or wyniki_narzedzi(sciezka):
            return PermissionResultAllow(updated_input=dane)
        return PermissionResultDeny(message="Dostęp tylko do katalogu repozytorium aplikacji i /tmp.")
    return PermissionResultDeny(message=f"Narzędzie {nazwa} jest wyłączone w tej aplikacji.")
