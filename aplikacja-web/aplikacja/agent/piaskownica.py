"""Piaskownica dla poleceń powłoki agenta (wbudowana w Claude Code: bubblewrap + socat na Linuksie, Seatbelt na macOS).

Zamiast samej listy zakazów (bramka.py) polecenia agenta działają w izolacji systemu operacyjnego:
- ZAPIS tylko w audtyt/, dane/ (wyniki, odświeżanie baz) i w katalogu tymczasowym; reszta repozytorium (kod aplikacji, baza haseł, szablony) jest tylko do odczytu;
- ODCZYT: cały katalog domowy zakazany poza repozytorium (bez bazy haseł i .venv); logowanie Claude (~/.claude) tylko przy świadomej zgodzie na --ai;
- GNIAZDA UNIX: dozwolone technicznie (filtr apply-seccomp nie działa w zagnieżdżonej przestrzeni nazw), więc katalogi z gniazdami (/run/user, D-Bus, Docker) są ukryte;
- SIEĆ tylko do źródeł danych używanych przez narzędzia (MITRE, GitHub raw, NVD, CISA), a przy zgodzie na --ai także do api.anthropic.com;
- bez obchodzenia piaskownicy (allowUnsandboxedCommands=false) i z błędem zamiast cichego uruchomienia bez izolacji (failIfUnavailable=true).
Wyłączenie (niezalecane): MITRE_PIASKOWNICA=wylaczona.
"""
import os
import shutil
import sys

from aplikacja import konfig

DOMENY_DANYCH = ["capec.mitre.org", "cwe.mitre.org", "d3fend.mitre.org", "raw.githubusercontent.com", "services.nvd.nist.gov", "www.cisa.gov"]
DOMENY_AI = ["api.anthropic.com"]
# Katalogi z gniazdami Unix, przez które proces w piaskownicy mógłby wydostać się na zewnątrz (D-Bus + systemd --user, Docker). Ukrywamy je, bo
# musimy zezwolić na gniazda Unix (patrz ustawienia): wbudowany filtr gniazd (apply-seccomp) nie działa w zagnieżdżonej przestrzeni nazw.
KATALOG_TMP = konfig.KAT / "dane" / ".agent-tmp"     # prywatny katalog tymczasowy agenta (zamiast hostowego /tmp pełnego gniazd i cudzych plików)
KATALOGI_Z_GNIAZDAMI = ["/run/user", "/run/dbus", "/run/docker.sock", "/var/run/docker.sock"]
ZMIENNE_Z_GNIAZDAMI = {"SSH_AUTH_SOCK": "", "DBUS_SESSION_BUS_ADDRESS": "", "GPG_AGENT_INFO": "", "DOCKER_HOST": ""}
LOGOWANIE_CLAUDE = ["~/.claude", "~/.claude.json", "~/.local/share/claude", "~/.local/bin"]     # potrzebne podprocesowi `claude -p` przy --ai


class PiaskownicaNiedostepna(Exception):
    pass


def wlaczona():
    return os.environ.get("MITRE_PIASKOWNICA", "").strip().lower() != "wylaczona"


def dostepna():
    return sys.platform == "darwin" or bool(shutil.which("bwrap") and shutil.which("socat"))


def wymagaj():
    """Błąd zamiast cichej pracy bez izolacji."""
    if wlaczona() and not dostepna():
        raise PiaskownicaNiedostepna("Piaskownica agenta jest wymagana, ale brakuje bubblewrap/socat. Zainstaluj: sudo apt install bubblewrap socat "
                                     "(na własną odpowiedzialność można ją wyłączyć: MITRE_PIASKOWNICA=wylaczona).")


def przygotuj(maks_wiek_s=86400):
    """Tworzy prywatny katalog tymczasowy agenta (0700) i usuwa z niego wpisy starsze niż doba."""
    import time
    KATALOG_TMP.mkdir(parents=True, exist_ok=True)
    os.chmod(KATALOG_TMP, 0o700)
    for wpis in KATALOG_TMP.iterdir():
        try:
            if time.time() - wpis.stat().st_mtime > maks_wiek_s:
                shutil.rmtree(wpis) if wpis.is_dir() and not wpis.is_symlink() else wpis.unlink()
        except OSError:
            pass


def zakaz_zapisu():
    """Całe repozytorium poza audtyt/ i dane/ plus pliki wiedzy ISO w dane/ (nie mogą być zmienione przez agenta)."""
    wynik = [str(p) for p in sorted(konfig.KAT.iterdir()) if p.name not in ("audtyt", "dane")]
    wynik += [str(konfig.KAT / "dane" / f) for f in ("iso27001-2022-zalacznik-a.md", "aspekty-bezpieczenstwa.md")]
    return wynik


def zakaz_odczytu():
    """Domyślnie zakazany jest odczyt CAŁEGO katalogu domowego (poświadczenia, profile przeglądarek, klucze, cudze dokumenty) oraz hostowego /tmp
    (gniazda X11, baz danych, menedżera logowania, cudze pliki); w piaskownicy /tmp jest wtedy pustym, prywatnym katalogiem (LibreOffice tworzy tam
    swój potok). Repozytorium wraca przez zezwol_odczyt, a baza haseł i .venv w nim pozostają zakazane (zakaz szczegółowy wygrywa)."""
    return ["~", "/tmp", str(konfig.APP / "dane"), str(konfig.APP / ".venv")] + KATALOGI_Z_GNIAZDAMI


def zezwol_odczyt(zgoda_ai):
    wynik = [str(konfig.KAT), str(KATALOG_TMP), "~/.config/libreoffice"]        # repozytorium, prywatny TMPDIR i profil LibreOffice (zamiana audytu na PDF)
    if zgoda_ai:
        wynik += LOGOWANIE_CLAUDE
    return wynik


def zezwol_zapis(zgoda_ai):
    wynik = ["~/.config/libreoffice"]
    if zgoda_ai:
        wynik += ["~/.claude", "~/.claude.json"]
    return wynik


def srodowisko_agenta():
    """Zmienne środowiska agenta: puste wartości odcinają go od gniazd ssh-agenta, D-Bus, gpg-agenta i Dockera; TMPDIR wskazuje prywatny katalog."""
    return {**ZMIENNE_Z_GNIAZDAMI, "TMPDIR": str(KATALOG_TMP)}


def ustawienia(zgoda_ai):
    return {
        "enabled": True,
        "failIfUnavailable": True,
        "allowUnsandboxedCommands": False,
        "autoAllowBashIfSandboxed": False,      # polecenia nadal przechodzą przez bramkę (druga warstwa obrony)
        "filesystem": {"denyRead": zakaz_odczytu(), "allowRead": zezwol_odczyt(zgoda_ai), "denyWrite": zakaz_zapisu(), "allowWrite": zezwol_zapis(zgoda_ai)},
        "network": {"allowedDomains": DOMENY_DANYCH + (DOMENY_AI if zgoda_ai else []), "allowAllUnixSockets": True},
    }
