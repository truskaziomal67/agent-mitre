"""Piaskownica dla poleceń powłoki agenta (wbudowana w Claude Code: bubblewrap + socat na Linuksie, Seatbelt na macOS).

Zamiast samej listy zakazów (bramka.py) polecenia agenta działają w izolacji systemu operacyjnego:
- ZAPIS tylko w audtyt/, dane/ (wyniki, odświeżanie baz) i w katalogu tymczasowym; reszta repozytorium (kod aplikacji, baza haseł, szablony) jest tylko do odczytu;
- ODCZYT bez katalogów z poświadczeniami (~/.ssh, ~/.aws, ~/.gnupg, …), bez bazy haseł aplikacji i bez .venv; ~/.claude tylko przy świadomej zgodzie na --ai;
- SIEĆ tylko do źródeł danych używanych przez narzędzia (MITRE, GitHub raw, NVD, CISA), a przy zgodzie na --ai także do api.anthropic.com;
- bez obchodzenia piaskownicy (allowUnsandboxedCommands=false) i z błędem zamiast cichego uruchomienia bez izolacji (failIfUnavailable=true).
Wyłączenie (niezalecane): MITRE_PIASKOWNICA=wylaczona.
"""
import os
import shutil
import sys

import konfig

DOMENY_DANYCH = ["capec.mitre.org", "cwe.mitre.org", "d3fend.mitre.org", "raw.githubusercontent.com", "services.nvd.nist.gov", "www.cisa.gov"]
DOMENY_AI = ["api.anthropic.com"]
KATALOGI_Z_POLIACZENIAMI = ["~/.ssh", "~/.gnupg", "~/.aws", "~/.config/gcloud", "~/.kube", "~/.docker"]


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


def zakaz_zapisu():
    """Całe repozytorium poza audtyt/ i dane/ plus pliki wiedzy ISO w dane/ (nie mogą być zmienione przez agenta)."""
    wynik = [str(p) for p in sorted(konfig.KAT.iterdir()) if p.name not in ("audtyt", "dane")]
    wynik += [str(konfig.KAT / "dane" / f) for f in ("iso27001-2022-zalacznik-a.md", "aspekty-bezpieczenstwa.md")]
    return wynik


def zakaz_odczytu(zgoda_ai):
    wynik = list(KATALOGI_Z_POLIACZENIAMI) + [str(konfig.APP / "dane"), str(konfig.APP / ".venv")]
    if not zgoda_ai:
        wynik += ["~/.claude", "~/.claude.json"]     # logowanie Claude jest potrzebne tylko podprocesowi `claude -p` przy --ai
    return wynik


def zezwol_zapis(zgoda_ai):
    wynik = ["~/.config/libreoffice"]               # profil LibreOffice (zamiana audytu na PDF)
    if zgoda_ai:
        wynik.append("~/.claude")                   # `claude -p` zapisuje tam swój stan
    return wynik


def ustawienia(zgoda_ai):
    return {
        "enabled": True,
        "failIfUnavailable": True,
        "allowUnsandboxedCommands": False,
        "autoAllowBashIfSandboxed": False,      # polecenia nadal przechodzą przez bramkę (druga warstwa obrony)
        "filesystem": {"denyRead": zakaz_odczytu(zgoda_ai), "denyWrite": zakaz_zapisu(), "allowWrite": zezwol_zapis(zgoda_ai)},
        "network": {"allowedDomains": DOMENY_DANYCH + (DOMENY_AI if zgoda_ai else [])},
    }
