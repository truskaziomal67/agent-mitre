"""Odczyt gotowego audytu PDF: tabela technik ATT&CK z sekcji 4 (do szkicu przypadku i do oceny trafności)."""
import re
import subprocess
from pathlib import Path

RE_T = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def tekst_pdf(sciezka):
    p = subprocess.run(["pdftotext", "-layout", str(sciezka), "-"], capture_output=True, text=True, timeout=60)
    return p.stdout if p.returncode == 0 else ""


def techniki_z_tekstu(tekst):
    """ID technik z TABELI sekcji 4 (kolumna ID otoczona 2+ spacjami), bez ID wspomnianych w prozie pod tabelą."""
    m = re.search(r"Analiza techniczna MITRE ATT&CK(.*?)Wzorce ataku", tekst, re.S)
    if not m:
        return []
    ids = []
    for linia in m.group(1).splitlines():
        t = re.search(r"\s{2,}(T\d{4}(?:\.\d{3})?)\s{2,}", linia)
        if t and t.group(1) not in ids:
            ids.append(t.group(1))
    return ids


def techniki_z_pdf(sciezka):
    return techniki_z_tekstu(tekst_pdf(Path(sciezka)))
