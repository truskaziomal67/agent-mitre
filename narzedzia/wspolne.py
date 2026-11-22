"""Wspólne elementy narzędzi audytu: ścieżki, odczyt baz i parsowanie tabel Markdown."""
import re
from pathlib import Path

KAT = Path(__file__).resolve().parent.parent
DANE = KAT / "dane"


def czytaj_baze(nazwa):
    """Surowy tekst pliku z dane/ albo None, gdy pliku brak."""
    p = DANE / nazwa
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else None


def wiersze_tabeli(linie):
    """Komórki wierszy tabeli Markdown (linie zaczynające się od '|'), bez separatora ---."""
    wiersze = ([c.strip() for c in l.strip().strip("|").split("|")] for l in linie)
    return [r for r in wiersze if not all(re.fullmatch(r":?-{2,}:?", c) for c in r)]
