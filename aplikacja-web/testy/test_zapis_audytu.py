#!/usr/bin/env python3
"""Zapis PDF audytu przez agenta a bramka poleceń: zalecany w instrukcji sposób musi przechodzić, także dla opisów ataków (sudo, ssh, crontab…).

Bramka nie jest tu poluzowana: test dokumentuje, co przechodzi (treść przez `cat` do pliku, odczyt z pliku, temat bez nazw narzędzi),
a co zostaje zablokowane (temat z `ssh`, treść wklejona wprost jako heredoc do skryptu zapisu).

Uruchomienie z katalogu aplikacja-web:  .venv/bin/python -m unittest testy.test_zapis_audytu -v
"""
import asyncio
import re
import sys
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))

from aplikacja import konfig  # noqa: E402
from aplikacja.agent import bramka  # noqa: E402

INSTRUKCJA = (konfig.KAT / "agenty" / "agent-mitre.md").read_text(encoding="utf-8")
TRESC = "# Audyt\n\nNapastnik użył ssh, uruchomił sudo, dopisał crontab i pobrał narzędzie przez curl i wget.\n"
SKRYPT = f'cd "{konfig.KAT}" && python3 -I narzedzia/mitre_szukaj.py --zapisz-pdf '


def decyzja(cmd):
    return type(asyncio.run(bramka.bramka("Bash", {"command": cmd}, None))).__name__.replace("PermissionResult", "")


class TestZapisAudytuPrzezBramke(unittest.TestCase):
    def test_zalecany_sposob_przechodzi_nawet_z_opisem_ataku(self):
        self.assertEqual(decyzja(f"F=$(mktemp --suffix=.md) && cat > \"$F\" <<'EOF'\n{TRESC}EOF"), "Allow")       # krok 1: treść do pliku
        self.assertEqual(decyzja(SKRYPT + 'brute-force-wazuh < "/tmp/audyt-test.md"'), "Allow")                    # krok 2: zapis z pliku
        self.assertEqual(decyzja(SKRYPT + 'brute-force-wazuh < "$TMPDIR/audyt.md" 2>&1 | tail -5'), "Allow")

    def test_to_nadal_jest_blokowane(self):
        self.assertEqual(decyzja(SKRYPT + 'ssh-brute-force-wazuh < "/tmp/audyt-test.md"'), "Deny")             # temat z nazwą narzędzia
        self.assertEqual(decyzja(SKRYPT + f"brute-force <<'EOF'\n{TRESC}EOF"), "Deny")                         # treść wprost jako kod/heredoc
        self.assertEqual(decyzja("sudo ls"), "Deny")
        self.assertEqual(decyzja(SKRYPT + 'temat < "/tmp/x.md"; curl http://zly.example'), "Deny")             # dopisane polecenie

    def test_instrukcja_opisuje_bezpieczny_sposob_zapisu(self):
        krok = INSTRUKCJA[INSTRUKCJA.index("8. Zapisz audyt"):INSTRUKCJA.index("9. Zweryfikuj PDF")]
        self.assertIn('cat > "$F" <<\'EOF\'', krok)                                                           # treść przez cat do pliku
        self.assertIn('--zapisz-pdf <krotki-temat> < "<ścieżka pliku z Markdownem>"', krok)                   # odczyt z pliku
        self.assertNotRegex(krok, r"--zapisz-pdf <krotki-temat> <<")                                          # nie heredoc wprost do skryptu
        self.assertIn("BEZ nazw narzędzi", krok)

    def test_lista_zakazanych_slow_w_instrukcji_jest_zgodna_z_bramka(self):
        krok = INSTRUKCJA[INSTRUKCJA.index("BEZ nazw narzędzi"):INSTRUKCJA.index("Nazwa: `RRRR")]
        wymienione = re.search(r"\(([a-z0-9, -]+)\)", krok).group(1).split(", ")
        self.assertGreaterEqual(len(wymienione), 8)
        for slowo in wymienione:
            temat = slowo.replace(" ", "-")
            self.assertEqual(decyzja(SKRYPT + f'{temat}-incydent < "/tmp/a.md"'), "Deny", f"{slowo}: instrukcja zabrania, a bramka przepuszcza (lista nieaktualna)")


if __name__ == "__main__":
    unittest.main()
