#!/usr/bin/env python3
"""Wygląd: kontrast znaczników MITRE w obu motywach, lokalna czcionka, ikony, logika znaczników i etapów audytu (Node, bez przeglądarki)."""
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
STAT = APP / "statyczne"
CSS = (STAT / "styl.css").read_text(encoding="utf-8")
NODE = shutil.which("node")


def luminancja(hex_):
    r, g, b = (int(hex_[i:i + 2], 16) / 255 for i in (1, 3, 5))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def miesz(kolor, tlo, udzial):
    """color-mix(in srgb, kolor udzial%, tlo)"""
    k = [int(kolor[i:i + 2], 16) for i in (1, 3, 5)]
    t = [int(tlo[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(a * udzial + b * (1 - udzial)):02x}" for a, b in zip(k, t))


def kontrast(a, b):
    la, lb = sorted((luminancja(a), luminancja(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


class TestKontrastZnacznikow(unittest.TestCase):
    TLA = {"jasny": {"karta": "#ffffff", "tlo": "#f6f7f9"}, "ciemny": {"karta": "#1b212a", "tlo": "#12161c"}}

    def test_kazdy_znacznik_ma_kontrast_w_obu_motywach(self):
        znalezione = re.findall(r"--mid-(\w+): light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\)", CSS)
        self.assertEqual(sorted(n for n, *_ in znalezione), ["attack", "capec", "cve", "cwe", "d3fend"])
        for nazwa, jasny, ciemny in znalezione:
            for motyw, kolor in (("jasny", jasny), ("ciemny", ciemny)):
                for tlo_nazwa, tlo in self.TLA[motyw].items():
                    podklad = miesz(kolor, tlo, 0.13)
                    self.assertGreaterEqual(kontrast(kolor, podklad), 4.5, f"{nazwa} {motyw} na {tlo_nazwa}")


class TestZasoby(unittest.TestCase):
    def test_czcionka_lokalna_z_licencja(self):
        for url in re.findall(r'url\("(/statyczne/fonty/[^"]+)"\)', CSS):
            plik = STAT / url.removeprefix("/statyczne/")
            self.assertTrue(plik.is_file(), url)
            self.assertEqual(plik.read_bytes()[:4], b"wOF2", url)
        self.assertTrue((STAT / "fonty" / "Inter-LICENSE.txt").is_file(), "licencja OFL musi być w paczce")
        self.assertNotRegex(CSS, r"url\(['\"]?https?:", "czcionki i obrazy tylko lokalnie (CSP)")

    def test_ikony_uzywane_w_js_istnieja(self):
        js = "\n".join((STAT / n).read_text(encoding="utf-8") for n in ("wspolne.js", "audyt.js", "biblioteka.js"))
        zdefiniowane = set(re.findall(r"^\s{2}([a-z]+): '<", js, re.M))
        uzyte = set(re.findall(r'(?:ikona|pustyStan)\("([a-z]+)"', js)) | set(re.findall(r'(?:przycisk|odnosnik)\([^;\n]*?, "([a-z]+)"\)', js))
        self.assertTrue(uzyte <= zdefiniowane, f"brak ikon: {uzyte - zdefiniowane}")


@unittest.skipUnless(NODE, "brak Node.js")
class TestLogikaJs(unittest.TestCase):
    @staticmethod
    def node(kod):
        r = subprocess.run([NODE, "-e", kod], capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)

    def test_znaczniki_identyfikatorow(self):
        wspolne = json.dumps((STAT / "wspolne.js").read_text(encoding="utf-8"))
        kod = f"""const vm = require('vm'); const ctx = vm.createContext({{document: {{}}}});
        vm.runInContext({wspolne} + ';this.m = markdown;', ctx);
        const w = ctx.m('Techniki T1566.001, T1059 oraz CAPEC-112, CWE-79, CVE-2024-3094, D3-MFA. Nie: AT1566, T12, XT1059 i <b>T1078</b>.');
        console.log(JSON.stringify(w));"""
        html = self.node(kod)
        for id_, rodzaj in (("T1566.001", "attack"), ("T1059", "attack"), ("CAPEC-112", "capec"), ("CWE-79", "cwe"), ("CVE-2024-3094", "cve"), ("D3-MFA", "d3fend")):
            self.assertIn(f'<span class="mitre-id mitre-{rodzaj}">{id_}</span>', html)
        self.assertNotIn(">AT1566<", html)
        self.assertNotIn('mitre-id mitre-attack">T12<', html)
        self.assertNotIn('">XT1059', html)
        self.assertIn("&lt;b&gt;", html)                                        # HTML z danych nadal jest escapowany
        self.assertIn('<span class="mitre-id mitre-attack">T1078</span>', html)

    def test_etapy_wywnioskowane_z_krokow(self):
        js = (STAT / "audyt.js").read_text(encoding="utf-8")
        funkcja = js[js.index("function etapKroku"):js.index("function rysujEtapy")]
        kod = funkcja + """
        const wejscia = [
          'cd "/x" && python3 -I narzedzia/baza_wiedzy.py --kategoria atak',
          'Read /x/aplikacja-web/szablony/audyt-iso27001-szablon.md',
          'cd "/x" && f=$(mktemp) && cat > $f <<\\'EOF\\' Pracownik kontrola dostępu T1566 i capec',
          'cd "/x" && for i in T1657 T1566 T1684.001; do echo $i; done',
          'cd "/x" && grep -nE "A\\.(5\\.(1|2|3|4|7|9|10|14|15',
          'cd "/x" && f=$(mktemp --suffix=.md) && echo $f',
          'cd "/x" && p=audtyt/2026-11-24-oszustwo.pdf',
          'ls'];
        console.log(JSON.stringify(wejscia.map(etapKroku)));"""
        self.assertEqual(self.node(kod), [2, 3, 1, 2, 3, 4, 4, 1])


if __name__ == "__main__":
    unittest.main()
