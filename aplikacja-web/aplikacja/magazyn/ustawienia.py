"""Ustawienia użytkownika (wygląd i domyślne opcje), zapisywane osobno dla każdego administratora w bazie.

Jedno źródło prawdy: SCHEMAT poniżej. Z niego korzystają walidacja po stronie serwera, interfejs (buduje formularz z opisu przez /api/ustawienia)
oraz testy spójności z CSS i motyw.js. Nowe ustawienie dodaje się tu (i, jeśli styluje wygląd, w styl.css oraz motyw.js).
Tylko biblioteka standardowa.
"""
from aplikacja.magazyn import baza

# typ "wybor": jedna z wartości; typ "tak_nie": wartość logiczna. "styl": True => ustawia atrybut data-<klucz> na <html> (CSS).
SCHEMAT = {
    "motyw": {"typ": "wybor", "styl": True, "domyslne": "automatyczny", "grupa": "Wygląd", "etykieta": "Motyw",
              "opis": "Automatyczny dopasowuje się do ustawień systemu.",
              "wartosci": [("automatyczny", "Automatyczny (jak w systemie)"), ("jasny", "Jasny"), ("ciemny", "Ciemny")]},
    "akcent": {"typ": "wybor", "styl": True, "probki": True, "domyslne": "granatowy", "grupa": "Wygląd", "etykieta": "Kolor akcentu",
               "opis": "Kolor przycisków, nagłówków i odnośników. Każdy ma wymagany kontrast w obu motywach.",
               "wartosci": [("granatowy", "Granatowy"), ("zielony", "Zielony"), ("fioletowy", "Fioletowy"),
                            ("bordowy", "Bordowy"), ("turkusowy", "Turkusowy"), ("grafitowy", "Grafitowy")]},
    "rozmiar": {"typ": "wybor", "styl": True, "domyslne": "normalny", "grupa": "Wygląd", "etykieta": "Rozmiar tekstu",
                "opis": "Skaluje cały interfejs.",
                "wartosci": [("maly", "Mały"), ("normalny", "Normalny"), ("duzy", "Duży"), ("bardzo-duzy", "Bardzo duży")]},
    "gestosc": {"typ": "wybor", "styl": True, "domyslne": "standardowa", "grupa": "Wygląd", "etykieta": "Gęstość układu",
                "opis": "Zwarta pokazuje więcej treści na ekranie.",
                "wartosci": [("standardowa", "Standardowa"), ("zwarta", "Zwarta")]},
    "animacje": {"typ": "wybor", "styl": True, "domyslne": "systemowe", "grupa": "Wygląd", "etykieta": "Animacje",
                 "opis": "Wyłączenie usuwa ruch, np. pulsowanie wskaźnika i płynne przewijanie.",
                 "wartosci": [("systemowe", "Według ustawień systemu"), ("wylaczone", "Zawsze wyłączone")]},
    "domyslnie_biblioteka": {"typ": "tak_nie", "domyslne": True, "grupa": "Audyt", "etykieta": "Domyślnie używaj biblioteki przypadków",
                             "opis": "Początkowy stan opcji „Użyj biblioteki przypadków” w nowym audycie."},
    "szczegoly_agenta": {"typ": "tak_nie", "domyslne": False, "grupa": "Audyt", "etykieta": "Pokazuj szczegóły kroków agenta",
                         "opis": "Rozwijaj listę kroków agenta podczas audytu."},
    "model": {"typ": "wybor", "domyslne": "sonnet", "grupa": "Audyt", "etykieta": "Model agenta",
              "opis": "Sonnet jest szybszy i tańszy. Opus bywa dokładniejszy, ale kosztuje kilka razy więcej i może być niedostępny w Twoim planie.",
              "wartosci": [("sonnet", "Sonnet (domyślny)"), ("opus", "Opus")]},
    "limit_kosztu": {"typ": "wybor", "domyslne": "5", "grupa": "Audyt", "etykieta": "Limit kosztu jednego audytu",
                     "opis": "Po przekroczeniu audyt jest przerywany. To szacunek w USD w przeliczeniu na tokeny (przy abonamencie nie jest to osobna opłata).",
                     "wartosci": [("1", "1 USD"), ("2", "2 USD"), ("5", "5 USD (domyślny)"), ("brak", "Bez limitu")]},
}


class BladUstawien(baza.BladAplikacji):
    pass


def domyslne():
    return {k: v["domyslne"] for k, v in SCHEMAT.items()}


def _sprawdz(klucz, wartosc):
    opis = SCHEMAT.get(klucz)
    if opis is None:
        raise BladUstawien(f"Nieznane ustawienie: {str(klucz)[:40]}")
    if opis["typ"] == "tak_nie":
        if not isinstance(wartosc, bool):
            raise BladUstawien(f"Ustawienie „{klucz}” przyjmuje tylko tak lub nie.")
        return wartosc
    dozwolone = [w for w, _ in opis["wartosci"]]
    if not isinstance(wartosc, str) or wartosc not in dozwolone:
        raise BladUstawien(f"Niedozwolona wartość ustawienia „{klucz}”.")
    return wartosc


def pobierz(admin_id):
    """Ustawienia administratora uzupełnione wartościami domyślnymi (zapisane wartości, które przestały być dozwolone, są ignorowane)."""
    wynik = domyslne()
    with baza.polacz() as c:
        for r in c.execute("SELECT klucz, wartosc FROM ustawienia WHERE admin_id=?", (admin_id,)):
            if r["klucz"] not in SCHEMAT:
                continue
            surowa = r["wartosc"]
            wartosc = (surowa == "1") if SCHEMAT[r["klucz"]]["typ"] == "tak_nie" else surowa
            try:
                wynik[r["klucz"]] = _sprawdz(r["klucz"], wartosc)
            except BladUstawien:
                pass
    return wynik


def zapisz(admin, zmiany):
    """Zapisuje CZĘŚĆ ustawień (słownik klucz -> wartość). Wszystko albo nic: jeden zły klucz lub wartość odrzuca całość."""
    if not isinstance(zmiany, dict) or not zmiany:
        raise BladUstawien("Podaj ustawienia do zapisania.")
    poprawne = {k: _sprawdz(k, w) for k, w in zmiany.items()}
    with baza.polacz() as c:
        for k, w in poprawne.items():
            zapis = ("1" if w else "0") if isinstance(w, bool) else w
            c.execute("INSERT INTO ustawienia(admin_id, klucz, wartosc) VALUES (?,?,?) "
                      "ON CONFLICT(admin_id, klucz) DO UPDATE SET wartosc=excluded.wartosc", (admin["id"], k, zapis))
        baza.dziennik(c, admin["id"], "ustawienia_zmienione", ", ".join(sorted(poprawne)), login=admin["login"])
    return pobierz(admin["id"])


def resetuj(admin):
    with baza.polacz() as c:
        c.execute("DELETE FROM ustawienia WHERE admin_id=?", (admin["id"],))
        baza.dziennik(c, admin["id"], "ustawienia_przywrocone", None, login=admin["login"])
    return domyslne()


def opis_dla_interfejsu():
    """Opis ustawień dla formularza: klucze, typy, etykiety, dozwolone wartości (bez logiki, tylko dane)."""
    wynik = []
    for klucz, o in SCHEMAT.items():
        poz = {"klucz": klucz, "typ": o["typ"], "grupa": o["grupa"], "etykieta": o["etykieta"], "opis": o.get("opis", ""),
               "styl": bool(o.get("styl")), "probki": bool(o.get("probki")), "domyslne": o["domyslne"]}
        if o["typ"] == "wybor":
            poz["wartosci"] = [{"id": w, "etykieta": e} for w, e in o["wartosci"]]
        wynik.append(poz)
    return wynik
