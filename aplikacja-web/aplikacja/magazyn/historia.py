"""Historia audytów w bazie: kto, kiedy, jaki wynik i koszt, które pliki. Każdy administrator widzi tylko własne audyty."""
import json
import re
import time

from aplikacja.magazyn import baza
from aplikacja import konfig

AKTYWNE = ("w kolejce", "działa")
MAKS_ZDARZEN = 300


def utworz(admin, zid, opis, opcje, biblioteka_ids, plik_zrodlowy):
    with baza.polacz() as c:
        c.execute("INSERT INTO audyty(id, admin_id, admin_login, utworzono, stan, opis, opcje, biblioteka, plik_zrodlowy) VALUES (?,?,?,?,?,?,?,?,?)",
                  (zid, admin["id"], admin["login"], time.time(), "w kolejce", opis, json.dumps(opcje), json.dumps(biblioteka_ids), plik_zrodlowy))


def ustaw_stan(zid, stan, **pola):
    dozwolone = {"rozpoczeto", "zakonczono", "koszt", "tury", "pliki", "wynik", "blad", "zdarzenia"}
    zestaw = {"stan": stan}
    for k, v in pola.items():
        if k not in dozwolone:
            raise ValueError(k)
        zestaw[k] = json.dumps(v, ensure_ascii=False) if k in ("pliki", "zdarzenia") else v
    with baza.polacz() as c:
        c.execute(f"UPDATE audyty SET {', '.join(k + '=?' for k in zestaw)} WHERE id=?", (*zestaw.values(), zid))


def oznacz_przerwane():
    """Po starcie serwera: zadania, które według bazy trwały, zostały przerwane restartem. -> liczba."""
    with baza.polacz() as c:
        return c.execute("UPDATE audyty SET stan='przerwany', zakonczono=?, blad='Serwer został zatrzymany w trakcie audytu.' "
                         "WHERE stan IN ('w kolejce','działa')", (time.time(),)).rowcount


def _txt(t):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else ""


def _rozmiar(nazwa):
    p = konfig.AUDYTY / nazwa
    return p.stat().st_size if p.is_file() else 0


def _wiersz(r, szczegoly=False):
    pliki = [n for n in json.loads(r["pliki"] or "[]") if (konfig.AUDYTY / n).is_file()]
    czas = round(r["zakonczono"] - r["rozpoczeto"]) if r["zakonczono"] and r["rozpoczeto"] else None
    d = {"id": r["id"], "utworzono": _txt(r["utworzono"]), "stan": r["stan"], "koszt": r["koszt"], "czas_s": czas, "tury": r["tury"],
         "pliki": [{"nazwa": n, "rozmiar": _rozmiar(n), "docx": (konfig.AUDYTY / n).with_suffix(".docx").is_file()} for n in pliki],
         "skrot": re.sub(r"\s+", " ", (r["opis"] or ""))[:110], "plik_zrodlowy": r["plik_zrodlowy"], "autor": r["admin_login"]}
    if szczegoly:
        d.update(opis=r["opis"], wynik=r["wynik"], blad=r["blad"], opcje=json.loads(r["opcje"] or "{}"),
                 biblioteka=json.loads(r["biblioteka"] or "[]"), zdarzenia=json.loads(r["zdarzenia"] or "[]"))
    return d


def lista(admin_id, limit=200):
    with baza.polacz() as c:
        return [_wiersz(r) for r in c.execute("SELECT * FROM audyty WHERE admin_id=? ORDER BY utworzono DESC LIMIT ?", (admin_id, limit))]


def pobierz(zid, admin_id):
    """Pełne dane audytu albo None, gdy nie istnieje lub nie należy do administratora (nie zdradzamy istnienia cudzych)."""
    with baza.polacz() as c:
        r = c.execute("SELECT * FROM audyty WHERE id=? AND admin_id=?", (zid, admin_id)).fetchone()
    return _wiersz(r, szczegoly=True) if r else None


def czy_plik_wlasciciela(admin_id, nazwa):
    with baza.polacz() as c:
        for r in c.execute("SELECT pliki FROM audyty WHERE admin_id=?", (admin_id,)):
            if nazwa in json.loads(r["pliki"] or "[]"):
                return True
    return False


def audyt_z_pliku(admin_id, nazwa):
    with baza.polacz() as c:
        for r in c.execute("SELECT * FROM audyty WHERE admin_id=? ORDER BY utworzono DESC", (admin_id,)):
            if nazwa in json.loads(r["pliki"] or "[]"):
                return _wiersz(r, szczegoly=True)
    return None


def przypisz_nieprzypisane(login):
    """Przypisuje administratorowi pliki PDF z katalogu audytów, których nie ma w żadnym wpisie historii (np. z czasów przed historią). -> liczba."""
    login = baza._login(login)
    with baza.polacz() as c:
        w = c.execute("SELECT id FROM administratorzy WHERE login=?", (login,)).fetchone()
        if not w:
            raise baza.BladAplikacji(f"Nie ma administratora „{login}”.")
        znane = {n for r in c.execute("SELECT pliki FROM audyty") for n in json.loads(r["pliki"] or "[]")}
        n = 0
        for p in sorted(konfig.AUDYTY.glob("*.pdf"), key=lambda p: p.stat().st_mtime):
            if p.name in znane:
                continue
            t = p.stat().st_mtime
            zid = f"imp{p.stat().st_mtime_ns:x}"[:16]
            c.execute("INSERT INTO audyty(id, admin_id, admin_login, utworzono, rozpoczeto, zakonczono, stan, pliki, opcje, opis) VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (zid, w["id"], login, t, t, t, "gotowe", json.dumps([p.name]), json.dumps({"zaimportowany": True}), None))
            n += 1
        baza.dziennik(c, w["id"], "audyty_przypisane", f"liczba={n}", login=login)
        return n


def wszystkie_dla_cli(limit=100):
    with baza.polacz() as c:
        return [_wiersz(r) for r in c.execute("SELECT * FROM audyty ORDER BY utworzono DESC LIMIT ?", (limit,))]
