"""Opis incydentu z alertów SIEM: zwykły tekst po polsku, chronologicznie, wyłącznie z treści alertów (bez dopisywania faktów).

Układ: akapit wstępny (zakres czasu, liczba alertów, hosty), lista zdarzeń „HH:MM:SS: reguła (waga N), host: …, źródło/cel/użytkownik/polecenie”,
na końcu techniki wskazane przez SIEM (do potwierdzenia przez agenta). Kolejne identyczne zdarzenia łączone są w jedną linię z liczbą powtórzeń.
Wynik mieści się w limicie pola opisu (pliki.MAKS_ZNAKOW); nadmiar zdarzeń jest pomijany z adnotacją.
"""
from datetime import datetime, timezone

from aplikacja.dokumenty import pliki
from aplikacja.siem.maskowanie import Maskowanie

MAKS_ZNAKOW = pliki.MAKS_ZNAKOW
ZAPAS = 200              # na adnotację o pominiętych zdarzeniach


def _dt(czas):
    dt = datetime.fromisoformat(czas)
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def techniki(alerty):
    """Unikalne techniki ze wszystkich alertów, posortowane po ID; nazwa i taktyka z pierwszego alertu, który je podaje."""
    wynik = {}
    for a in alerty:
        for t in a.get("techniki") or []:
            w = wynik.setdefault(t["id"], {"id": t["id"], "nazwa": "", "taktyka": ""})
            w["nazwa"] = w["nazwa"] or (t.get("nazwa") or "")
            w["taktyka"] = w["taktyka"] or (t.get("taktyka") or "")
    return [wynik[k] for k in sorted(wynik)]


def _szczegoly(a):
    d = a.get("dane") or {}
    czesci = []
    if a.get("host"):
        czesci.append(f"host: {a['host']}")
    if d.get("srcip"):
        czesci.append(f"źródło: {d['srcip']}")
    if d.get("dstip"):
        czesci.append(f"cel: {d['dstip']}" + (f":{d['dstport']}" if d.get("dstport") else ""))
    elif d.get("dstport"):
        czesci.append(f"port docelowy: {d['dstport']}")
    if d.get("protocol"):
        czesci.append(f"protokół: {d['protocol']}")
    uzytkownicy = [d[k] for k in ("srcuser", "dstuser") if d.get(k)]
    if uzytkownicy:
        czesci.append("użytkownik: " + (" -> ".join(uzytkownicy) if len(set(uzytkownicy)) > 1 else uzytkownicy[0]))
    if d.get("command"):
        czesci.append(f"polecenie: {d['command']}")
    if d.get("url"):
        czesci.append(f"adres URL: {d['url']}")
    if d.get("status"):
        czesci.append(f"status: {d['status']}")
    return ", ".join(czesci)


def _zdarzenia(alerty, z_data):
    """-> lista linii; kolejne alerty o tej samej treści łączy w jedną linię z zakresem czasu i liczbą powtórzeń."""
    fmt = "%Y-%m-%d %H:%M:%S" if z_data else "%H:%M:%S"
    grupy = []
    for a in alerty:
        tresc = f"{(a.get('opis') or 'alert bez opisu reguły').strip()} (waga {a.get('waga', 0)})"
        szczegoly = _szczegoly(a)
        if szczegoly:
            tresc += ", " + szczegoly
        if grupy and grupy[-1]["tresc"] == tresc:
            grupy[-1]["koniec"], grupy[-1]["n"] = _dt(a["czas"]), grupy[-1]["n"] + 1
        else:
            grupy.append({"tresc": tresc, "start": _dt(a["czas"]), "koniec": _dt(a["czas"]), "n": 1})
    linie = []
    for g in grupy:
        czas = g["start"].strftime(fmt)
        if g["n"] > 1:
            czas += "–" + g["koniec"].strftime(fmt)
        linie.append((f"- {czas}: {g['tresc']}" + (f" [powtórzone {g['n']} razy]" if g["n"] > 1 else ""), g["n"]))
    return linie


def zbuduj(alerty, maskuj=True):
    """Lista znormalizowanych alertów -> {opis, techniki, zamaskowano}."""
    alerty = sorted(alerty, key=lambda a: _dt(a["czas"]))
    m = Maskowanie()
    if maskuj:
        for a in alerty:
            m.poznaj_alert(a)
    maska = m.tekst if maskuj else (lambda s: s)
    tech = techniki(alerty)
    if not alerty:
        return {"opis": "", "techniki": [], "zamaskowano": m.statystyka()}
    start, koniec = _dt(alerty[0]["czas"]), _dt(alerty[-1]["czas"])
    z_data = start.date() != koniec.date()
    hosty = sorted({a["host"] for a in alerty if a.get("host")})
    wagi = [a.get("waga", 0) for a in alerty]
    wstep = (f"Opis incydentu przygotowany automatycznie z {len(alerty)} "
             + ("alertu" if len(alerty) == 1 else "alertów")
             + f" systemu SIEM (Wazuh) z okresu od {start:%Y-%m-%d %H:%M:%S} do {koniec:%Y-%m-%d %H:%M:%S} (czas UTC). "
             + (f"Hosty, których dotyczą alerty: {', '.join(hosty)}. " if hosty else "Alerty nie wskazują hosta. ")
             + f"Wagi reguł od {min(wagi)} do {max(wagi)} (skala Wazuha 0–15). "
             + "Opis zawiera wyłącznie treść alertów; ocena, co faktycznie się stało, należy do analizy.")
    wstep = maska(wstep)
    linie = [(maska(t), n) for t, n in _zdarzenia(alerty, z_data)]
    stopka = ("Techniki wskazane przez SIEM (do potwierdzenia): "
              + (", ".join(t["id"] + (f" ({t['nazwa']})" if t["nazwa"] else "") for t in tech) if tech else "brak") + ".")
    stopka = maska(stopka)
    uwaga = ""
    if maskuj and any(m.statystyka().values()):
        uwaga = ("\nDane identyfikujące zastąpiono znacznikami ([IP-n], [HOST-n], [UŻYTKOWNIK-n], [EMAIL-n], [DANE-n]); "
                 "ten sam znacznik oznacza tę samą wartość.")
    naglowek = wstep + uwaga + "\n\nPrzebieg zdarzeń według alertów:\n"
    budzet = MAKS_ZNAKOW - len(naglowek) - len(stopka) - 2 - ZAPAS
    wybrane, dl, pominiete = [], 0, 0
    for i, (linia, n) in enumerate(linie):
        if dl + len(linia) + 1 > budzet:
            pominiete = sum(x[1] for x in linie[i:])
            break
        wybrane.append(linia)
        dl += len(linia) + 1
    tresc = "\n".join(wybrane)
    if pominiete:
        tresc += f"\n(pominięto {pominiete} {'zdarzenie' if pominiete == 1 else 'zdarzeń'} z powodu limitu długości opisu)"
    opis = naglowek + tresc + "\n\n" + stopka
    return {"opis": opis, "techniki": tech, "zamaskowano": m.statystyka(opis)}
