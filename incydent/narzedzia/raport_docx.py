"""Raport DOCX dla klienta, składany ręcznie jako OOXML w zipfile (bez zależności spoza biblioteki standardowej).

Dokument: strona tytułowa z danymi klienta, streszczenie, przebieg ataku, tabela technik, rekomendacje
(mitygacje zagregowane po technikach), szczegóły techniczne, dodatki (techniki do weryfikacji, analizowany opis).
Nagłówek "POUFNE", stopka z klientem, datą, wersją i numerem strony. Format A4.

Uwaga: opisy detekcji i mitygacji pochodzą z bazy ATT&CK i są po angielsku (nie tłumaczymy ich automatycznie).
"""
import datetime
import difflib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

import incydent_raport as r

A4_W, A4_H, MARGIN = 11906, 16838, 1304
TEKST_W = A4_W - 2 * MARGIN                 # 9298 DXA użytecznej szerokości
GRANAT, NIEBIESKI, SZARY = "1F3864", "2F5496", "595959"
KOLOR_PEWNOSCI = {"wysoka": "E2EFDA", "średnia": "FFF2CC", "niska": "FCE4D6"}
NS = ('xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"')
XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


# --- elementy XML --------------------------------------------------------------------------------

def run(tekst, b=False, i=False, kolor=None, rozmiar=None):
    rpr = ("<w:b/>" if b else "") + ("<w:i/>" if i else "") + (f'<w:color w:val="{kolor}"/>' if kolor else "") \
          + (f'<w:sz w:val="{rozmiar}"/><w:szCs w:val="{rozmiar}"/>' if rozmiar else "")
    return f'<w:r>{f"<w:rPr>{rpr}</w:rPr>" if rpr else ""}<w:t xml:space="preserve">{escape(tekst)}</w:t></w:r>'


def _runy(tresc, **kw):
    """tresc: tekst albo lista (tekst, pogrubienie)."""
    if isinstance(tresc, str):
        return run(tresc, **kw)
    return "".join(run(t, b=b, **{k: v for k, v in kw.items() if k != "b"}) for t, b in tresc)


def akapit(tresc, styl=None, lista=False, keep=False, przed=None, po=None, wyr=None, **kw):
    ppr = (f'<w:pStyle w:val="{styl}"/>' if styl else "") + ("<w:keepNext/>" if keep else "") \
          + ('<w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr>' if lista else "") \
          + (f'<w:spacing{f" w:before=\"{przed}\"" if przed is not None else ""}{f" w:after=\"{po}\"" if po is not None else ""}/>'
             if przed is not None or po is not None else "") \
          + (f'<w:jc w:val="{wyr}"/>' if wyr else "")
    return f'<w:p>{f"<w:pPr>{ppr}</w:pPr>" if ppr else ""}{_runy(tresc, **kw)}</w:p>'


def tabela(szerokosci, naglowek, wiersze, wypelnienia=None):
    """szerokosci w DXA (suma = szerokość tabeli); wiersze: lista list komórek (tekst albo lista akapitów XML);
    wypelnienia: {(nr_wiersza, nr_kolumny): "RRGGBB"}."""
    wypelnienia = wypelnienia or {}
    suma = sum(szerokosci)
    brzeg = "".join(f'<w:{k} w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>'
                    for k in ("top", "left", "bottom", "right", "insideH", "insideV"))
    xml = (f'<w:tbl><w:tblPr><w:tblW w:w="{suma}" w:type="dxa"/><w:tblBorders>{brzeg}</w:tblBorders>'
           '<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/>'
           '<w:bottom w:w="60" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>'
           + "".join(f'<w:gridCol w:w="{w}"/>' for w in szerokosci) + "</w:tblGrid>")

    def komorka(tresc, szer, fill=None, naglowkowa=False):
        cp = akapit(tresc, po=0, b=naglowkowa, kolor="FFFFFF" if naglowkowa else None, rozmiar=19) if isinstance(tresc, str) \
            else "".join(tresc)
        shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
        return f'<w:tc><w:tcPr><w:tcW w:w="{szer}" w:type="dxa"/>{shd}</w:tcPr>{cp}</w:tc>'

    xml += '<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>' \
           + "".join(komorka(h, w, GRANAT, True) for h, w in zip(naglowek, szerokosci)) + "</w:tr>"
    for nr, wiersz in enumerate(wiersze):
        xml += "<w:tr><w:trPr><w:cantSplit/></w:trPr>" + "".join(
            komorka(c, w, wypelnienia.get((nr, k))) for k, (c, w) in enumerate(zip(wiersz, szerokosci))) + "</w:tr>"
    return xml + "</w:tbl>" + akapit("", po=60)


def punkt(tresc, **kw):
    return akapit(tresc, lista=True, po=60, **kw)


# --- treść raportu -------------------------------------------------------------------------------

MAKS_REKOMENDACJI = 10  # ile pozycji pokazać w tabeli rekomendacji
WAGA_PEWNOSCI = {"wysoka": 3, "średnia": 2, "niska": 1}


def rekomendacje(tech):
    """Mitygacje zagregowane po technikach z PEŁNYCH list z bazy: [(nazwa, [ID technik], opis)].
    Kolejność: liczba technik, które ograniczają; przy remisie suma wag pewności tych technik; potem alfabetycznie.
    Opis pochodzi od pierwszej techniki z listy (dla techniki główne są posortowane od najmocniejszej)."""
    agg = {}
    for x in tech:
        for m in x["mitygacje_wszystkie"]:
            wpis = agg.setdefault(m["nazwa"], [m["nazwa"], [], m["opis"], 0])
            if x["id"] not in wpis[1]:
                wpis[1].append(x["id"])
                wpis[3] += WAGA_PEWNOSCI.get(x.get("pewnosc"), 1)
    return [(n, ids, o) for n, ids, o, _ in sorted(agg.values(), key=lambda a: (-len(a[1]), -a[3], a[0]))]


def _kropka(t):
    t = t.strip()
    return t if t[-1:] in ".!?…" else t + "."


def _tlumacz_fn(w):
    """Zwraca (tl, nazwa): tl(tekst) = tłumaczenie albo oryginał; nazwa(en) = 'tłumaczenie (oryginał)' dla nazw mitygacji."""
    sl = w.get("tlumaczenia") or {}
    tl = lambda t: sl.get(t, t)
    # oryginał w nawiasie tylko wtedy, gdy tłumaczenie istotnie się różni (nie dla 'Antywirus' vs 'Antivirus')
    nazwa = lambda en: (f"{tl(en)} ({en})" if difflib.SequenceMatcher(None, tl(en).casefold(), en.casefold()).ratio() < 0.85
                        else tl(en))
    return tl, nazwa


def _cytat(t):
    return t if len(t) <= 220 else t[:219].rstrip() + "…"


def _sekcja_szczegoly(x, obs, tl, nazwa):
    tk = ", ".join(r.TAKTYKI_PL.get(t, t) for t in x["taktyki"])
    k = [akapit(f"{x['id']}: {x['nazwa']}", styl="Heading3"),
         akapit([("Taktyki: ", True), (tk, False), ("   Pewność: ", True), (x["pewnosc"], False)], po=60, keep=True)]
    if x.get("uzasadnienie"):
        k.append(akapit([("Ocena: ", True), (x["uzasadnienie"], False)], po=60))
        if x.get("cytat"):
            k.append(akapit([("Z opisu incydentu: ", True), (f"„{x['cytat']}”", False)], po=60))
    elif x["obserwacje"]:
        k.append(akapit([("Dowody w opisie: ", True)] + [(f"[{i + 1}] „{_cytat(obs[i])}”  ", False) for i in x["obserwacje"]], po=60))
    if x["narzedzia"]:
        k.append(akapit([("Powiązane narzędzia: ", True), (", ".join(x["narzedzia"]), False)], po=60))
    if x["detekcja"]:
        k.append(akapit("Detekcja (źródła logów do monitorowania):", b=True, po=40, keep=True))
        for d in x["detekcja"]:
            zr = "; ".join(d["zrodla_logow"]) or "brak wskazanych źródeł"
            k.append(punkt([(f"{tl(d['strategia'])} ({', '.join(d['platformy'])}): ", True),
                            (f"{_kropka(tl(d['opis']))} Źródła logów: {zr}", False)]))
    if x["mitygacje"]:
        k.append(akapit("Mitygacje:", b=True, po=40, keep=True))
        for m in x["mitygacje"]:
            k.append(punkt([(f"{nazwa(m['nazwa'])}: ", True), (tl(m["opis"]), False)]))
    k.append(akapit([("Źródło: ", True), (x["url"], False)], po=120, kolor=SZARY, rozmiar=18))
    return k


def uporzadkowane_rekomendacje(w, tech):
    """Rekomendacje w kolejności do pokazania: najpierw wybrane przez model (w jego kolejności, tylko istniejące na liście),
    potem pozostałe wg rekomendacje(). Zwraca [(nazwa, [ID], opis, uzasadnienie)]; uzasadnienie jest None dla niewybranych
    przez model (dla wybranych bez uzasadnienia: pusty ciąg)."""
    wszystkie = rekomendacje(tech)
    po_nazwie = {n: (n, ids, o) for n, ids, o in wszystkie}
    wybrane, uzasadnienia = [], {}
    for e in w.get("rekomendacje_ai") or []:
        n = e.get("nazwa")
        if n in po_nazwie and n not in uzasadnienia:
            uzasadnienia[n] = e.get("uzasadnienie") or ""
            wybrane.append(po_nazwie[n])
    return [(n, ids, o, uzasadnienia.get(n)) for n, ids, o in wybrane + [x for x in wszystkie if x[0] not in uzasadnienia]]


def tresc_dokumentu(baza, w):
    obs = w["obserwacje"]
    tech = [x for x in w["techniki"] if x["pewnosc"] != "niska"]
    niskie = [x for x in w["techniki"] if x["pewnosc"] == "niska"]
    ai = w.get("tryb") == "ai"
    metoda = (f"analiza z oceną modelu ({w['model']}); ID, nazwy i cytaty zweryfikowano względem bazy ATT&CK" if ai
              else "analiza automatyczna (dopasowanie opisu do bazy ATT&CK)")
    tl, nazwa = _tlumacz_fn(w)
    przetlumaczono = bool(w.get("tlumaczenia"))
    b = []

    # strona tytułowa
    b += [akapit("Raport z analizy incydentu", styl="Title"),
          akapit("Mapowanie zdarzeń na MITRE ATT&CK Enterprise", styl="Subtitle")]
    meta = [("Klient", w["klient"]), ("Data", w["data"]), ("Wersja raportu", f"v{w['wersja']}"),
            ("Metoda", metoda), ("Baza wiedzy", f"MITRE ATT&CK Enterprise v{baza.wersja}")]
    if przetlumaczono:
        meta.append(("Tłumaczenie opisów ATT&CK", f"automatyczne na polski ({w.get('tlumaczenie_model', 'model')})"))
    b.append(tabela([2400, TEKST_W - 2400], ["Pole", "Wartość"], [[a, c] for a, c in meta]))

    # 1. streszczenie
    b.append(akapit("1. Streszczenie", styl="Heading1"))
    if w.get("podsumowanie"):
        b.append(akapit(w["podsumowanie"]))
    if tech:
        b.append(akapit(r.wniosek_tekst(tech, len(obs))))
        licz = {p: sum(1 for x in tech if x["pewnosc"] == p) for p in ("wysoka", "średnia")}
        zdanie = f"Pewność dopasowań: wysoka: {licz['wysoka']}, średnia: {licz['średnia']}."
        if niskie:
            zdanie += f" Dopasowania o niskiej pewności ({len(niskie)}) wymieniono w dodatku A i nie wchodzą do analizy."
        b.append(akapit(zdanie))
        rek = uporzadkowane_rekomendacje(w, tech)[:5]
        if rek:
            od_modelu = any(u is not None for *_, u in rek)
            b.append(akapit("Najważniejsze rekomendacje" + (" (wybrane przez model dla tego incydentu" if od_modelu else " (")
                            + ("; szczegóły w rozdziale 5):" if od_modelu else "szczegóły w rozdziale 5):"), b=True, po=60, keep=True))
            b += [punkt(f"{nazwa(n)} (dotyczy: {', '.join(ids)})" + (f": {u}" if u else "")) for n, ids, _, u in rek]
    else:
        b.append(akapit("Nie znaleziono wiarygodnych dopasowań do technik ATT&CK. Opis incydentu jest zbyt ogólny albo "
                        "nie zawiera zachowań, które da się jednoznacznie przypisać do technik."))

    if w.get("ostrzezenia"):
        b.append(akapit("Uwagi do analizy:", b=True, po=60, keep=True))
        b += [punkt(o["tekst"]) for o in w["ostrzezenia"]]

    if tech:
        # 2. przebieg ataku
        b.append(akapit("2. Przebieg ataku", styl="Heading1"))
        b.append(akapit("Techniki uporządkowane według taktyk w kolejności typowego łańcucha ataku. Ta sama technika "
                        "może należeć do kilku taktyk."))
        wiersze = [[r.TAKTYKI_PL.get(t, t), ", ".join(f"{x['id']} {x['nazwa']}" for x in tech if t in x["taktyki"])]
                   for t in r.taktyki_kolejno(tech)]
        b.append(tabela([2600, TEKST_W - 2600], ["Taktyka", "Techniki"], wiersze))

        # 3. tabela technik
        b.append(akapit("3. Zidentyfikowane techniki", styl="Heading1"))
        szer = [1300, 3400, 2698, 1900]
        ukl = sorted(tech, key=lambda x: (min((r.KOLEJNOSC.index(t) for t in x["taktyki"] if t in r.KOLEJNOSC), default=99), -x["wynik"]))
        wiersze = [[x["id"], x["nazwa"], " / ".join(r.TAKTYKI_PL.get(t, t) for t in x["taktyki"]), x["pewnosc"]] for x in ukl]
        fill = {(n, 3): KOLOR_PEWNOSCI[x["pewnosc"]] for n, x in enumerate(ukl)}
        b.append(tabela(szer, ["ID", "Nazwa techniki", "Taktyka", "Pewność"], wiersze, fill))

        # 4. szczegóły
        b.append(akapit("4. Szczegóły techniczne", styl="Heading1"))
        for x in tech:
            b += _sekcja_szczegoly(x, obs, tl, nazwa)

        # 5. rekomendacje
        b.append(akapit("5. Rekomendacje", styl="Heading1"))
        rek = uporzadkowane_rekomendacje(w, tech)
        od_modelu = any(u is not None for *_, u in rek)
        b.append(akapit("Mitygacje z bazy ATT&CK. " + ("Najpierw mitygacje wskazane przez model jako najważniejsze dla tego incydentu (zielone tło), "
                                                       "potem pozostałe, uporządkowane według liczby technik z tego raportu, które ograniczają."
                                                       if od_modelu else
                                                       "Uporządkowane według liczby technik z tego raportu, które ograniczają.")))
        if len(rek) > MAKS_REKOMENDACJI:
            b.append(akapit(f"Pokazano {MAKS_REKOMENDACJI} z {len(rek)} mitygacji.", i=True, po=80))
        rek = rek[:MAKS_REKOMENDACJI]
        b.append(tabela([2500, 2300, TEKST_W - 4800], ["Mitygacja", "Dotyczy technik",
                                                       "Przykładowy opis (ATT&CK, tłum.)" if przetlumaczono else "Przykładowy opis (ATT&CK, EN)"],
                        [[nazwa(n), ", ".join(ids), tl(o)] for n, ids, o, _ in rek],
                        {(nr, 0): "E2EFDA" for nr, (*_, u) in enumerate(rek) if u is not None}))

    # 6. zakres i ograniczenia
    b.append(akapit("6. Zakres i ograniczenia", styl="Heading1"))
    zast = ["Raport powstał wyłącznie na podstawie dostarczonego opisu incydentu. Nie jest analizą powłamaniową logów, "
            "dysków ani ruchu sieciowego.",
            ("Oceny wydał model językowy; ID i nazwy zweryfikowano względem bazy ATT&CK, a cytaty względem opisu, "
             "jednak model może się mylić." + (" Wybór i kolejność najważniejszych rekomendacji to także opinia modelu, a nie obliczenie."
                                              if w.get("rekomendacje_ai") else "") if ai else
             "Dopasowanie jest heurystyczne (porównanie tekstu z bazą ATT&CK) i może pomijać lub błędnie przypisywać techniki."),
            "Wynik wymaga weryfikacji przez analityka na podstawie logów i artefaktów przed podjęciem decyzji.",
            (f"Opisy detekcji i mitygacji pochodzą z bazy MITRE ATT&CK i zostały automatycznie przetłumaczone na polski "
             f"(model {w.get('tlumaczenie_model', '?')}); fragmentów, których nie udało się wiarygodnie przetłumaczyć, nie zmieniano. "
             "W razie wątpliwości obowiązuje oryginał na attack.mitre.org; nazwy mitygacji podano z oryginałem w nawiasie."
             if przetlumaczono else
             "Opisy detekcji i mitygacji pochodzą z bazy MITRE ATT&CK i są podane w języku angielskim.")]
    b += [punkt(z) for z in zast]

    # dodatki
    if niskie:
        b.append(akapit("Dodatek A. Techniki do weryfikacji (niska pewność)", styl="Heading1"))
        b.append(akapit("Słabsze dopasowania, pominięte w analizie. Sprawdź, czy opis incydentu faktycznie je potwierdza."))
        b += [punkt(f"{x['id']} {x['nazwa']}" + (f" (obserwacje: {', '.join(str(i + 1) for i in x['obserwacje'])})" if x["obserwacje"] else ""))
              for x in niskie]
    b.append(akapit("Dodatek B. Analizowany opis incydentu", styl="Heading1"))
    b += [akapit(f"{i + 1}. {o}", po=60) for i, o in enumerate(obs)]
    return "".join(b)


# --- części pakietu OOXML ------------------------------------------------------------------------

def _stylowy(id_, nazwa, rpr="", ppr="", nast="Normal", outline=None):
    out = f'<w:outlineLvl w:val="{outline}"/>' if outline is not None else ""
    return (f'<w:style w:type="paragraph" w:styleId="{id_}"><w:name w:val="{nazwa}"/><w:basedOn w:val="Normal"/>'
            f'<w:next w:val="{nast}"/><w:qFormat/><w:pPr>{ppr}{out}</w:pPr><w:rPr>{rpr}</w:rPr></w:style>')


STYLES = (XML + f'<w:styles {NS}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" '
          'w:eastAsia="Arial" w:cs="Arial"/><w:sz w:val="21"/><w:szCs w:val="21"/><w:lang w:val="pl-PL" w:eastAsia="pl-PL" '
          'w:bidi="ar-SA"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" '
          'w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>'
          '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>'
          + _stylowy("Title", "Title", f'<w:b/><w:bCs/><w:color w:val="{GRANAT}"/><w:sz w:val="52"/><w:szCs w:val="52"/>',
                     '<w:spacing w:before="1200" w:after="120"/>')
          + _stylowy("Subtitle", "Subtitle", f'<w:color w:val="{SZARY}"/><w:sz w:val="28"/><w:szCs w:val="28"/>',
                     '<w:spacing w:after="480"/>')
          + _stylowy("Heading1", "heading 1", f'<w:b/><w:bCs/><w:color w:val="{GRANAT}"/><w:sz w:val="30"/><w:szCs w:val="30"/>',
                     f'<w:keepNext/><w:pBdr><w:bottom w:val="single" w:sz="6" w:space="2" w:color="{GRANAT}"/></w:pBdr>'
                     '<w:spacing w:before="360" w:after="120"/>', outline=0)
          + _stylowy("Heading2", "heading 2", f'<w:b/><w:bCs/><w:color w:val="{NIEBIESKI}"/><w:sz w:val="24"/><w:szCs w:val="24"/>',
                     '<w:keepNext/><w:spacing w:before="240" w:after="80"/>', outline=1)
          + _stylowy("Heading3", "heading 3", f'<w:b/><w:bCs/><w:color w:val="{NIEBIESKI}"/><w:sz w:val="22"/><w:szCs w:val="22"/>',
                     '<w:keepNext/><w:spacing w:before="240" w:after="60"/>', outline=2)
          + _stylowy("Header", "header", f'<w:color w:val="{SZARY}"/><w:sz w:val="16"/><w:szCs w:val="16"/>', '<w:spacing w:after="0"/>')
          + _stylowy("Footer", "footer", f'<w:color w:val="{SZARY}"/><w:sz w:val="16"/><w:szCs w:val="16"/>', '<w:spacing w:after="0"/>')
          + "</w:styles>")

NUMBERING = (XML + f'<w:numbering {NS}><w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>'
             '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/>'
             '<w:pPr><w:ind w:left="500" w:hanging="260"/></w:pPr><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/></w:rPr>'
             '</w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>')

SETTINGS = (XML + f'<w:settings {NS}><w:compat><w:compatSetting w:name="compatibilityMode" '
            'w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat></w:settings>')

CONTENT_TYPES = (XML + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                 '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                 '<Default Extension="xml" ContentType="application/xml"/>'
                 + "".join(f'<Override PartName="/{p}" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.{t}+xml"/>'
                           for p, t in [("word/document.xml", "document.main"), ("word/styles.xml", "styles"),
                                        ("word/numbering.xml", "numbering"), ("word/settings.xml", "settings"),
                                        ("word/header1.xml", "header"), ("word/footer1.xml", "footer")])
                 + '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
                 '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
                 '</Types>')

_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
RELS = (XML + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{_REL}officeDocument" Target="word/document.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
        f'<Relationship Id="rId3" Type="{_REL}extended-properties" Target="docProps/app.xml"/></Relationships>')
DOC_RELS = (XML + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(f'<Relationship Id="{i}" Type="{_REL}{t}" Target="{c}"/>' for i, t, c in
                      [("rId1", "styles", "styles.xml"), ("rId2", "numbering", "numbering.xml"), ("rId3", "settings", "settings.xml"),
                       ("rId4", "header", "header1.xml"), ("rId5", "footer", "footer1.xml")]) + "</Relationships>")


def _pole(instr):
    return f'<w:fldSimple w:instr=" {instr} "><w:r><w:t>1</w:t></w:r></w:fldSimple>'


def docx_do_pdf(docx, timeout=180):
    """Konwertuje DOCX na PDF przez LibreOffice (soffice); PDF trafia obok pliku DOCX.

    Zwraca ścieżkę do PDF albo None, gdy brak soffice, konwersja się nie powiodła lub wynik nie wygląda na PDF
    (wtedy ewentualny niepełny plik jest usuwany). Używa tymczasowego profilu, więc nie koliduje z otwartym LibreOffice."""
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice:
        return None
    docx = Path(docx)
    pdf = docx.with_suffix(".pdf")
    with tempfile.TemporaryDirectory() as profil:
        try:
            p = subprocess.run([soffice, f"-env:UserInstallation=file://{profil}", "--headless", "--convert-to", "pdf",
                                "--outdir", str(docx.parent), str(docx)], capture_output=True, text=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            p = None
    if p is not None and p.returncode == 0 and pdf.exists() and pdf.read_bytes()[:5] == b"%PDF-":
        return pdf
    pdf.unlink(missing_ok=True)
    return None


def buduj(baza, w):
    """Zwraca zawartość pliku DOCX (bytes). Wymaga w['klient'], w['data'], w['wersja']."""
    sect = (f'<w:sectPr><w:headerReference w:type="default" r:id="rId4"/><w:footerReference w:type="default" r:id="rId5"/>'
            f'<w:pgSz w:w="{A4_W}" w:h="{A4_H}"/><w:pgMar w:top="1418" w:right="{MARGIN}" w:bottom="1304" w:left="{MARGIN}" '
            'w:header="567" w:footer="567" w:gutter="0"/></w:sectPr>')
    dokument = XML + f'<w:document {NS}><w:body>{tresc_dokumentu(baza, w)}{sect}</w:body></w:document>'
    naglowek = XML + (f'<w:hdr {NS}><w:p><w:pPr><w:pStyle w:val="Header"/><w:jc w:val="right"/></w:pPr>'
                      + run("POUFNE", b=True) + "</w:p></w:hdr>")
    stopka = XML + (f'<w:ftr {NS}><w:p><w:pPr><w:pStyle w:val="Footer"/><w:tabs><w:tab w:val="right" w:pos="{TEKST_W}"/></w:tabs></w:pPr>'
                    + run(f"{w['klient']} · {w['data']} · v{w['wersja']}") + "<w:r><w:tab/></w:r>" + run("Strona ")
                    + _pole("PAGE") + run(" z ") + _pole("NUMPAGES") + "</w:p></w:ftr>")
    teraz = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core = (XML + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<dc:title>{escape("Raport z analizy incydentu: " + w["klient"])}</dc:title><dc:creator>mitre-incydent-raport</dc:creator>'
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{teraz}</dcterms:created>'
            f'<dcterms:modified xsi:type="dcterms:W3CDTF">{teraz}</dcterms:modified></cp:coreProperties>')
    app = XML + ('<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                 '<Application>mitre-incydent-raport</Application></Properties>')
    import io
    bufor = io.BytesIO()
    with zipfile.ZipFile(bufor, "w", zipfile.ZIP_DEFLATED) as z:  # writestr nie tworzy wpisów katalogów
        for nazwa, tresc in [("[Content_Types].xml", CONTENT_TYPES), ("_rels/.rels", RELS), ("word/document.xml", dokument),
                             ("word/_rels/document.xml.rels", DOC_RELS), ("word/styles.xml", STYLES),
                             ("word/numbering.xml", NUMBERING), ("word/settings.xml", SETTINGS), ("word/header1.xml", naglowek),
                             ("word/footer1.xml", stopka), ("docProps/core.xml", core), ("docProps/app.xml", app)]:
            z.writestr(nazwa, tresc)
    return bufor.getvalue()
