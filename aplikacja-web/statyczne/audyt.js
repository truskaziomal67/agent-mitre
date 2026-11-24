"use strict";
/* Widok „Audyt”: opis (tekst lub plik), opcje, uruchomienie, przebieg na żywo (kolejka, anulowanie, powrót po odświeżeniu) i historia audytów. */
const MIN_ZNAKOW = 20, MAKS_ZNAKOW = 20000;
let technikiSiem = [];   // techniki wskazane przez SIEM dla opisu utworzonego z alertów (ustawia siem.js); trafiają do agenta jako podpowiedź
let nazwaPliku = null, wTrakcie = false, zegar = null, biezacyAudyt = null, zrodloSSE = null, historia = [];

const ETYKIETY_STANOW = {
  "w kolejce": ["W kolejce", "praca"], "działa": ["W trakcie", "praca"], "gotowe": ["Gotowe", "ok"], "bez-pdf": ["Bez PDF", "blad"],
  "błąd": ["Błąd", "blad"], "anulowany": ["Anulowany", ""], "limit-kosztu": ["Limit kosztu", "blad"], "limit-tur": ["Limit kroków", "blad"],
  "przerwany": ["Przerwany", "blad"],
};
const stanAktywny = (s) => s === "w kolejce" || s === "działa";

/* ---------- etapy audytu (wywnioskowane z kroków agenta; służą orientacji, nie są ścisłym protokołem) ---------- */
const ETAPY = ["Zgłoszenie", "Analiza incydentu", "Mapowanie na bazy", "Kontrole ISO 27001", "Raport PDF"];
let etap = 0, etapBlad = false, etapGotowe = false;
function etapKroku(wejscie) {
  const w = String(wejscie || "").toLowerCase();
  if (/\.pdf|audtyt\/|audyt_pdf|walidator|mktemp --suffix=\.md/.test(w)) return 4;   // zapis i sprawdzenie raportu
  if (/<<\s*'?eof/.test(w)) return 1;            // zapis opisu incydentu do pliku: jego treść nie może wpływać na etap
  if (/iso27001|\ba\\?\.\(?\d/.test(w)) return 3;       // lista kontroli A.5.1 …, także jako wyrażenie regularne w grep
  if (/baza_wiedzy|mitre_szukaj|\bt\d{4}|capec|cwe|d3fend/.test(w)) return 2;
  return 1;
}
function rysujEtapy() {
  const ol = $("etapy");
  ol.textContent = "";
  ETAPY.forEach((nazwa, i) => {
    const gotowy = etapGotowe || i < etap, biezacy = !etapGotowe && i === etap;
    const li = tworz("li", gotowy ? "gotowy" : biezacy ? (etapBlad ? "biezacy blad" : "biezacy") : "");
    li.append(tworz("span", "etap-znacznik", gotowy ? "✓" : etapBlad && biezacy ? "!" : String(i + 1)), tworz("span", "etap-nazwa", nazwa));
    if (biezacy) li.setAttribute("aria-current", "step");
    ol.append(li);
  });
}
function ustawEtap(n, blad) {
  if (n > etap) etap = n;
  if (blad !== undefined) etapBlad = blad;
  rysujEtapy();
}
function zerujEtapy() { etap = 0; etapBlad = false; etapGotowe = false; rysujEtapy(); }

/* ---------- zakładki i pole opisu ---------- */
const ZAKLADKI_OPISU = ["tekst", "plik", "siem"];
function pokazZakladke(nazwa) {
  for (const z of ZAKLADKI_OPISU) {
    $("z-" + z).setAttribute("aria-selected", String(z === nazwa));
    $("p-" + z).classList.toggle("ukryte", z !== nazwa);
  }
  if (nazwa === "siem" && typeof wejdzWSiem === "function") wejdzWSiem();
}
for (const z of ZAKLADKI_OPISU) $("z-" + z).addEventListener("click", () => pokazZakladke(z));

function odswiezLicznik() {
  const n = $("opis").value.trim().length;
  $("licznik").textContent = $("opis").value.length + " / " + MAKS_ZNAKOW;
  const za_krotki = n > 0 && n < MIN_ZNAKOW;
  $("wskazowka").textContent = za_krotki ? `Jeszcze ${MIN_ZNAKOW - n} znaków do minimum.` : "Minimum 20 znaków. Przed wysłaniem możesz poprawić tekst.";
  $("wskazowka").classList.toggle("zle", za_krotki);
}
$("opis").addEventListener("input", odswiezLicznik);

/* ---------- wczytywanie pliku ---------- */
function infoPliku(tekst, blad) {
  const el = $("plik-info");
  el.textContent = tekst;
  el.classList.remove("ukryte");
  el.classList.toggle("blad", !!blad);
}
async function wczytajPlik(plik) {
  if (!plik) return;
  infoPliku("Wczytywanie: " + plik.name + "…");
  try {
    const r = await api("/api/plik", { method: "POST", headers: { "X-Nazwa-Pliku": encodeURIComponent(plik.name) }, body: plik });
    if (!r.ok) { infoPliku(await komunikatBledu(r), true); nazwaPliku = null; return; }
    const d = await r.json();
    $("opis").value = d.tekst;
    if (typeof zerujSiem === "function") zerujSiem();   // opis z pliku nie pochodzi z alertów SIEM
    nazwaPliku = d.nazwa;
    odswiezLicznik();
rysujEtapy();
    infoPliku(`Wczytano „${d.nazwa}” (${d.znakow} znaków). Sprawdź tekst poniżej i uruchom audyt.`);
    pokazZakladke("tekst");
    $("opis").focus();
  } catch (e) {
    if (e.message !== "Sesja wygasła") infoPliku("Nie udało się wysłać pliku.", true);
  }
}
$("plik").addEventListener("change", (e) => { wczytajPlik(e.target.files[0]); e.target.value = ""; });
const strefa = $("strefa");
["dragenter", "dragover"].forEach((z) => strefa.addEventListener(z, (e) => { e.preventDefault(); strefa.classList.add("nad"); }));
["dragleave", "drop"].forEach((z) => strefa.addEventListener(z, (e) => { e.preventDefault(); strefa.classList.remove("nad"); }));
strefa.addEventListener("drop", (e) => wczytajPlik(e.dataTransfer.files[0]));

/* ---------- przebieg audytu ---------- */
function ustawStan(tekst, rodzaj) {
  $("stan").textContent = tekst;
  $("plakietka").className = "plakietka " + (rodzaj || "");
}
function dopiszKrok(klasa, tekst) {
  const d = tworz("div", klasa, tekst);
  $("dziennik").append(d);
  $("dziennik").scrollTop = $("dziennik").scrollHeight;
}
function pokazWynik(tekst, blad) {
  const w = $("wynik");
  w.className = "wynik" + (blad ? " blad" : "");
  w.innerHTML = "<h3>" + (blad ? "Audyt zakończony błędem" : "Podsumowanie od agenta") + "</h3>" + markdown(tekst);
}
function pokazPodobne(lista) {
  const el = $("podobne");
  el.classList.remove("ukryte");
  el.textContent = lista.length
    ? "Podobne przypadki z biblioteki użyte jako podpowiedź: " + lista.map((t) => `#${t.id} „${t.tytul}” (${t.podobienstwo})`).join("; ")
    : "W bibliotece nie ma podobnych przypadków, więc agent pracuje bez podpowiedzi.";
}
function zatrzymajZegar() { clearInterval(zegar); zegar = null; }
function uruchomZegar(odSekundy) {
  zatrzymajZegar();
  const start = Date.now() - (odSekundy || 0) * 1000;
  zegar = setInterval(() => { $("czas").textContent = czasLudzki(Math.round((Date.now() - start) / 1000)); }, 1000);
}
function zakonczPrace() {
  zatrzymajZegar();
  wTrakcie = false;
  biezacyAudyt = null;
  $("start").disabled = false;
  $("anuluj").classList.add("ukryte");
  $("start-info").textContent = "Zwykle 2–4 minuty.";
}
function koniecAudytu(z) {
  zakonczPrace();
  if (z.stan === "gotowe") { etapGotowe = true; rysujEtapy(); }
  else if (z.stan !== "anulowany") ustawEtap(etap, true);
  else rysujEtapy();
  const [etykieta, rodzaj] = ETYKIETY_STANOW[z.stan] || [z.stan, "blad"];
  if (z.stan === "gotowe") ustawStan("Gotowe: " + z.pliki.join(", "), "ok");
  else if (z.stan === "bez-pdf") ustawStan("Agent zakończył pracę, ale nie zapisał PDF. Przeczytaj podsumowanie poniżej.", "blad");
  else if (z.stan === "anulowany") ustawStan("Audyt został anulowany.", "");
  else ustawStan(etykieta, rodzaj);
  odswiezHistorie(z.pliki);
}
function podlaczDoAudytu(id, odSekundy) {
  if (zrodloSSE) zrodloSSE.close();
  biezacyAudyt = id; wTrakcie = true;
  $("start").disabled = true;
  $("anuluj").classList.remove("ukryte");
  $("postep").classList.remove("ukryte");
  $("dziennik").textContent = ""; $("wynik").className = "wynik ukryte"; $("podobne").classList.add("ukryte");
  zerujEtapy();
  uruchomZegar(odSekundy);
  ustawStan("Łączenie z audytem…", "praca");
  const es = zrodloSSE = new EventSource("/api/audyt/" + id + "/zdarzenia");
  let zakonczony = false;
  es.onmessage = (e) => {
    const z = JSON.parse(e.data);
    if (z.typ === "podobne") pokazPodobne(z.przypadki);
    else if (z.typ === "kolejka") ustawStan(`W kolejce: pozycja ${z.pozycja}. Agent pracuje nad innym audytem.`, "praca");
    else if (z.typ === "narzedzie") { dopiszKrok("", `[${z.t}s] ${z.nazwa}: ${z.wejscie}`); ustawStan("Agent pracuje: " + z.nazwa, "praca"); ustawEtap(etapKroku(z.wejscie)); }
    else if (z.typ === "tekst") dopiszKrok("znacznik", z.tekst);
    else if (z.typ === "wynik") { pokazWynik(z.tekst, z.blad); dopiszKrok(z.blad ? "blad" : "znacznik", `Koniec pracy agenta (tury: ${z.tury}).`); }
    else if (z.typ === "blad") { dopiszKrok("blad", z.tekst); pokazWynik(z.tekst, true); }
    else if (z.typ === "koniec") { zakonczony = true; es.close(); koniecAudytu(z); }
  };
  es.onerror = async () => {
    es.close();
    if (zakonczony) return;
    // połączenie mogło się zerwać chwilowo: jeśli audyt nadal trwa, podłączamy się ponownie (odtworzenie od początku)
    try {
      const r = await api("/api/audyty/aktywne");
      const aktywne = r.ok ? await r.json() : [];
      if (aktywne.some((a) => a.id === id)) { setTimeout(() => podlaczDoAudytu(id, odSekundy), 1500); return; }
    } catch { /* sesja wygasła lub brak sieci */ }
    zakonczPrace();
    ustawStan("Utracono połączenie. Stan audytu sprawdzisz na liście „Moje audyty”.", "blad");
    odswiezHistorie();
  };
}
async function wznowTrwajacy() {
  try {
    const r = await api("/api/audyty/aktywne");
    const aktywne = r.ok ? await r.json() : [];
    if (aktywne.length && !wTrakcie) podlaczDoAudytu(aktywne[0].id, 0);
  } catch { /* brak sesji: przekierowanie obsłużył api() */ }
}

$("start").addEventListener("click", async () => {
  if (wTrakcie) return;
  const tekst = $("opis").value.trim();
  if (tekst.length < MIN_ZNAKOW) { pokazZakladke("tekst"); $("opis").focus(); odswiezLicznik(); $("wskazowka").textContent = "Opis jest za krótki (min. 20 znaków)."; $("wskazowka").classList.add("zle"); return; }
  $("start").disabled = true; $("start-info").textContent = "Wysyłanie…";
  $("postep").classList.remove("ukryte");
  ustawStan("Zgłaszanie audytu…", "praca"); $("czas").textContent = ""; zerujEtapy();
  $("postep").scrollIntoView({ behavior: ruch(), block: "start" });
  let r;
  try {
    r = await api("/api/audyt", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ opis: tekst, zgoda_ai: $("ai").checked, niepotwierdzone: $("niepotw").checked, plik: nazwaPliku, uzyj_biblioteki: $("uzyj-bib").checked, techniki_siem: technikiSiem }) });
  } catch { $("start").disabled = false; ustawStan("Nie udało się połączyć z serwerem.", "blad"); return; }
  if (!r.ok) { ustawStan(await komunikatBledu(r), "blad"); $("start").disabled = false; $("start-info").textContent = "Zwykle 2–4 minuty."; return; }
  const { id } = await r.json();
  $("start-info").textContent = "Audyt trwa…";
  podlaczDoAudytu(id, 0);
  odswiezHistorie();
});
$("anuluj").addEventListener("click", async () => {
  if (!biezacyAudyt) return;
  $("anuluj").disabled = true;
  try {
    const r = await api(`/api/audyt/${biezacyAudyt}/anuluj`, { method: "POST" });
    if (!r.ok) ustawStan(await komunikatBledu(r), "blad");
    else ustawStan("Anulowanie…", "praca");
  } finally { $("anuluj").disabled = false; }
});

/* ---------- historia audytów ---------- */
let noweNazwy = new Set();
function etykietaStanu(s) {
  const [tekst, rodzaj] = ETYKIETY_STANOW[s] || [s, ""];
  const p = tworz("span", "plakietka maly " + rodzaj);
  p.append(tworz("span", "kropka"), document.createTextNode(tekst));
  return p;
}
function pozycjaHistorii(a) {
  const li = tworz("li");
  const tytul = tworz("strong", "tytul-audytu", a.skrot || a.plik_zrodlowy || ("Audyt z " + a.utworzono));
  const meta = tworz("div", "meta-audytu");
  meta.append(tworz("small", "", a.utworzono), etykietaStanu(a.stan));
  if (a.czas_s != null) meta.append(tworz("small", "", czasLudzki(a.czas_s)));
  li.append(tytul, meta);
  const akcje = tworz("div", "akcje-audytu");
  for (const p of a.pliki) {
    const u = "/api/audyty/" + encodeURIComponent(p.nazwa);
    if (noweNazwy.has(p.nazwa)) tytul.append(tworz("span", "nowy", "nowy"));
    akcje.append(odnosnik("PDF", u, null, "pdf"), przycisk("Podgląd", null, () => otworzPodglad(p.nazwa), "podglad"));
    if (p.docx) akcje.append(odnosnik("Word", u + "?format=docx", null, "word"));
  }
  if (a.pliki.length) akcje.append(przycisk("Do biblioteki", null, () => doBiblioteki(a.id), "biblioteka"));
  if (stanAktywny(a.stan)) akcje.append(przycisk("Pokaż przebieg", null, () => podlaczDoAudytu(a.id, 0), "przebieg"));
  akcje.append(przycisk("Szczegóły", null, () => otworzSzczegoly(a.id), "szczegoly"));
  li.append(akcje);
  return li;
}
function rysujListe() {
  const q = $("szukaj").value.trim().toLowerCase(), lista = $("lista");
  lista.textContent = "";
  const widoczne = historia.filter((a) => (a.skrot + " " + a.pliki.map((p) => p.nazwa).join(" ") + " " + a.stan).toLowerCase().includes(q));
  if (!widoczne.length) {
    const li = tworz("li", "pusty");
    li.append(historia.length
      ? pustyStan("szukaj", "Brak pasujących audytów", "Zmień frazę wyszukiwania.")
      : pustyStan("tarcza", "Nie masz jeszcze audytów", "Wklej opis incydentu, a agent przygotuje raport zgodny z ISO 27001.", "Zacznij od wklejenia opisu",
          () => { pokazZakladke("tekst"); $("opis").scrollIntoView({ behavior: ruch(), block: "center" }); $("opis").focus(); }));
    lista.append(li); return;
  }
  for (const a of widoczne) lista.append(pozycjaHistorii(a));
}
async function odswiezHistorie(nowePliki) {
  if (nowePliki) nowePliki.forEach((n) => noweNazwy.add(n));
  try { const r = await api("/api/audyty"); historia = r.ok ? await r.json() : []; } catch { historia = []; }
  rysujListe();
}
$("szukaj").addEventListener("input", rysujListe);

/* ---------- podgląd PDF i szczegóły audytu (okna dialogowe) ---------- */
function otworzPodglad(nazwa) {
  $("podglad-tytul").textContent = nazwa;
  $("podglad-ramka").src = "/api/audyty/" + encodeURIComponent(nazwa) + "?format=podglad";
  $("podglad-okno").showModal();
}
$("podglad-zamknij").addEventListener("click", () => $("podglad-okno").close());
$("podglad-okno").addEventListener("close", () => { $("podglad-ramka").removeAttribute("src"); });

async function otworzSzczegoly(id) {
  const r = await api("/api/audyt/" + id);
  if (!r.ok) { alert(await komunikatBledu(r)); return; }
  const a = await r.json();
  $("szczegoly-tytul").textContent = "Audyt z " + a.utworzono;
  const tresc = $("szczegoly-tresc");
  tresc.textContent = "";
  const meta = tworz("div", "meta-audytu");
  meta.append(etykietaStanu(a.stan));
  if (a.czas_s != null) meta.append(tworz("small", "", czasLudzki(a.czas_s)));
  if (a.tury != null) meta.append(tworz("small", "", a.tury + " tur"));
  if (a.opcje && a.opcje.model) meta.append(tworz("small", "", "model: " + a.opcje.model));
  tresc.append(meta);
  if (a.blad) tresc.append(tworz("p", "blad-tekst", a.blad));
  if (a.wynik) { const w = tworz("div", "wynik"); w.innerHTML = "<h3>Podsumowanie od agenta</h3>" + markdown(a.wynik); tresc.append(w); }
  if (a.opis) {
    const d = tworz("details"), s = tworz("summary", "", "Opis incydentu użyty w audycie");
    d.append(s, tworz("div", "opis-przypadku", a.opis));
    tresc.append(d);
  }
  const kroki = (a.zdarzenia || []).filter((z) => z.typ === "narzedzie");
  if (kroki.length) {
    const d = tworz("details"), s = tworz("summary", "", `Kroki agenta (${kroki.length})`), p = tworz("div", "opis-przypadku");
    p.textContent = kroki.map((z) => `[${z.t}s] ${z.nazwa}: ${z.wejscie}`).join("\n");
    d.append(s, p); tresc.append(d);
  }
  const akcje = tworz("div", "akcje-audytu");
  if (a.opis) akcje.append(przycisk("Użyj opisu ponownie", "przycisk maly", () => {
    $("szczegoly-okno").close(); pokazWidok("audyt"); $("opis").value = a.opis; if (typeof zerujSiem === "function") zerujSiem(); nazwaPliku = a.plik_zrodlowy; odswiezLicznik(); pokazZakladke("tekst"); $("opis").focus();
  }));
  tresc.append(akcje);
  $("szczegoly-okno").showModal();
}
$("szczegoly-zamknij").addEventListener("click", () => $("szczegoly-okno").close());

odswiezLicznik();
rysujEtapy();
