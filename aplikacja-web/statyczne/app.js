"use strict";
const $ = (id) => document.getElementById(id);
const MIN_ZNAKOW = 20, MAKS_ZNAKOW = 20000;
let nazwaPliku = null;
let wTrakcie = false;

/* ---------- pomocnicze ---------- */
async function api(url, opcje) {
  const r = await fetch(url, opcje);
  if (r.status === 401) { location.href = "/logowanie"; throw new Error("Sesja wygasła"); }
  return r;
}
async function komunikatBledu(r) {
  const e = await r.json().catch(() => ({}));
  if (typeof e.detail === "string") return e.detail;
  if (Array.isArray(e.detail) && e.detail.length) return "Nieprawidłowe dane: " + (e.detail[0].msg || "sprawdź formularz");
  return "Błąd " + r.status;
}
function tworz(tag, klasa, tekst) {
  const el = document.createElement(tag);
  if (klasa) el.className = klasa;
  if (tekst !== undefined) el.textContent = tekst;
  return el;
}

/* ---------- prosty, bezpieczny render Markdown (najpierw escapowanie, potem znaczniki) ---------- */
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const wiersz = (s) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
function komorki(l) { return l.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim()); }
function markdown(tekst) {
  const linie = tekst.replace(/\r/g, "").split("\n"), wyj = [];
  let i = 0;
  while (i < linie.length) {
    const l = linie[i];
    if (/^\s*\|/.test(l)) {
      const blok = [];
      while (i < linie.length && /^\s*\|/.test(linie[i])) blok.push(linie[i++]);
      const wiersze = blok.filter((b) => !/^\s*\|?\s*:?-{2,}/.test(b)).map(komorki);
      if (wiersze.length) {
        const [naglowek, ...reszta] = wiersze;
        wyj.push('<div class="tabela-obudowa"><table><thead><tr>' + naglowek.map((c) => `<th>${wiersz(c)}</th>`).join("") +
          "</tr></thead><tbody>" + reszta.map((r) => "<tr>" + r.map((c) => `<td>${wiersz(c)}</td>`).join("") + "</tr>").join("") + "</tbody></table></div>");
      }
    } else if (/^\s*([-*•]|\d+\.)\s+/.test(l)) {
      const el = [];
      while (i < linie.length && /^\s*([-*•]|\d+\.)\s+/.test(linie[i])) el.push(linie[i++].replace(/^\s*([-*•]|\d+\.)\s+/, ""));
      wyj.push("<ul>" + el.map((e) => `<li>${wiersz(e)}</li>`).join("") + "</ul>");
    } else if (!l.trim()) {
      i++;
    } else {
      const akapit = [];
      while (i < linie.length && linie[i].trim() && !/^\s*\|/.test(linie[i]) && !/^\s*([-*•]|\d+\.)\s+/.test(linie[i])) akapit.push(linie[i++]);
      wyj.push(`<p>${akapit.map(wiersz).join("<br>")}</p>`);
    }
  }
  return wyj.join("");
}

/* ---------- zakładki ---------- */
function pokazZakladke(nazwa) {
  const tekst = nazwa === "tekst";
  $("z-tekst").setAttribute("aria-selected", String(tekst));
  $("z-plik").setAttribute("aria-selected", String(!tekst));
  $("p-tekst").classList.toggle("ukryte", !tekst);
  $("p-plik").classList.toggle("ukryte", tekst);
}
$("z-tekst").addEventListener("click", () => pokazZakladke("tekst"));
$("z-plik").addEventListener("click", () => pokazZakladke("plik"));

/* ---------- pole opisu ---------- */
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
    nazwaPliku = d.nazwa;
    odswiezLicznik();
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

/* ---------- lista audytów ---------- */
let wszystkie = [], noweNazwy = new Set();
function rysujListe() {
  const q = $("szukaj").value.trim().toLowerCase(), lista = $("lista");
  lista.textContent = "";
  const widoczne = wszystkie.filter((p) => p.nazwa.toLowerCase().includes(q));
  if (!widoczne.length) { const li = tworz("li"); li.append(tworz("span", "pusto", wszystkie.length ? "Brak pasujących audytów." : "Brak audytów.")); lista.append(li); return; }
  for (const p of widoczne) {
    const li = tworz("li"), a = tworz("a", "", p.nazwa);
    a.href = "/api/audyty/" + encodeURIComponent(p.nazwa);
    if (noweNazwy.has(p.nazwa)) a.append(tworz("span", "nowy", "nowy"));
    li.append(a, tworz("small", "", p.data + " · " + Math.max(1, Math.round(p.rozmiar / 1024)) + " KB"));
    lista.append(li);
  }
}
async function odswiezListe() {
  try {
    const r = await api("/api/audyty");
    wszystkie = r.ok ? await r.json() : [];
  } catch { wszystkie = []; }
  rysujListe();
}
$("szukaj").addEventListener("input", rysujListe);

/* ---------- przebieg audytu ---------- */
let zegar = null;
function ustawStan(tekst, rodzaj) {
  $("stan").textContent = tekst;
  const p = $("plakietka");
  p.className = "plakietka " + (rodzaj || "");
}
function dopiszKrok(klasa, tekst) {
  const d = tworz("div", klasa);
  d.textContent = tekst;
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
function zakoncz() {
  clearInterval(zegar);
  wTrakcie = false;
  $("start").disabled = false;
  $("start-info").textContent = "Zwykle 2–4 minuty.";
}

$("start").addEventListener("click", async () => {
  if (wTrakcie) return;
  const tekst = $("opis").value.trim();
  if (tekst.length < MIN_ZNAKOW) { pokazZakladke("tekst"); $("opis").focus(); odswiezLicznik(); $("wskazowka").textContent = "Opis jest za krótki (min. 20 znaków)."; $("wskazowka").classList.add("zle"); return; }
  wTrakcie = true; $("start").disabled = true; $("start-info").textContent = "Audyt trwa…";
  $("postep").classList.remove("ukryte"); $("wynik").className = "wynik ukryte"; $("podobne").classList.add("ukryte"); $("dziennik").textContent = "";
  ustawStan("Uruchamianie agenta…", "praca"); $("czas").textContent = "";
  $("postep").scrollIntoView({ behavior: ruch(), block: "start" });
  let r;
  try {
    r = await api("/api/audyt", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ opis: tekst, zgoda_ai: $("ai").checked, niepotwierdzone: $("niepotw").checked, plik: nazwaPliku, uzyj_biblioteki: $("uzyj-bib").checked }) });
  } catch { zakoncz(); ustawStan("Nie udało się połączyć z serwerem.", "blad"); return; }
  if (!r.ok) { ustawStan(await komunikatBledu(r), "blad"); zakoncz(); return; }
  const { id } = await r.json();
  const start = Date.now();
  zegar = setInterval(() => { const s = Math.round((Date.now() - start) / 1000); $("czas").textContent = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); }, 1000);
  ustawStan("Agent pracuje…", "praca");
  const es = new EventSource("/api/audyt/" + id + "/zdarzenia");
  es.onmessage = (e) => {
    const z = JSON.parse(e.data);
    if (z.typ === "podobne") pokazPodobne(z.przypadki);
    else if (z.typ === "narzedzie") { dopiszKrok("", `[${z.t}s] ${z.nazwa}: ${z.wejscie}`); ustawStan("Agent pracuje: " + z.nazwa, "praca"); }
    else if (z.typ === "tekst") dopiszKrok("znacznik", z.tekst);
    else if (z.typ === "wynik") { pokazWynik(z.tekst, z.blad); dopiszKrok(z.blad ? "blad" : "znacznik", `Koniec pracy agenta (tury: ${z.tury}, koszt ok. $${(z.koszt ?? 0).toFixed(2)}).`); }
    else if (z.typ === "blad") { dopiszKrok("blad", z.tekst); pokazWynik(z.tekst, true); }
    else if (z.typ === "koniec") {
      es.close(); zakoncz();
      z.pliki.forEach((n) => noweNazwy.add(n));
      if (z.stan === "gotowe") ustawStan("Gotowe: " + z.pliki.join(", "), "ok");
      else if (z.stan === "bez-pdf") ustawStan("Agent zakończył pracę, ale nie zapisał PDF. Przeczytaj podsumowanie poniżej.", "blad");
      else ustawStan("Zakończono z błędem", "blad");
      odswiezListe();
    }
  };
  es.onerror = () => { es.close(); zakoncz(); ustawStan("Utracono połączenie; sprawdź listę audytów.", "blad"); odswiezListe(); };
});

/* ---------- sesja ---------- */
$("wyloguj").addEventListener("click", async () => {
  await fetch("/api/wylogowanie", { method: "POST" }).catch(() => {});
  location.href = "/logowanie";
});
api("/api/ja").then((r) => r.json()).then((d) => { $("login").textContent = d.login; $("konto-claude").textContent = d.claude ? "Claude: " + d.claude : "Claude: brak logowania"; }).catch(() => {});
odswiezLicznik();
odswiezListe();


/* ---------- biblioteka przypadków ---------- */
let przypadkiWszystkie = [];
function chipyTechnik(techniki) {
  const w = tworz("div", "chipy");
  for (const t of techniki) { const c = tworz("span", "chip", t.id); c.title = t.nazwa || ""; w.append(c); }
  return w;
}
function rysujPrzypadki() {
  const q = $("b-szukaj").value.trim().toLowerCase(), lista = $("b-lista");
  lista.textContent = "";
  const widoczne = przypadkiWszystkie.filter((p) =>
    (p.tytul + " " + p.autor + " " + p.techniki.map((t) => t.id + " " + t.nazwa).join(" ")).toLowerCase().includes(q));
  if (!widoczne.length) {
    const li = tworz("li"); li.append(tworz("span", "pusto", przypadkiWszystkie.length ? "Brak pasujących przypadków." : "Biblioteka jest jeszcze pusta."));
    lista.append(li); return;
  }
  for (const p of widoczne) {
    const li = tworz("li");
    li.append(tworz("strong", "", `#${p.id} ${p.tytul}`), tworz("small", "", `${p.autor} · ${p.data}`), chipyTechnik(p.techniki));
    const det = tworz("details"), sum = tworz("summary", "", "Pokaż opis"), tresc = tworz("div", "opis-przypadku", "");
    det.append(sum, tresc);
    det.addEventListener("toggle", async () => {
      if (!det.open || tresc.dataset.wczytany) return;
      tresc.textContent = "Ładowanie…";
      const r = await api("/api/przypadki/" + p.id);
      tresc.textContent = r.ok ? (await r.json()).opis : "Nie udało się wczytać opisu.";
      tresc.dataset.wczytany = r.ok ? "1" : "";
    });
    li.append(det);
    if (p.pdf) { const a = tworz("a", "", "Pobierz PDF audytu"); a.href = `/api/przypadki/${p.id}/pdf`; li.append(a); }
    lista.append(li);
  }
}
async function odswiezBiblioteke() {
  try { const r = await api("/api/przypadki"); przypadkiWszystkie = r.ok ? await r.json() : []; } catch { przypadkiWszystkie = []; }
  rysujPrzypadki();
}
$("b-szukaj").addEventListener("input", rysujPrzypadki);

function licznikBiblioteki() {
  const n = $("b-opis").value.trim().length;
  $("b-licznik").textContent = $("b-opis").value.length + " / " + MAKS_ZNAKOW;
  const za_krotki = n > 0 && n < 100;
  $("b-opis-info").textContent = za_krotki ? `Jeszcze ${100 - n} znaków do minimum.` : "Minimum 100 znaków.";
  $("b-opis-info").classList.toggle("zle", za_krotki);
}
$("b-opis").addEventListener("input", licznikBiblioteki);

$("b-plik").addEventListener("change", async (e) => {
  const plik = e.target.files[0]; e.target.value = "";
  if (!plik) return;
  $("b-opis-info").textContent = "Wczytywanie: " + plik.name + "…";
  try {
    const r = await api("/api/plik", { method: "POST", headers: { "X-Nazwa-Pliku": encodeURIComponent(plik.name) }, body: plik });
    if (!r.ok) { $("b-opis-info").textContent = await komunikatBledu(r); $("b-opis-info").classList.add("zle"); return; }
    const d = await r.json();
    $("b-opis").value = d.tekst; licznikBiblioteki();
    $("b-opis-info").textContent = `Wczytano „${d.nazwa}” (${d.znakow} znaków). Sprawdź tekst, czy jest zanonimizowany.`;
  } catch (err) { if (err.message !== "Sesja wygasła") $("b-opis-info").textContent = "Nie udało się wysłać pliku."; }
});

function listaTechnik() { return $("b-techniki").value.split(/[\s,;]+/).filter(Boolean); }
async function sprawdzTechniki() {
  const info = $("b-techniki-info"); info.textContent = ""; info.classList.remove("zle");
  const ids = listaTechnik();
  if (!ids.length) { info.textContent = "Podaj co najmniej jedną technikę."; info.classList.add("zle"); return false; }
  const r = await api("/api/techniki/sprawdz", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ techniki: ids }) });
  if (!r.ok) { info.textContent = await komunikatBledu(r); info.classList.add("zle"); return false; }
  const ul = tworz("ul", "nazwy-technik");
  for (const t of await r.json()) ul.append(tworz("li", "", `${t.id}: ${t.nazwa}`));
  info.append(ul);
  return true;
}
$("b-sprawdz").addEventListener("click", sprawdzTechniki);

function pokazBladBiblioteki(tekst, wykryto) {
  const k = $("b-blad");
  k.textContent = tekst;
  if (wykryto && wykryto.length) {
    const ul = tworz("ul");
    for (const w of wykryto) ul.append(tworz("li", "", `${w.typ}: ${w.liczba} (np. ${w.przyklad})`));
    k.append(ul);
  }
  k.classList.remove("ukryte");
}
async function doBase64(plik) {
  const buf = new Uint8Array(await plik.arrayBuffer());
  let s = "";
  for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
  return btoa(s);
}
$("b-dodaj").addEventListener("click", async () => {
  $("b-blad").classList.add("ukryte"); $("b-info").textContent = "";
  const tytul = $("b-tytul").value.trim(), opis = $("b-opis").value.trim();
  if (tytul.length < 5) { pokazBladBiblioteki("Podaj tytuł (min. 5 znaków)."); return; }
  if (opis.length < 100) { pokazBladBiblioteki("Opis jest za krótki (min. 100 znaków)."); return; }
  if (!$("b-anon").checked) { pokazBladBiblioteki("Potwierdź, że tekst jest zanonimizowany."); return; }
  $("b-dodaj").disabled = true;
  try {
    const plik = $("b-pdf").files[0];
    if (plik && plik.size > 5 * 1024 * 1024) { pokazBladBiblioteki("Załącznik PDF jest za duży (max 5 MB)."); return; }
    const ciało = { tytul, opis, techniki: listaTechnik(), zanonimizowane: true, pdf_b64: plik ? await doBase64(plik) : null };
    const r = await api("/api/przypadki", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(ciało) });
    if (!r.ok) {
      const e = await r.json().catch(() => ({}));
      pokazBladBiblioteki(typeof e.detail === "string" ? e.detail : "Błąd " + r.status, e.wykryto);
      return;
    }
    const { id } = await r.json();
    $("b-tytul").value = ""; $("b-opis").value = ""; $("b-techniki").value = ""; $("b-pdf").value = ""; $("b-anon").checked = false;
    $("b-techniki-info").textContent = "Oddziel przecinkami lub spacjami."; licznikBiblioteki();
    $("b-info").textContent = `Dodano przypadek nr ${id}.`;
    odswiezBiblioteke();
  } catch (err) {
    if (err.message !== "Sesja wygasła") pokazBladBiblioteki("Nie udało się zapisać przypadku.");
  } finally { $("b-dodaj").disabled = false; }
});


/* ---------- ustawienia użytkownika ---------- */
const STYLOWE = ["motyw", "akcent", "rozmiar", "gestosc", "animacje"];
let ustawienia = {}, opisUst = [], zmienione = {}, zapisUstTimer = null;

function ruch() { return ustawienia.animacje === "wylaczone" ? "auto" : "smooth"; }
function zapamietajLokalnie(u) { try { localStorage.setItem("mitre-ustawienia", JSON.stringify(u)); } catch { /* tryb prywatny */ } }
function zastosujUstawienia(u) {
  for (const k of STYLOWE) if (u[k]) document.documentElement.setAttribute("data-" + k, u[k]);
  if (typeof u.domyslnie_biblioteka === "boolean" && !wTrakcie) $("uzyj-bib").checked = u.domyslnie_biblioteka;
  $("szczegoly").open = !!u.szczegoly_agenta;
  zapamietajLokalnie(u);
}
function zbudujFormularzUstawien() {
  const kont = $("ust-formularz");
  kont.textContent = "";
  for (const grupa of [...new Set(opisUst.map((o) => o.grupa))]) {
    const fs = tworz("fieldset", "ust-grupa");
    fs.append(tworz("legend", "", grupa));
    for (const o of opisUst.filter((x) => x.grupa === grupa)) {
      const poz = tworz("div", "ust-pozycja");
      if (o.typ === "wybor") {
        const nazwa = tworz("div", "ust-nazwa");
        nazwa.append(tworz("b", "", o.etykieta), tworz("span", "", o.opis));
        const wybor = tworz("div", "opcje-wyboru");
        wybor.setAttribute("role", "radiogroup");
        wybor.setAttribute("aria-label", o.etykieta);
        for (const w of o.wartosci) {
          const lab = tworz("label", "wybor"), inp = tworz("input"), kafel = tworz("span", "kafel");
          inp.type = "radio"; inp.name = "ust-" + o.klucz; inp.value = w.id; inp.checked = ustawienia[o.klucz] === w.id;
          if (o.probki) { const pr = tworz("span", "probka"); pr.dataset.probka = w.id; kafel.append(pr); }
          kafel.append(document.createTextNode(w.etykieta));
          inp.addEventListener("change", () => zmienUstawienie(o.klucz, w.id));
          lab.append(inp, kafel); wybor.append(lab);
        }
        poz.append(nazwa, wybor);
      } else {
        const lab = tworz("label", "opcja"), inp = tworz("input"), tekst = tworz("div");
        inp.type = "checkbox"; inp.checked = !!ustawienia[o.klucz];
        tekst.append(tworz("b", "", o.etykieta), tworz("span", "", o.opis));
        inp.addEventListener("change", () => zmienUstawienie(o.klucz, inp.checked));
        lab.append(inp, tekst); poz.append(lab);
      }
      fs.append(poz);
    }
    kont.append(fs);
  }
}
async function wczytajUstawienia() {
  try {
    const r = await api("/api/ustawienia");
    if (!r.ok) return;
    const d = await r.json();
    ustawienia = d.ustawienia; opisUst = d.opis;
    zastosujUstawienia(ustawienia);
    zbudujFormularzUstawien();
  } catch { $("ust-formularz").textContent = "Nie udało się wczytać ustawień."; }
}
async function zapiszUstawienia() {
  const paczka = zmienione; zmienione = {};
  try {
    const r = await api("/api/ustawienia", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(paczka) });
    if (!r.ok) { $("ust-status").textContent = await komunikatBledu(r); await wczytajUstawienia(); return; }
    $("ust-status").textContent = "Zapisano na Twoim koncie.";
  } catch (e) {
    if (e.message !== "Sesja wygasła") $("ust-status").textContent = "Nie udało się zapisać (zmiana działa tylko w tej przeglądarce).";
  }
}
function zmienUstawienie(klucz, wartosc) {
  ustawienia = { ...ustawienia, [klucz]: wartosc };
  zmienione[klucz] = wartosc;
  zastosujUstawienia(ustawienia);          // podgląd na żywo
  $("ust-status").textContent = "Zapisywanie…";
  clearTimeout(zapisUstTimer);
  zapisUstTimer = setTimeout(zapiszUstawienia, 350);
}
$("ust-reset").addEventListener("click", async () => {
  clearTimeout(zapisUstTimer); zmienione = {};
  try {
    const r = await api("/api/ustawienia", { method: "DELETE" });
    if (!r.ok) { $("ust-status").textContent = await komunikatBledu(r); return; }
    ustawienia = (await r.json()).ustawienia;
    zastosujUstawienia(ustawienia); zbudujFormularzUstawien();
    $("ust-status").textContent = "Przywrócono ustawienia domyślne.";
  } catch (e) { if (e.message !== "Sesja wygasła") $("ust-status").textContent = "Nie udało się przywrócić ustawień."; }
});

/* ---------- widoki ---------- */
const WIDOKI = ["audyt", "biblioteka", "ustawienia"];
function pokazWidok(nazwa) {
  if (!WIDOKI.includes(nazwa)) nazwa = "audyt";
  for (const w of WIDOKI) {
    $("widok-" + w).classList.toggle("ukryte", w !== nazwa);
    $("nav-" + w).setAttribute("aria-current", w === nazwa ? "page" : "false");
  }
  if (nazwa === "biblioteka") odswiezBiblioteke();
  history.replaceState(null, "", nazwa === "audyt" ? location.pathname : "#" + nazwa);
}
for (const w of WIDOKI) $("nav-" + w).addEventListener("click", () => pokazWidok(w));
pokazWidok(location.hash.slice(1));
wczytajUstawienia();
