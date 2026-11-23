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
  $("postep").classList.remove("ukryte"); $("wynik").className = "wynik ukryte"; $("dziennik").textContent = "";
  ustawStan("Uruchamianie agenta…", "praca"); $("czas").textContent = "";
  $("postep").scrollIntoView({ behavior: "smooth", block: "start" });
  let r;
  try {
    r = await api("/api/audyt", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ opis: tekst, zgoda_ai: $("ai").checked, niepotwierdzone: $("niepotw").checked, plik: nazwaPliku }) });
  } catch { zakoncz(); ustawStan("Nie udało się połączyć z serwerem.", "blad"); return; }
  if (!r.ok) { ustawStan(await komunikatBledu(r), "blad"); zakoncz(); return; }
  const { id } = await r.json();
  const start = Date.now();
  zegar = setInterval(() => { const s = Math.round((Date.now() - start) / 1000); $("czas").textContent = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); }, 1000);
  ustawStan("Agent pracuje…", "praca");
  const es = new EventSource("/api/audyt/" + id + "/zdarzenia");
  es.onmessage = (e) => {
    const z = JSON.parse(e.data);
    if (z.typ === "narzedzie") { dopiszKrok("", `[${z.t}s] ${z.nazwa}: ${z.wejscie}`); ustawStan("Agent pracuje: " + z.nazwa, "praca"); }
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
api("/api/ja").then((r) => r.json()).then((d) => { $("login").textContent = d.login; }).catch(() => {});
odswiezLicznik();
odswiezListe();
