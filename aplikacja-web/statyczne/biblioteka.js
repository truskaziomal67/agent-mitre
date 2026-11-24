"use strict";
/* Widok „Biblioteka przypadków”: lista, dodawanie, zmiana i usuwanie własnych wpisów, szkic z audytu. */
let przypadkiWszystkie = [], edytowany = null;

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
    const li = tworz("li", "pusty");
    li.append(przypadkiWszystkie.length
      ? pustyStan("szukaj", "Brak pasujących przypadków", "Zmień frazę wyszukiwania.")
      : pustyStan("biblioteka", "Biblioteka jest jeszcze pusta", "Dodane przypadki pomagają agentowi znajdować podobne incydenty.", "Dodaj pierwszy przypadek",
          () => { $("b-tytul").scrollIntoView({ behavior: ruch(), block: "center" }); $("b-tytul").focus(); }));
    lista.append(li); return;
  }
  for (const p of widoczne) {
    const li = tworz("li");
    li.append(tworz("strong", "", `#${p.id} ${p.tytul}`), tworz("small", "", `${p.autor}${p.moj ? " (Ty)" : ""} · ${p.data}`), chipyTechnik(p.techniki));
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
    const akcje = tworz("div", "akcje-audytu");
    if (p.pdf) akcje.append(odnosnik("Pobierz PDF audytu", `/api/przypadki/${p.id}/pdf`));
    if (p.moj) akcje.append(przycisk("Edytuj", null, () => edytujPrzypadek(p.id)), przycisk("Usuń", null, () => usunPrzypadek(p)));
    if (akcje.children.length) li.append(akcje);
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

/* ---------- tryb dodawania i edycji ---------- */
function wyczyscFormularz() {
  $("b-tytul").value = ""; $("b-opis").value = ""; $("b-techniki").value = ""; $("b-pdf").value = ""; $("b-anon").checked = false; $("b-usun-pdf").checked = false;
  $("b-techniki-info").textContent = "Oddziel przecinkami lub spacjami."; $("b-techniki-info").classList.remove("zle");
  $("b-blad").classList.add("ukryte"); $("b-szkic-info").classList.add("ukryte"); licznikBiblioteki();
}
function ustawTryb(idEdyt, maPdf) {
  edytowany = idEdyt;
  const edycja = idEdyt !== null;
  $("t-dodaj").textContent = edycja ? `Edycja przypadku #${idEdyt}` : "Dodaj przypadek do biblioteki";
  $("b-dodaj").textContent = edycja ? "Zapisz zmiany" : "Dodaj do biblioteki";
  $("b-anuluj").classList.toggle("ukryte", !edycja);
  $("b-usun-pdf-wiersz").classList.toggle("ukryte", !(edycja && maPdf));
}
async function edytujPrzypadek(id) {
  const r = await api("/api/przypadki/" + id);
  if (!r.ok) { pokazBladBiblioteki(await komunikatBledu(r)); return; }
  const p = await r.json();
  wyczyscFormularz(); ustawTryb(id, p.pdf);
  $("b-tytul").value = p.tytul; $("b-opis").value = p.opis; $("b-techniki").value = p.techniki.map((t) => t.id).join(", "); licznikBiblioteki();
  $("b-szkic-info").textContent = "Edytujesz własny wpis. Po zmianie potwierdź ponownie anonimizację; wpis przejdzie tę samą kontrolę danych wrażliwych.";
  $("b-szkic-info").classList.remove("ukryte");
  $("b-tytul").focus(); $("t-dodaj").scrollIntoView({ behavior: ruch(), block: "start" });
}
$("b-anuluj").addEventListener("click", () => { wyczyscFormularz(); ustawTryb(null, false); $("b-info").textContent = ""; });
async function usunPrzypadek(p) {
  if (!confirm(`Usunąć przypadek #${p.id} „${p.tytul}”? Tej operacji nie można cofnąć.`)) return;
  const r = await api("/api/przypadki/" + p.id, { method: "DELETE" });
  if (!r.ok) { alert(await komunikatBledu(r)); return; }
  if (edytowany === p.id) { wyczyscFormularz(); ustawTryb(null, false); }
  $("b-info").textContent = `Usunięto przypadek #${p.id}.`;
  odswiezBiblioteke();
}
/* szkic z gotowego audytu: opis i techniki z audytu; techniki wskazał agent, więc człowiek je zatwierdza */
async function doBiblioteki(zid) {
  const r = await api(`/api/audyt/${zid}/szkic-biblioteki`);
  if (!r.ok) { alert(await komunikatBledu(r)); return; }
  const s = await r.json();
  pokazWidok("biblioteka");
  wyczyscFormularz(); ustawTryb(null, false);
  $("b-tytul").value = s.tytul; $("b-opis").value = s.opis; $("b-techniki").value = s.techniki.join(", "); licznikBiblioteki();
  $("b-szkic-info").textContent = "Szkic z audytu. Techniki wskazał agent: sprawdź je i usuń nietrafne, zanim zatwierdzisz. Opis musi być zanonimizowany (bez nazw firm i danych osobowych)."
    + (s.opis ? "" : " Ten audyt nie ma zapisanego opisu, wklej go ręcznie.");
  $("b-szkic-info").classList.remove("ukryte");
  if (s.techniki.length) await sprawdzTechniki();
  $("b-tytul").focus();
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
    const dane = { tytul, opis, techniki: listaTechnik(), zanonimizowane: true, pdf_b64: plik ? await doBase64(plik) : null, usun_pdf: $("b-usun-pdf").checked };
    const edycja = edytowany !== null;
    const r = await api(edycja ? "/api/przypadki/" + edytowany : "/api/przypadki", { method: edycja ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(dane) });
    if (!r.ok) {
      const e = await r.json().catch(() => ({}));
      pokazBladBiblioteki(typeof e.detail === "string" ? e.detail : "Błąd " + r.status, e.wykryto);
      return;
    }
    const { id } = await r.json();
    wyczyscFormularz(); ustawTryb(null, false);
    $("b-info").textContent = edycja ? `Zapisano zmiany w przypadku #${id}.` : `Dodano przypadek nr ${id}.`;
    odswiezBiblioteke();
  } catch (err) {
    if (err.message !== "Sesja wygasła") pokazBladBiblioteki("Nie udało się zapisać przypadku.");
  } finally { $("b-dodaj").disabled = false; }
});
