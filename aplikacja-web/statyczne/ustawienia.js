"use strict";
/* Widok „Ustawienia”: preferencje wyglądu i audytu (zapisywane na koncie) oraz zarządzanie kontem (hasło, drugi składnik, sesje, aktywność). */
const STYLOWE = ["motyw", "akcent", "rozmiar", "gestosc", "animacje"];
let ustawienia = {}, opisUst = [], zmienione = {}, zapisUstTimer = null, licznikPol = 0;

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
          inp.type = "radio"; inp.name = "ust-" + o.klucz; inp.value = w.id; inp.checked = String(ustawienia[o.klucz]) === w.id;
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

/* ---------- konto: wspólne pomocnicze ---------- */
function poleHasla(etykieta, autouzupelnianie) {
  const wrap = tworz("div", "pole"), id = "pole-konta-" + (++licznikPol);
  const lab = tworz("label", "", etykieta), inp = tworz("input");
  lab.htmlFor = id; inp.id = id; inp.type = "password"; inp.autocomplete = autouzupelnianie; inp.maxLength = 256;
  wrap.append(lab, inp);
  return { wrap, inp };
}
function poleTekstu(etykieta, opcje = {}) {
  const wrap = tworz("div", "pole"), id = "pole-konta-" + (++licznikPol);
  const lab = tworz("label", "", etykieta), inp = tworz("input");
  lab.htmlFor = id; inp.id = id; inp.type = "text"; inp.maxLength = 32; Object.assign(inp, opcje);
  wrap.append(lab, inp);
  return { wrap, inp };
}
const dataPL = (epoch) => new Date(epoch * 1000).toLocaleString("pl-PL", { dateStyle: "short", timeStyle: "short" });

/* ---------- zmiana hasła ---------- */
function zbudujFormularzHasla() {
  const kont = $("k-haslo");
  kont.textContent = "";
  const stare = poleHasla("Obecne hasło", "current-password"), nowe = poleHasla("Nowe hasło (min. 12 znaków, mała i wielka litera, cyfra)", "new-password"),
    powt = poleHasla("Powtórz nowe hasło", "new-password"), status = tworz("p", "pusto");
  status.setAttribute("role", "status");
  const b = przycisk("Zmień hasło", "przycisk", async () => {
    if (nowe.inp.value !== powt.inp.value) { pokazKomunikat(status, "Nowe hasła się różnią.", true); return; }
    b.disabled = true;
    try {
      const r = await api("/api/haslo", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ stare: stare.inp.value, nowe: nowe.inp.value }) });
      if (!r.ok) { pokazKomunikat(status, await komunikatBledu(r), true); return; }
      stare.inp.value = nowe.inp.value = powt.inp.value = "";
      pokazKomunikat(status, "Hasło zmienione. Pozostałe sesje zostały zamknięte.", false);
      odswiezSesje(); odswiezAktywnosc();
    } catch (e) { if (e.message !== "Sesja wygasła") pokazKomunikat(status, "Nie udało się zmienić hasła.", true); } finally { b.disabled = false; }
  });
  kont.append(stare.wrap, nowe.wrap, powt.wrap, b, status);
}

/* ---------- logowanie dwuskładnikowe ---------- */
function pokazKodyZapasowe(kont, kody) {
  kont.textContent = "";
  kont.append(tworz("p", "uwaga", "Logowanie dwuskładnikowe jest włączone. Zapisz poniższe kody zapasowe w bezpiecznym miejscu: każdy działa raz i zastępuje kod z aplikacji, gdy stracisz telefon. Zobaczysz je tylko teraz."));
  kont.append(tworz("pre", "kody-zapasowe", kody.join("\n")));
  const akcje = tworz("div", "akcje-audytu");
  akcje.append(przycisk("Kopiuj", null, async () => { try { await navigator.clipboard.writeText(kody.join("\n")); } catch { /* brak uprawnień schowka */ } }),
    przycisk("Pobierz jako plik", null, () => {
      const a = tworz("a"); a.href = URL.createObjectURL(new Blob([kody.join("\n") + "\n"], { type: "text/plain" })); a.download = "agent-mitre-kody-zapasowe.txt"; a.click(); URL.revokeObjectURL(a.href);
    }),
    przycisk("Zapisałem kody", "przycisk maly", () => odswiezDwuskladnikowe()));
  kont.append(akcje);
}
function rozpocznijKonfiguracje2FA(kont) {
  api("/api/2fa/start", { method: "POST" }).then(async (r) => {
    if (!r.ok) { kont.append(tworz("p", "blad-tekst", await komunikatBledu(r))); return; }
    const d = await r.json();
    kont.textContent = "";
    kont.append(tworz("p", "", "1. W aplikacji uwierzytelniającej (np. Google Authenticator, Aegis, Authy, 1Password) dodaj konto, wybierając wpisanie klucza ręcznie:"));
    kont.append(tworz("pre", "kody-zapasowe", d.sekret));
    const mobilnie = odnosnik("Otwórz w aplikacji na tym urządzeniu", d.uri, "przycisk drugi maly");
    kont.append(mobilnie, tworz("p", "", "2. Wpisz 6-cyfrowy kod z aplikacji, aby potwierdzić:"));
    const kod = poleTekstu("Kod z aplikacji", { inputMode: "numeric", autocomplete: "one-time-code", maxLength: 8 }), status = tworz("p", "pusto");
    const b = przycisk("Potwierdź i włącz", "przycisk", async () => {
      const w = await api("/api/2fa/wlacz", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kod: kod.inp.value }) });
      if (!w.ok) { pokazKomunikat(status, await komunikatBledu(w), true); return; }
      pokazKodyZapasowe(kont, (await w.json()).kody_zapasowe);
    });
    kont.append(kod.wrap, b, przycisk("Anuluj", null, () => odswiezDwuskladnikowe()), status);
  });
}
async function odswiezDwuskladnikowe() {
  const kont = $("k-2fa");
  kont.textContent = "";
  let d;
  try { const r = await api("/api/2fa"); d = await r.json(); } catch { kont.textContent = "Nie udało się wczytać stanu."; return; }
  if (!d.wlaczone) {
    kont.append(tworz("p", "pusto", "Wyłączone. Drugi składnik (kod z aplikacji w telefonie) chroni konto, nawet gdy ktoś pozna hasło."));
    kont.append(przycisk("Włącz logowanie dwuskładnikowe", "przycisk", () => { kont.textContent = ""; rozpocznijKonfiguracje2FA(kont); }));
    return;
  }
  kont.append(tworz("p", "", `Włączone. Pozostało kodów zapasowych: ${d.kodow_zapasowych}.`));
  const haslo = poleHasla("Hasło (potrzebne do wyłączenia)", "current-password"), kod = poleTekstu("Kod z aplikacji albo kod zapasowy", { autocomplete: "one-time-code" });
  const status = tworz("p", "pusto");
  kont.append(haslo.wrap, kod.wrap, przycisk("Wyłącz logowanie dwuskładnikowe", null, async () => {
    const r = await api("/api/2fa/wylacz", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ haslo: haslo.inp.value, kod: kod.inp.value }) });
    if (!r.ok) { pokazKomunikat(status, await komunikatBledu(r), true); return; }
    odswiezDwuskladnikowe();
  }), status);
}

/* ---------- sesje i aktywność ---------- */
async function odswiezSesje() {
  const kont = $("k-sesje");
  kont.textContent = "";
  let sesje;
  try { const r = await api("/api/sesje"); sesje = await r.json(); } catch { kont.textContent = "Nie udało się wczytać sesji."; return; }
  const ul = tworz("ul", "lista-prosta");
  for (const s of sesje) {
    const li = tworz("li"), opis = tworz("span", "", `${s.biezaca ? "Ta sesja" : "Inna sesja"} · zalogowano ${dataPL(s.utworzono)} · ostatnia aktywność ${dataPL(s.aktywnosc)}`);
    li.append(opis);
    if (!s.biezaca) li.append(przycisk("Zamknij", null, async () => { await api("/api/sesje/" + s.id, { method: "DELETE" }); odswiezSesje(); }));
    ul.append(li);
  }
  kont.append(ul);
  if (sesje.length > 1) kont.append(przycisk("Wyloguj z pozostałych urządzeń", null, async () => { await api("/api/sesje/wyloguj-inne", { method: "POST" }); odswiezSesje(); }));
}
const ETYKIETY_ZDARZEN = {
  logowanie_udane: "Logowanie", logowanie_nieudane: "Nieudane logowanie", logowanie_2fa_nieudane: "Zły kod drugiego składnika", wylogowanie: "Wylogowanie",
  audyt_start: "Start audytu", audyt_koniec: "Koniec audytu", audyt_anulowanie: "Anulowanie audytu", audyt_pobranie: "Pobranie pliku audytu", audyt_podglad: "Podgląd audytu",
  plik_wczytany: "Wczytanie pliku", przypadek_dodany: "Dodanie przypadku", przypadek_zmieniony: "Zmiana przypadku", przypadek_usuniety_przez_autora: "Usunięcie przypadku",
  ustawienia_zmienione: "Zmiana ustawień", ustawienia_przywrocone: "Przywrócenie ustawień", haslo_zmienione_przez_uzytkownika: "Zmiana hasła",
  "2fa_wlaczone": "Włączenie logowania dwuskładnikowego", "2fa_wylaczone": "Wyłączenie logowania dwuskładnikowego", sesja_zamknieta: "Zamknięcie sesji",
  wylogowano_inne_sesje: "Wylogowanie z pozostałych urządzeń",
};
async function odswiezAktywnosc() {
  const kont = $("k-aktywnosc");
  kont.textContent = "";
  let lista;
  try { const r = await api("/api/dziennik"); lista = await r.json(); } catch { kont.textContent = "Nie udało się wczytać aktywności."; return; }
  const ul = tworz("ul", "lista-prosta");
  for (const z of lista) {
    const li = tworz("li");
    li.append(tworz("small", "", z.czas), tworz("span", "", ETYKIETY_ZDARZEN[z.zdarzenie] || z.zdarzenie));
    if (z.szczegoly) li.append(tworz("small", "", z.szczegoly));
    ul.append(li);
  }
  kont.append(lista.length ? ul : tworz("p", "pusto", "Brak zapisanych zdarzeń."));
}
function odswiezKonto() { zbudujFormularzHasla(); odswiezDwuskladnikowe(); odswiezSesje(); odswiezAktywnosc(); }
