"use strict";
/* Zakładka „Z SIEM” w widoku Audyt: alerty Wazuha (z Indexera albo z pliku JSON) -> wybór alertów -> opis incydentu w polu tekstowym.
   Aplikacja tylko czyta dane z SIEM. Maskowanie i budowanie opisu robi serwer (/api/siem/*), tutaj jest wyłącznie interfejs. */
const SIEM_MAKS_ALERTOW = 500;
let siemFiltrHosta = null, siemPodstawa = [], siemSurowe = {}, siemAlerty = [], siemZaznaczone = new Set(), siemStanSprawdzony = false, siemSkonfigurowany = false;

const siemLokalnie = (d) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);   // wartość dla datetime-local
let siemRecznyZakres = false;     // użytkownik sam zmienił „Od” lub „Do”: wtedy nie nadpisujemy zakresu
function siemDomyslnyZakres() {
  // „Do” ma zapas 2 minut: pole zaokrągla do minuty, więc inaczej alerty z bieżącej minuty i tuż po otwarciu zakładki by odpadały
  const teraz = new Date();
  $("siem-do").value = siemLokalnie(new Date(teraz.getTime() + 2 * 60 * 1000));
  $("siem-od").value = siemLokalnie(new Date(teraz.getTime() - 4 * 3600 * 1000));
}
for (const id of ["siem-od", "siem-do"]) $(id).addEventListener("input", () => { siemRecznyZakres = true; });
function siemZrodlo() { return document.querySelector('input[name="siem-zrodlo"]:checked').value; }
function siemInfo(tekst, blad) {
  const el = $("siem-info");
  el.textContent = tekst;
  el.classList.remove("ukryte");
  el.classList.toggle("blad", !!blad);
}
function siemUkryjInfo() { $("siem-info").classList.add("ukryte"); }

/* ---------- źródło i stan połączenia ---------- */
function siemPokazZrodlo() {
  const wazuh = siemZrodlo() === "wazuh";
  $("siem-wazuh").classList.toggle("ukryte", !wazuh);
  $("siem-plik").classList.toggle("ukryte", wazuh);
  siemUkryjInfo();
}
for (const id of ["siem-z-wazuh", "siem-z-plik"]) $(id).addEventListener("change", siemPokazZrodlo);

async function siemSprawdzStan() {
  try {
    const r = await api("/api/siem/wazuh/stan");
    const d = r.ok ? await r.json() : { skonfigurowany: false };
    siemSkonfigurowany = !!d.skonfigurowany;
    $("siem-wazuh-stan").textContent = siemSkonfigurowany
      ? "Połączenie skonfigurowane" + (d.host ? ": " + d.host : "") + ". Aplikacja tylko czyta alerty."
      : "Wazuh nie jest skonfigurowany na tym serwerze (zmienne MITRE_WAZUH_URL, MITRE_WAZUH_UZYTKOWNIK, MITRE_WAZUH_HASLO). Użyj pliku JSON z alertami.";
    $("siem-pobierz").disabled = !siemSkonfigurowany;
    if (!siemSkonfigurowany) { $("siem-z-plik").checked = true; siemPokazZrodlo(); }
  } catch (e) {
    if (e.message !== "Sesja wygasła") $("siem-wazuh-stan").textContent = "Nie udało się sprawdzić konfiguracji Wazuh.";
  }
}
function wejdzWSiem() {          // wywoływane przez audyt.js po przełączeniu na zakładkę „Z SIEM”
  if (!siemStanSprawdzony) { siemStanSprawdzony = true; siemSprawdzStan(); }
  if (!siemRecznyZakres) siemDomyslnyZakres();    // zakres „ostatnie 4 godziny do teraz” odświeżany przy każdym wejściu w zakładkę
}

/* ---------- pobieranie alertów ---------- */
const siemJestSca = (a) => (a.grupy || []).includes("sca");
function siemZaladuj(d, zrodloOpis) {
  siemSurowe = { d, zrodloOpis };
  siemPokaz();
}
function siemPokaz() {
  const { d, zrodloOpis } = siemSurowe;
  const wszystkie = d.alerty || [];
  siemPodstawa = $("siem-bez-sca").checked ? wszystkie.filter((a) => !siemJestSca(a)) : wszystkie;
  if (siemFiltrHosta && !siemPodstawa.some((a) => a.host === siemFiltrHosta)) siemFiltrHosta = null;   // wybrany host zniknął z wyników
  const uwagi = [];
  if (siemPodstawa.length < wszystkie.length) uwagi.push(`pominięto ${wszystkie.length - siemPodstawa.length} alertów skanu zgodności (SCA)`);
  if (d.pominieto) uwagi.push(`pominięto ${d.pominieto} nieczytelnych pozycji`);
  if (d.ucieto) uwagi.push("lista została ucięta do limitu");
  if (!siemPodstawa.length) {
    siemInfo(`Nie znaleziono alertów (${zrodloOpis})${uwagi.length ? "; " + uwagi.join(", ") : ""}. Skany zgodności (SCA) są domyślnie pomijane, a minimalna waga ukrywa mniej ważne zdarzenia: spróbuj ją obniżyć albo zmienić zakres czasu.`, false);
    $("siem-wyniki").classList.add("ukryte");
    return;
  }
  siemInfo(`Wczytano ${siemPodstawa.length} alertów (${zrodloOpis})${uwagi.length ? "; " + uwagi.join(", ") : ""}.`, false);
  $("siem-wyniki").classList.remove("ukryte");
  siemRysujHosty();
  siemZastosujHosta();
}
/* przełącznik hosta: lista hostów z liczbą alertów w wynikach; kliknięcie zawęża listę do jednego hosta */
function siemRysujHosty() {
  const licznik = new Map();
  for (const a of siemPodstawa) licznik.set(a.host || "(bez hosta)", (licznik.get(a.host || "(bez hosta)") || 0) + 1);
  const blok = $("siem-hosty-blok"), el = $("siem-hosty");
  el.textContent = "";
  blok.classList.toggle("ukryte", licznik.size < 2);        // przy jednym hoście przełącznik nie ma sensu
  const dodaj = (nazwa, n, host) => {
    const b = tworz("button", "siem-host-chip" + ((siemFiltrHosta || null) === host ? " aktywny" : ""), `${nazwa} (${n})`);
    b.type = "button"; b.setAttribute("aria-pressed", String((siemFiltrHosta || null) === host));
    b.addEventListener("click", () => { siemFiltrHosta = host; siemRysujHosty(); siemZastosujHosta(); });
    el.append(b);
  };
  dodaj("wszystkie", siemPodstawa.length, null);
  for (const [h, n] of [...licznik.entries()].sort()) dodaj(h, n, h === "(bez hosta)" ? "" : h);
}
function siemZastosujHosta() {
  siemAlerty = siemFiltrHosta === null ? siemPodstawa : siemPodstawa.filter((a) => (a.host || "") === siemFiltrHosta);
  siemZaznaczone = new Set(siemAlerty.map((a) => a.id));
  siemRysujListe();
}
$("siem-pobierz").addEventListener("click", async () => {
  if (!siemRecznyZakres) siemDomyslnyZakres();     // domyślny zakres liczony od chwili kliknięcia, nie od otwarcia zakładki
  const od = $("siem-od").value, do_ = $("siem-do").value;
  if (!od || !do_) { siemInfo("Podaj zakres czasu (od i do).", true); return; }
  if (do_ <= od) { siemInfo("Koniec zakresu musi być po jego początku.", true); return; }
  $("siem-pobierz").disabled = true; siemInfo("Pobieranie alertów…", false);
  try {
    const r = await api("/api/siem/wazuh/alerty", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ od, do: do_, host: $("siem-host").value.trim() || null, min_waga: Number($("siem-waga").value), bez_sca: $("siem-bez-sca").checked }) });
    if (!r.ok) { siemInfo(await komunikatBledu(r), true); return; }
    siemZaladuj(await r.json(), `Wazuh, ${od.replace("T", " ")} – ${do_.replace("T", " ")}`);
  } catch (e) {
    if (e.message !== "Sesja wygasła") siemInfo("Nie udało się połączyć z serwerem aplikacji.", true);
  } finally { $("siem-pobierz").disabled = !siemSkonfigurowany; }
});

async function siemWczytajPlik(plik) {
  if (!plik) return;
  siemInfo("Wczytywanie: " + plik.name + "…", false);
  try {
    const r = await api("/api/siem/plik", { method: "POST", headers: { "X-Nazwa-Pliku": encodeURIComponent(plik.name) }, body: plik });
    if (!r.ok) { siemInfo(await komunikatBledu(r), true); return; }
    siemZaladuj(await r.json(), "plik „" + plik.name + "”");
  } catch (e) {
    if (e.message !== "Sesja wygasła") siemInfo("Nie udało się wysłać pliku.", true);
  }
}
$("siem-plik-wejscie").addEventListener("change", (e) => { siemWczytajPlik(e.target.files[0]); e.target.value = ""; });
const siemStrefa = $("siem-strefa");
["dragenter", "dragover"].forEach((z) => siemStrefa.addEventListener(z, (e) => { e.preventDefault(); siemStrefa.classList.add("nad"); }));
["dragleave", "drop"].forEach((z) => siemStrefa.addEventListener(z, (e) => { e.preventDefault(); siemStrefa.classList.remove("nad"); }));
siemStrefa.addEventListener("drop", (e) => siemWczytajPlik(e.dataTransfer.files[0]));

$("siem-bez-sca").addEventListener("change", () => {
  if (!siemSurowe.d) return;
  if (siemZrodlo() === "plik") siemPokaz();          // plik mamy w pamięci: filtrujemy od razu
  else siemInfo("Zmieniono filtr skanów zgodności: pobierz alerty ponownie.", false);
});

/* ---------- lista alertów i wybór ---------- */
function siemZnacznikTechniki(t) {
  const s = tworz("span", "mitre-id mitre-attack", t.id);
  if (t.nazwa) s.title = t.nazwa + (t.taktyka ? " (" + t.taktyka + ")" : "");
  return s;
}
function siemCzas(iso) {
  const d = new Date(iso);
  return isNaN(d) ? String(iso || "") : d.toLocaleString("pl-PL", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function siemRysujListe() {
  const lista = $("siem-lista");
  lista.textContent = "";
  for (const a of siemAlerty) {
    const li = tworz("li", "siem-alert");
    const etykieta = tworz("label", "siem-alert-wiersz");
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.checked = siemZaznaczone.has(a.id); cb.value = a.id;
    cb.addEventListener("change", () => { cb.checked ? siemZaznaczone.add(a.id) : siemZaznaczone.delete(a.id); siemOdswiezPodsumowanie(); });
    const tresc = tworz("span", "siem-alert-tresc");
    const gora = tworz("span", "siem-alert-gora");
    gora.append(tworz("span", "siem-czas", siemCzas(a.czas)), tworz("span", "plakietka maly " + (a.waga >= 10 ? "blad" : ""), "waga " + a.waga));
    if (a.host) gora.append(tworz("small", "siem-host", a.host));
    tresc.append(gora, tworz("span", "siem-opis", a.opis || "(bez opisu)"));
    if ((a.techniki || []).length) {
      const ch = tworz("span", "chipy");
      for (const t of a.techniki) ch.append(siemZnacznikTechniki(t));
      tresc.append(ch);
    }
    etykieta.append(cb, tresc);
    li.append(etykieta);
    lista.append(li);
  }
  siemOdswiezPodsumowanie();
}
function siemWybrane() { return siemAlerty.filter((a) => siemZaznaczone.has(a.id)); }
function siemOdswiezPodsumowanie() {
  const wybrane = siemWybrane();
  $("siem-liczba").textContent = `Zaznaczono ${wybrane.length} z ${siemAlerty.length}`;
  const tech = new Map();
  for (const a of wybrane) for (const t of a.techniki || []) if (!tech.has(t.id)) tech.set(t.id, t);
  const el = $("siem-techniki");
  el.textContent = "";
  if (!tech.size) el.append(tworz("span", "pusto", "brak"));
  for (const t of [...tech.values()].sort((x, y) => x.id.localeCompare(y.id))) el.append(siemZnacznikTechniki(t));
  const za_duzo = wybrane.length > SIEM_MAKS_ALERTOW;
  $("siem-utworz").disabled = !wybrane.length || za_duzo;
  $("siem-utworz-info").textContent = za_duzo ? `Zaznacz najwyżej ${SIEM_MAKS_ALERTOW} alertów.` : "";
}
$("siem-zaznacz-wszystko").addEventListener("click", () => { siemZaznaczone = new Set(siemAlerty.map((a) => a.id)); siemRysujListe(); });
$("siem-odznacz").addEventListener("click", () => { siemZaznaczone = new Set(); siemRysujListe(); });

/* ---------- utworzenie opisu ---------- */
function zerujSiem() {           // opis nie pochodzi już (w całości) z alertów: usuń podpowiedź techniczną i notatkę
  technikiSiem = [];
  $("siem-notatka").classList.add("ukryte");
}
$("siem-utworz").addEventListener("click", async () => {
  const wybrane = siemWybrane();
  if (!wybrane.length) return;
  $("siem-utworz").disabled = true; $("siem-utworz-info").textContent = "Tworzenie opisu…";
  try {
    const r = await api("/api/siem/opis", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ alerty: wybrane, maskuj: $("siem-maskuj").checked }) });
    if (!r.ok) { siemInfo(await komunikatBledu(r), true); return; }
    const d = await r.json();
    $("opis").value = d.opis;
    nazwaPliku = null;
    odswiezLicznik();
    technikiSiem = (d.techniki || []).map((t) => t.id);
    const z = d.zamaskowano || {};
    const maskowanie = $("siem-maskuj").checked
      ? `Zamaskowano: IP ${z.ip || 0}, hosty ${z.host || 0}, użytkownicy ${z.uzytkownik || 0}, inne dane ${z.inne || 0}.`
      : "Maskowanie wyłączone: opis zawiera dane z alertów w oryginale.";
    $("siem-notatka-tekst").textContent = `Opis utworzony z ${wybrane.length} alertów SIEM. ${maskowanie} Sprawdź tekst przed uruchomieniem audytu.`;
    const ch = $("siem-notatka-techniki");
    ch.textContent = "";
    for (const t of d.techniki || []) ch.append(siemZnacznikTechniki(t));
    $("siem-notatka").classList.remove("ukryte");
    pokazZakladke("tekst");
    $("opis").focus();
  } catch (e) {
    if (e.message !== "Sesja wygasła") siemInfo("Nie udało się utworzyć opisu.", true);
  } finally { $("siem-utworz-info").textContent = ""; siemOdswiezPodsumowanie(); }
});
$("opis").addEventListener("input", () => { if (!$("opis").value.trim()) zerujSiem(); });
