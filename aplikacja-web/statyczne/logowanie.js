"use strict";
const $ = (id) => document.getElementById(id);
let tokenTymczasowy = null;

function pokazBlad(tekst) {
  const k = $("komunikat");
  k.textContent = tekst;
  k.classList.remove("ukryte");
}
function ukryjBlad() { $("komunikat").classList.add("ukryte"); }
function krokKodu(pokaz) {
  $("formularz").classList.toggle("ukryte", pokaz);
  $("formularz-kod").classList.toggle("ukryte", !pokaz);
  if (pokaz) { $("kod").value = ""; $("kod").focus(); } else { tokenTymczasowy = null; $("haslo").value = ""; $("haslo").focus(); }
}
async function wyslij(url, ciało, przycisk, etykieta) {
  przycisk.disabled = true; przycisk.textContent = "Logowanie…";
  try {
    const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(ciało) });
    const d = await r.json().catch(() => ({}));
    if (r.ok && d.wymagany_kod) { tokenTymczasowy = d.token; krokKodu(true); return; }
    if (r.ok) { location.href = "/"; return; }
    pokazBlad(typeof d.detail === "string" ? d.detail : "Nie udało się zalogować.");
    if (url.endsWith("/2fa")) { $("kod").value = ""; $("kod").focus(); } else { $("haslo").value = ""; $("haslo").focus(); }
    if (r.status === 401 && url.endsWith("/2fa") && /wygasł|wyczerpano/i.test(d.detail || "")) krokKodu(false);
  } catch {
    pokazBlad("Nie udało się połączyć z serwerem.");
  }
  przycisk.disabled = false; przycisk.textContent = etykieta;
}

$("formularz").addEventListener("submit", (e) => {
  e.preventDefault(); ukryjBlad();
  wyslij("/api/logowanie", { login: $("login").value, haslo: $("haslo").value }, $("zaloguj"), "Zaloguj");
});
$("formularz-kod").addEventListener("submit", (e) => {
  e.preventDefault(); ukryjBlad();
  wyslij("/api/logowanie/2fa", { token: tokenTymczasowy, kod: $("kod").value }, $("zatwierdz-kod"), "Zatwierdź");
});
$("wroc").addEventListener("click", () => { ukryjBlad(); krokKodu(false); });
