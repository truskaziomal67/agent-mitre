"use strict";
/* Start aplikacji: przełączanie widoków, dane użytkownika, wylogowanie. Reszta logiki jest w audyt.js, biblioteka.js, ustawienia.js i wspolne.js. */
const WIDOKI = ["audyt", "biblioteka", "ustawienia"];
function pokazWidok(nazwa) {
  if (!WIDOKI.includes(nazwa)) nazwa = "audyt";
  for (const w of WIDOKI) {
    $("widok-" + w).classList.toggle("ukryte", w !== nazwa);
    $("nav-" + w).setAttribute("aria-current", w === nazwa ? "page" : "false");
  }
  if (nazwa === "biblioteka") odswiezBiblioteke();
  if (nazwa === "ustawienia") odswiezKonto();
  history.replaceState(null, "", nazwa === "audyt" ? location.pathname : "#" + nazwa);
}
for (const w of WIDOKI) $("nav-" + w).addEventListener("click", () => pokazWidok(w));
window.addEventListener("hashchange", () => pokazWidok(location.hash.slice(1)));   // ręczna zmiana adresu #biblioteka, przyciski wstecz/dalej

$("wyloguj").addEventListener("click", async () => {
  await fetch("/api/wylogowanie", { method: "POST" }).catch(() => {});
  location.href = "/logowanie";
});
api("/api/ja").then((r) => r.json()).then((d) => {
  $("login").textContent = d.login;
  $("konto-claude").textContent = d.claude ? "Claude: " + d.claude : "Claude: brak logowania";
  $("wersja").textContent = "Agent mitre " + (d.wersja || "");
}).catch(() => {});

pokazWidok(location.hash.slice(1));
wczytajUstawienia();
odswiezHistorie();
wznowTrwajacy();
