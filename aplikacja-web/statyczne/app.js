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
/* menu konta: przycisk otwiera/zamyka; Esc, kliknięcie poza menu, wybór pozycji i opuszczenie fokusem zamykają; strzałki/Home/End poruszają się po pozycjach */
const kontoPrzycisk = $("konto-przycisk"), kontoMenu = $("konto-menu");
const pozycjeMenu = () => [...kontoMenu.querySelectorAll(".menu-pozycja")];
function menuKonta(otworz, fokus) {
  kontoMenu.classList.toggle("ukryte", !otworz);
  kontoPrzycisk.setAttribute("aria-expanded", String(otworz));
  if (otworz && fokus) pozycjeMenu()[fokus === "ostatnia" ? pozycjeMenu().length - 1 : 0].focus();
}
const menuOtwarte = () => !kontoMenu.classList.contains("ukryte");
kontoPrzycisk.addEventListener("click", () => menuKonta(!menuOtwarte()));
kontoPrzycisk.addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); menuKonta(true, e.key === "ArrowUp" ? "ostatnia" : "pierwsza"); }
});
document.addEventListener("click", (e) => { if (!e.target.closest(".menu-konta")) menuKonta(false); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && menuOtwarte()) { menuKonta(false); kontoPrzycisk.focus(); } });
kontoMenu.addEventListener("keydown", (e) => {
  const poz = pozycjeMenu(), i = poz.indexOf(document.activeElement);
  if (e.key === "ArrowDown") { e.preventDefault(); poz[(i + 1) % poz.length].focus(); }
  else if (e.key === "ArrowUp") { e.preventDefault(); poz[(i - 1 + poz.length) % poz.length].focus(); }
  else if (e.key === "Home") { e.preventDefault(); poz[0].focus(); }
  else if (e.key === "End") { e.preventDefault(); poz[poz.length - 1].focus(); }
});
document.querySelector(".menu-konta").addEventListener("focusout", (e) => {   // Tab poza menu zamyka je
  if (menuOtwarte() && !e.currentTarget.contains(e.relatedTarget)) menuKonta(false);
});
kontoMenu.addEventListener("click", (e) => { if (e.target.closest(".menu-pozycja")) menuKonta(false); });
$("menu-haslo").addEventListener("click", () => {
  pokazWidok("ustawienia");
  const blok = $("k-haslo");
  if (blok) blok.scrollIntoView({ behavior: "smooth", block: "center" });
});
api("/api/ja").then((r) => r.json()).then((d) => {
  $("login").textContent = d.login;
  $("konto-nazwa").textContent = d.login;
  $("awatar").textContent = (d.login || "?").trim().charAt(0).toUpperCase() || "?";
  const claude = $("konto-claude");
  claude.textContent = d.claude ? "Claude" : "Claude: brak logowania";   // pełne (zamaskowane) konto tylko w podpowiedzi po najechaniu
  claude.title = d.claude ? "Claude: " + d.claude : "Claude: brak logowania";
  $("wersja").textContent = "Agent mitre " + (d.wersja || "");
}).catch(() => {});

pokazWidok(location.hash.slice(1));
wczytajUstawienia();
odswiezHistorie();
wznowTrwajacy();
