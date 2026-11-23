"use strict";
/* Wspólne narzędzia interfejsu (ładowane jako pierwsze): dostęp do API, budowanie elementów, prosty bezpieczny Markdown. */
const $ = (id) => document.getElementById(id);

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
function przycisk(tekst, klasa, naKlik) {
  const b = tworz("button", klasa || "przycisk drugi maly", tekst);
  b.type = "button";
  if (naKlik) b.addEventListener("click", naKlik);
  return b;
}
function odnosnik(tekst, href, klasa) {
  const a = tworz("a", klasa || "przycisk drugi maly", tekst);
  a.href = href;
  return a;
}
function czasLudzki(s) { return s == null ? "" : s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s"; }
function ruch() { return (typeof ustawienia !== "undefined" && ustawienia.animacje === "wylaczone") ? "auto" : "smooth"; }
function pokazKomunikat(el, tekst, blad) {
  el.textContent = tekst;
  el.classList.toggle("blad-tekst", !!blad);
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
