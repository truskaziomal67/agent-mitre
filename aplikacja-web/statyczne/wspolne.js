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
/* ikony: stałe, własne ścieżki SVG (24x24, kreska w kolorze tekstu); nigdy z danych użytkownika */
const IKONY = {
  pdf: '<path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8z"/><path d="M14 3v5h5M9 14h6M9 17h4"/>',
  podglad: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  word: '<path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8z"/><path d="M14 3v5h5M8.5 12l1.5 5 2-5 2 5 1.5-5"/>',
  markdown: '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 15V9l2.5 3L12 9v6M16 9v6m0 0l-2-2m2 2l2-2"/>',
  biblioteka: '<path d="M4 5h4v14H4zM10 5h4v14h-4z"/><path d="M16 6l4 1-3 12-4-1z"/>',
  szczegoly: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  przebieg: '<path d="M5 12h4l2-6 3 12 2-6h3"/>',
  plik: '<path d="M12 16V4M7 9l5-5 5 5"/><path d="M5 16v3a1 1 0 001 1h12a1 1 0 001-1v-3"/>',
  tarcza: '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',
  szukaj: '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
  wyslij: '<path d="M4 12l16-8-6 16-3-7z"/>',
  anuluj: '<circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/>',
};
function ikona(nazwa, rozmiar) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [k, v] of Object.entries({ class: "ikona", width: rozmiar || 16, height: rozmiar || 16, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor",
    "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false" })) s.setAttribute(k, v);
  // ścieżki pochodzą wyłącznie ze stałej tablicy IKONY; parsujemy je DOMParserem i przenosimy węzły (bez przypisywania innerHTML)
  const dok = new DOMParser().parseFromString(`<svg xmlns="http://www.w3.org/2000/svg">${IKONY[nazwa] || ""}</svg>`, "image/svg+xml");
  for (const w of [...dok.documentElement.childNodes]) s.append(document.importNode(w, true));
  return s;
}
function przycisk(tekst, klasa, naKlik, ikonaNazwa) {
  const b = tworz("button", klasa || "przycisk drugi maly", tekst);
  b.type = "button";
  if (ikonaNazwa) b.prepend(ikona(ikonaNazwa));
  if (naKlik) b.addEventListener("click", naKlik);
  return b;
}
function odnosnik(tekst, href, klasa, ikonaNazwa) {
  const a = tworz("a", klasa || "przycisk drugi maly", tekst);
  a.href = href;
  if (ikonaNazwa) a.prepend(ikona(ikonaNazwa));
  return a;
}
/* pusty stan listy: ikona, tytuł, jedno zdanie i (opcjonalnie) przycisk zachęty */
function pustyStan(ikonaNazwa, tytul, tekst, przyciskTekst, naKlik) {
  const w = tworz("div", "pusty-stan");
  const k = tworz("span", "pusty-ikona"); k.append(ikona(ikonaNazwa, 26));
  w.append(k, tworz("strong", "", tytul), tworz("span", "pusto", tekst));
  if (przyciskTekst) w.append(przycisk(przyciskTekst, "przycisk maly", naKlik));
  return w;
}
function czasLudzki(s) { return s == null ? "" : s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s"; }
function ruch() { return (typeof ustawienia !== "undefined" && ustawienia.animacje === "wylaczone") ? "auto" : "smooth"; }
function pokazKomunikat(el, tekst, blad) {
  el.textContent = tekst;
  el.classList.toggle("blad-tekst", !!blad);
}

/* ---------- prosty, bezpieczny render Markdown (najpierw escapowanie, potem znaczniki) ---------- */
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
/* identyfikatory z baz wiedzy dostają znacznik (kolor zależy od bazy): T1059.001, CAPEC-112, CWE-79, CVE-2024-3094, D3-MFA */
const ID_MITRE = /(?<![\w.-])(T\d{4}(?:\.\d{3})?|CAPEC-\d{1,4}|CWE-\d{1,4}|CVE-\d{4}-\d{4,7}|D3-[A-Z][A-Z0-9-]*)(?![\w-])/g;
const RODZAJ_ID = (id) => id.startsWith("T") ? "attack" : id.startsWith("CAPEC") ? "capec" : id.startsWith("CWE") ? "cwe" : id.startsWith("CVE") ? "cve" : "d3fend";
const znaczniki = (s) => s.replace(ID_MITRE, (id) => `<span class="mitre-id mitre-${RODZAJ_ID(id)}">${id}</span>`);
const wiersz = (s) => znaczniki(esc(s).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>"));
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
