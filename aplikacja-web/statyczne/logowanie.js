"use strict";
const $ = (id) => document.getElementById(id);

function pokazBlad(tekst) {
  const k = $("komunikat");
  k.textContent = tekst;
  k.classList.remove("ukryte");
}

$("formularz").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("komunikat").classList.add("ukryte");
  $("zaloguj").disabled = true;
  $("zaloguj").textContent = "Logowanie…";
  try {
    const r = await fetch("/api/logowanie", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ login: $("login").value, haslo: $("haslo").value }) });
    if (r.ok) { location.href = "/"; return; }
    const d = await r.json().catch(() => ({}));
    pokazBlad(typeof d.detail === "string" ? d.detail : "Nie udało się zalogować.");
    $("haslo").value = "";
    $("haslo").focus();
  } catch {
    pokazBlad("Nie udało się połączyć z serwerem.");
  }
  $("zaloguj").disabled = false;
  $("zaloguj").textContent = "Zaloguj";
});
