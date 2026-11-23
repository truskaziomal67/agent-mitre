/* Stosuje zapamiętany wygląd zanim strona się namaluje (bez migania motywu). Ładowany synchronicznie w <head>.
   Lista dozwolonych wartości musi odpowiadać ustawienia.py; pilnuje tego test. Odczyt z localStorage może się nie udać (tryb prywatny). */
(function () {
  var DOZWOLONE = {
    motyw: ["automatyczny", "jasny", "ciemny"],
    akcent: ["granatowy", "zielony", "fioletowy", "bordowy", "turkusowy", "grafitowy"],
    rozmiar: ["maly", "normalny", "duzy", "bardzo-duzy"],
    gestosc: ["standardowa", "zwarta"],
    animacje: ["systemowe", "wylaczone"]
  };
  try {
    var zapis = JSON.parse(localStorage.getItem("mitre-ustawienia") || "{}");
    for (var klucz in DOZWOLONE) {
      if (typeof zapis[klucz] === "string" && DOZWOLONE[klucz].indexOf(zapis[klucz]) !== -1) {
        document.documentElement.setAttribute("data-" + klucz, zapis[klucz]);
      }
    }
  } catch (e) { /* brak zapisu: zostają ustawienia domyślne */ }
})();
