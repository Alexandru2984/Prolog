// Romanian for the texts in app.js. tests/translation.test.js finds missing ones.
(function (root) {
  "use strict";
  const translation = {
    home: "/ro",
    // 1 regulă, 5 reguli, 45 de reguli
    count: (n, one, many) => (n === 1 ? `1 ${one}` : `${n} ${n > 0 && (n % 100 === 0 || n % 100 >= 20) ? "de " : ""}${many}`),
    text: {
      "Strong": "Solid",
      "Good": "Bun",
      "Needs attention": "Cere atenție",
      "Weak": "Slab",
      "Critical": "Critic",
      "critical": "critic",
      "high": "ridicat",
      "medium": "mediu",
      "low": "scăzut",
      "Light theme": "Mod luminos",
      "Dark theme": "Mod întunecat",
      "Copied": "Copiat",
      "Copying is blocked": "Copierea e blocată",
      "finding": "problemă",
      "findings": "probleme",
      "~, score ~ of 100": "~, scor ~ din 100",
      "move": "pas",
      "moves": "pași",
      "~ to full control": "~ până la control total",
      "No way to full control from these facts": "Nicio cale spre control total din aceste răspunsuri",
      "What is left does not chain into a takeover.": "Ce a rămas nu se leagă într-o preluare a serverului.",
      "Nothing here raises a risk.": "Nimic de aici nu ridică un risc.",
      "No answers yet": "Niciun răspuns încă",
      "~ of ~ answered. The rest could bring it down to ~.": "~ din ~ cu răspuns. Restul ar putea coborî scorul la ~.",
      "~ of ~ answered.": "~ din ~ cu răspuns.",
      "Score ~": "Scor ~",
      "Compare with the latest": "Compară cu ultimul",
      "rule": "regulă",
      "rules": "reguli",
      "~ of ~": "~ din ~",
      "The file is larger than 64 KB. Paste the relevant part instead.": "Fișierul depășește 64 KB. Lipește doar partea relevantă.",
    },
  };
  if (typeof module !== "undefined" && module.exports) module.exports = translation;
  else root.translation = translation;
})(typeof self !== "undefined" ? self : this);
