// Loaded in the head so a saved theme applies before the first paint.
(function () {
  try {
    const saved = localStorage.getItem("theme");
    if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
  } catch (_) { /* storage blocked: follow the system */ }
})();
