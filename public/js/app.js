"use strict";

const $ = (selector, scope = document) => scope.querySelector(selector);
const $$ = (selector, scope = document) => [...scope.querySelectorAll(selector)];
const POSTURE = { strong: "Strong", good: "Good", needs_attention: "Needs attention", weak: "Weak", critical: "Critical" };

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

const store = {
  read(key, fallback) {
    try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch (_) { return fallback; }
  },
  write(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (_) { /* private mode or full */ }
  },
};

/* ---- Theme ---- */

const themeButton = $("[data-theme-toggle]");
if (themeButton) {
  const dark = () => {
    const chosen = document.documentElement.dataset.theme;
    return chosen ? chosen === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  };
  const label = () => { themeButton.textContent = dark() ? "Light theme" : "Dark theme"; };
  label();
  themeButton.hidden = false;
  themeButton.addEventListener("click", () => {
    const next = dark() ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch (_) { /* applies to this page only */ }
    label();
  });
}

/* ---- Copy ---- */

for (const button of $$("[data-copy], [data-copy-from]")) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    const source = button.dataset.copyFrom ? document.getElementById(button.dataset.copyFrom).textContent : button.dataset.copy;
    const text = source === "" ? location.href : source;
    const before = button.textContent;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied";
    } catch (_) {
      button.textContent = "Copying is blocked";
    }
    setTimeout(() => { button.textContent = before; }, 1800);
  });
}

for (const button of $$("[data-print]")) {
  button.hidden = false;
  button.addEventListener("click", () => {
    $$(".finding details").forEach((details) => { details.open = true; });
    print();
  });
}

for (const form of $$("form[data-confirm]")) {
  form.addEventListener("submit", (event) => { if (!confirm(form.dataset.confirm)) event.preventDefault(); });
}

/* ---- Live engine, shared by the home page and the audit form ---- */

async function knowledge() {
  const response = await fetch(document.body.dataset.rules);
  if (!response.ok) throw new Error(`rules: ${response.status}`);
  return response.json();
}

function pathNode(kb, steps) {
  const list = el("ol", { class: "path" });
  list.append(el("li", {}, el("span", { class: "reach" }, kb.places.internet)));
  for (const step of steps) {
    list.append(el("li", {}, el("span", { class: "how" }, step.label), el("span", { class: "reach" }, kb.places[step.to])));
  }
  return list;
}

const demo = $("[data-demo]");
if (demo) {
  knowledge().then((kb) => {
    const output = $("[data-demo-output]", demo);
    const fixed = JSON.parse(demo.dataset.demo);
    const update = () => {
      const facts = { ...fixed };
      for (const input of $$("input", demo)) facts[input.name] = input.checked;
      const path = engine.shortestPath(kb, facts, "root");
      const { risks, score } = engine.audit(kb, facts);
      const counted = `${risks.length} ${risks.length === 1 ? "finding" : "findings"}, score ${score} of 100`;
      output.replaceChildren(
        ...(path
          ? [el("h2", {}, path.length === 1 ? "One move to full control" : `${path.length} moves to full control`), pathNode(kb, path)]
          : [el("h2", {}, "No way to full control from these facts"),
             el("p", {}, risks.length ? "What is left does not chain into a takeover." : "Nothing here raises a risk.")]),
        el("p", { class: "soft" }, counted));
    };
    demo.addEventListener("change", update);
    update();
  }).catch(() => { /* the server-rendered example stays */ });
}

const auditForm = $("[data-audit]");
if (auditForm) {
  const answers = () => {
    const facts = {};
    for (const input of $$("input[type=radio]:checked:enabled", auditForm)) {
      if (input.value !== "unknown") facts[input.name] = input.value === "true";
    }
    return facts;
  };

  // Follow-up questions make no sense once their subject is ruled out.
  // A disabled fieldset is neither counted here nor sent with the form.
  const follow = () => {
    const facts = answers();
    for (const question of $$("[data-depends]", auditForm)) {
      question.hidden = facts[question.dataset.depends] === false;
      question.disabled = question.hidden;
    }
  };
  follow();
  auditForm.addEventListener("change", follow);

  knowledge().then((kb) => {
    const update = () => {
      const facts = answers();
      const { risks, score, posture } = engine.audit(kb, facts);
      const worst = engine.worstScore(kb, facts);
      const count = Object.keys(facts).length;
      const summary = count === 0 ? "No answers yet" : POSTURE[posture];
      $$("[data-score]").forEach((node) => { node.textContent = count === 0 ? "–" : score; });
      $$("[data-posture]").forEach((node) => { node.textContent = summary; });
      $("[data-answered]").textContent = worst < score
        ? `${count} of ${kb.facts.length} answered. The rest could bring it down to ${worst}.`
        : `${count} of ${kb.facts.length} answered.`;
      $(".live .sure").setAttribute("width", count === 0 ? 0 : worst);
      const unsure = $(".live .unsure");
      unsure.setAttribute("x", worst);
      unsure.setAttribute("width", score - worst);
      $("[data-findings]").replaceChildren(...risks.map((risk) =>
        el("li", {}, el("span", { class: `sev ${risk.severity}` }, risk.severity), el("span", {}, risk.title))));
    };
    auditForm.addEventListener("change", update);
    update();
    $$("[data-needs-engine]").forEach((node) => { node.hidden = false; });
  }).catch(() => { /* the form still works without the preview */ });
}

/* ---- Reports seen on this device ---- */

const HISTORY = "reports";
const report = $("[data-report]");
if (report) {
  const { code, score } = report.dataset;
  const rest = store.read(HISTORY, []).filter((item) => item.code !== code);
  store.write(HISTORY, [{ code, score: Number(score), at: Date.now() }, ...rest].slice(0, 20));
}

const history = $("[data-history]");
if (history) {
  const valid = /^1[A-Za-z0-9_-]{0,40}$/;
  const items = store.read(HISTORY, []).filter((item) => item && valid.test(item.code));
  if (items.length) {
    const when = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
    $("[data-history-list]", history).append(...items.map((item) => el("li", { class: "row" },
      el("a", { href: `/r/${item.code}` }, when.format(item.at)),
      el("span", {}, `Score ${item.score}`),
      el("a", { href: `/compare?before=${item.code}&after=${items[0].code}` }, "Compare with the latest"))));
    $("[data-history-clear]", history).addEventListener("click", () => { store.write(HISTORY, []); history.hidden = true; });
    history.hidden = false;
  }
}

/* ---- Rule library filter ---- */

const filter = $("[data-filter]");
if (filter) {
  const rows = $$("[data-rule]");
  const count = $("[data-count]");
  const search = $("input", filter);
  const topic = $("select", filter);
  const apply = () => {
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const row of rows) {
      const text = row.textContent.toLowerCase();
      row.hidden = !(words.every((word) => text.includes(word)) && (!topic.value || row.dataset.rule === topic.value));
      if (!row.hidden) shown += 1;
    }
    count.textContent = shown === rows.length ? `${shown} rules` : `${shown} of ${rows.length} rules`;
  };
  filter.hidden = false;
  filter.addEventListener("input", apply);
  filter.addEventListener("submit", (event) => event.preventDefault());
}

/* ---- Config upload stays in the browser until the form is sent ---- */

const file = $("[data-file]");
if (file) {
  file.closest("[hidden]")?.removeAttribute("hidden");
  file.addEventListener("change", async () => {
    const [chosen] = file.files;
    if (chosen && chosen.size <= 65536) $("textarea").value = await chosen.text();
    else if (chosen) alert("The file is larger than 64 KB. Paste the relevant part instead.");
  });
}
