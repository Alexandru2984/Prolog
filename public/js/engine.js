// The same inference as src/audit_engine.pl and src/attack_paths.pl, run on the
// rule base served by /api/v1/rules. tests/parity.test.js holds the two equal.
(function (root) {
  "use strict";
  const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

  const holds = (conditions, facts) => conditions.every(([name, value]) => facts[name] === value);

  // facts: { name: true | false }; a missing name means unknown.
  function audit(kb, facts) {
    const fired = kb.rules.filter((rule) => holds(rule.conditions, facts));
    const ids = new Set(fired.map((rule) => rule.id));
    const hidden = new Set(kb.supersedes.filter(([specific]) => ids.has(specific)).map(([, general]) => general));
    const risks = fired
      .filter((rule) => !hidden.has(rule.id))
      .sort((a, b) => RANK[b.severity] - RANK[a.severity] || (a.id < b.id ? -1 : 1));
    const lost = risks.reduce((sum, rule) => sum + kb.penalties[rule.severity], 0);
    const score = Math.max(0, 100 - lost);
    const posture = kb.postures.find(([minimum]) => score >= minimum)[1];
    return { risks, score, posture };
  }

  function worstScore(kb, facts) {
    const assumed = {};
    for (const fact of kb.facts) assumed[fact.name] = fact.name in facts ? facts[fact.name] : fact.worst;
    return audit(kb, assumed).score;
  }

  // Shortest route from the internet to a place, breadth first in rule order.
  function shortestPath(kb, facts, goal) {
    const open = kb.steps.filter((step) => holds(step.conditions, facts));
    const queue = [{ at: "internet", steps: [] }];
    const seen = new Set(["internet"]);
    while (queue.length) {
      const { at, steps } = queue.shift();
      if (at === goal) return steps;
      for (const step of open) {
        if (step.from === at && !seen.has(step.to)) {
          seen.add(step.to);
          queue.push({ at: step.to, steps: steps.concat(step) });
        }
      }
    }
    return null;
  }

  const engine = { audit, worstScore, shortestPath };
  if (typeof module !== "undefined" && module.exports) module.exports = engine;
  else root.engine = engine;
})(typeof self !== "undefined" ? self : this);
