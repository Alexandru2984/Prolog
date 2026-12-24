// The browser engine must agree with Prolog. Usage: node tests/parity.test.js http://127.0.0.1:3050
"use strict";
const assert = require("node:assert/strict");
const engine = require("../public/js/engine.js");
const base = process.argv[2] || "http://127.0.0.1:3050";
const ROUNDS = 28; // the API allows 30 requests a minute

(async () => {
  const kb = await (await fetch(`${base}/api/v1/rules`)).json();
  for (let round = 0; round < ROUNDS; round += 1) {
    const facts = {};
    for (const { name } of kb.facts) {
      const pick = Math.random();
      if (pick < 0.7) facts[name] = pick < 0.35;
    }
    const response = await fetch(`${base}/api/v1/audit`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ facts }),
    });
    assert.equal(response.status, 200);
    const server = await response.json();
    const local = engine.audit(kb, facts);
    assert.deepEqual(local.risks.map((r) => r.id), server.risks.map((r) => r.id));
    assert.equal(local.score, server.score);
    assert.equal(local.posture, server.posture);
    assert.equal(engine.worstScore(kb, facts), server.worst_score);
    const routes = server.attack_paths.filter((p) => p.goal === "root").map((p) => p.steps.length);
    const local_route = engine.shortestPath(kb, facts, "root");
    assert.equal(local_route ? local_route.length : null, routes.length ? Math.min(...routes) : null);
  }
  console.log(`${ROUNDS} random audits agree`);
})().catch((error) => { console.error(error.message); process.exit(1); });
