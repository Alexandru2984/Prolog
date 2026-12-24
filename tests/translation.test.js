// Every text app.js passes to t() or count() has a Romanian version with the same number of values.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ro = require("../public/js/ro.js");

const source = fs.readFileSync(path.join(__dirname, "../public/js/app.js"), "utf8");
const used = new Set([...source.matchAll(/\bt\("((?:[^"\\]|\\.)*)"/g)].map((match) => match[1]));
for (const [, one, many] of source.matchAll(/\bcount\([^,()]+, "([^"]+)", "([^"]+)"\)/g)) used.add(one).add(many);

const values = (text) => text.split("~").length;
for (const text of used) {
  assert.ok(ro.text[text], `no Romanian for: ${text}`);
  assert.equal(values(ro.text[text]), values(text), text);
}
assert.deepEqual(Object.keys(ro.text).filter((text) => !used.has(text)), [], "unused translations");
assert.deepEqual([0, 1, 2, 19, 20, 45, 100, 101, 119, 120].map((n) => ro.count(n, "regulă", "reguli")),
  ["0 reguli", "1 regulă", "2 reguli", "19 reguli", "20 de reguli", "45 de reguli", "100 de reguli", "101 reguli", "119 reguli", "120 de reguli"]);
console.log(`${used.size} browser texts are translated`);
