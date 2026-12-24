// What visitors do, in a real browser at desktop and phone width.
// Usage: node tests/browser/browser.test.js http://127.0.0.1:3050
// Uses the installed Google Chrome, or the browser named in CHROME.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright-core");

const base = process.argv[2] || "http://127.0.0.1:3050";
const REPORT = "/r/1mWVWmpmqZZVVaalZ";

// Nginx adds the policy in production, so the pages are tested under that one.
const nginx = fs.readFileSync(path.join(__dirname, "../../scripts/nginx-prolog.micutu.com.conf"), "utf8");
const policy = nginx.match(/Content-Security-Policy "([^"]+)"/)[1].replace("; upgrade-insecure-requests", "");

const headerOnOneRow = (page) => page.evaluate(() => {
  const top = (selector) => document.querySelector(selector).getBoundingClientRect().top;
  return Math.abs(top(".brand") - top(".site-tools")) < 12;
});
const romanianFontLoaded = (page) => page.evaluate(async () => {
  await document.fonts.ready;
  return [...document.fonts].some((font) => font.status === "loaded" && font.unicodeRange.startsWith("U+100"));
});
const answer = (page, fact, value) => page.click(`#${fact} label:has([value=${value}])`);
const demoReady = (page) => page.waitForFunction(() => document.querySelector("[data-demo-output] .soft"));
const previewReady = (page) => page.waitForFunction(() => !document.querySelector(".live-wrap").hidden);

const scenarios = {
  async demo(page) {
    await page.goto(`${base}/`);
    await demoReady(page);
    const output = () => page.textContent("[data-demo-output]");
    assert.match(await output(), /2 moves to full control/);
    await page.click("label:has([name=docker_socket_mounted])");
    assert.doesNotMatch(await output(), /2 moves to full control/);
    await page.focus("[name=docker_socket_mounted]");
    await page.keyboard.press("Space");
    assert.match(await output(), /2 moves to full control/);
  },

  async audit(page) {
    await page.goto(`${base}/audit`);
    await previewReady(page);
    await answer(page, "docker_in_use", true);
    await answer(page, "docker_socket_mounted", true);
    assert.match(await page.textContent("[data-findings]"), /controls Docker/);
    await answer(page, "docker_in_use", false);
    assert.equal(await page.isVisible("#docker_socket_mounted"), false);
    assert.doesNotMatch(await page.textContent("[data-findings]"), /controls Docker/);
    await answer(page, "https_enabled", false);
    const score = await page.textContent(".live [data-score]");
    await page.click("main button[type=submit]");
    await page.waitForURL("**/r/*");
    assert.equal(await page.textContent(".score-number"), score);
    assert.doesNotMatch(await page.textContent("main"), /controls Docker/);
    await page.click("text=Change answers");
    await page.waitForURL("**/audit?code=*");
    assert.equal(await page.isChecked("#https_enabled [value=false]"), true);
  },

  async history(page) {
    await page.goto(`${base}/r/1AAAAAAAAAAAAAR`);
    await page.goto(base + REPORT);
    await page.goto(`${base}/compare`);
    assert.equal(await page.locator("[data-history-list] li").count(), 2);
    await page.click("[data-history-clear]");
    await page.reload();
    assert.equal(await page.isVisible("[data-history]"), false);
  },

  async rules(page) {
    await page.goto(`${base}/rules`);
    const all = await page.locator("[data-rule]").count();
    const visible = () => page.locator("[data-rule]:visible").count();
    await page.fill("#find", "docker");
    const found = await visible();
    assert.ok(found > 1 && found < all, `${found} of ${all}`);
    assert.equal(await page.textContent("[data-count]"), `${found} of ${all} rules`);
    await page.fill("#find", "");
    await page.selectOption("#topic", { index: 1 });
    assert.ok(await visible() < all);
  },

  async theme(page) {
    await page.goto(`${base}/`);
    const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    const light = await background();
    await page.click("[data-theme-toggle]");
    const dark = await background();
    assert.notEqual(light, dark);
    await page.reload();
    assert.equal(await background(), dark);
    assert.equal(await page.textContent("[data-theme-toggle]"), "Light theme");
  },

  async keyboard(page) {
    await page.goto(`${base}/`);
    await page.keyboard.press("Tab");
    assert.deepEqual(await page.evaluate(() => {
      const box = document.activeElement.getBoundingClientRect();
      return [document.activeElement.className, box.top >= 0 && box.left >= 0 && box.width > 40];
    }), ["skip", true]);
    await page.keyboard.press("Tab");
    assert.notEqual(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), "none");
  },

  async copy(page, context) {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.goto(base + REPORT);
    await page.click("[data-copy]");
    await page.waitForFunction(() => document.querySelector("[data-copy]").textContent === "Copied");
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), base + REPORT);
  },

  async file(page) {
    await page.goto(`${base}/analyze`);
    await page.setInputFiles("[data-file]", {
      name: "sshd_config", mimeType: "text/plain", buffer: Buffer.from("PermitRootLogin yes\nPasswordAuthentication yes\n"),
    });
    await page.waitForFunction(() => document.querySelector("textarea").value.includes("PermitRootLogin"));
    await page.click("main button[type=submit]");
    await page.click("text=Continue with the audit");
    await page.waitForURL("**/audit?*");
    assert.equal(await page.isChecked("#ssh_root_login_enabled [value=true]"), true);
  },

  async romanian(page) {
    await page.goto(`${base}/ro/`);
    await demoReady(page);
    assert.match(await page.textContent("[data-demo-output]"), /2 pași până la control total.*2 probleme, scor 70 din 100/s);
    await page.goto(`${base}/ro/audit`);
    await previewReady(page);
    await answer(page, "https_enabled", false);
    await answer(page, "public_app", true);
    assert.match(await page.textContent("[data-findings]"), /ridicat|critic/);
    assert.match(await page.textContent("[data-answered]"), /2 din \d+ cu răspuns/);
    await page.click("main button[type=submit]");
    await page.waitForURL("**/ro/r/*");
    const report = page.url().replace(`${base}/ro`, "");
    await page.click(".language-switch");
    await page.waitForURL(base + report);
    assert.equal(await page.getAttribute("html", "lang"), "en");
    await page.goto(`${base}/ro/compare`);
    assert.equal(await page.getAttribute("[data-history-list] a", "href"), `/ro${report}`);
    await page.goto(`${base}/ro/rules`);
    await page.fill("#find", "cookie");
    assert.match(await page.textContent("[data-count]"), /^\d+ din \d+ de reguli$/);
    await page.click("[data-theme-toggle]");
    assert.equal(await page.textContent("[data-theme-toggle]"), "Mod luminos");
  },

  async header(page) {
    for (const [address, romanian] of [["/", false], ["/ro/rules", true]]) {
      await page.goto(base + address);
      assert.equal(await headerOnOneRow(page), true, `header on one row: ${address}`);
      assert.equal(await romanianFontLoaded(page), romanian, `Romanian font only where needed: ${address}`);
      const spare = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      assert.ok(spare <= 0, `no sideways scrolling: ${address}`);
    }
  },

  async withoutScripts(page) {
    await page.goto(`${base}/audit`);
    await answer(page, "debug_mode_enabled", true);
    await answer(page, "public_app", true);
    await page.click("main button[type=submit]");
    await page.waitForURL("**/r/*");
    assert.match(await page.textContent("main"), /Debug mode is on in public/);
  },
};

async function run(browser, name, width, height) {
  const phone = width < 500;
  const context = await browser.newContext({
    viewport: { width, height }, isMobile: phone, hasTouch: phone,
    reducedMotion: "reduce", javaScriptEnabled: name !== "withoutScripts",
  });
  context.setDefaultTimeout(10000);
  await context.route("**/*", async (route) => {
    // The server closes idle connections quickly; a reused one could be gone.
    const headers = { ...route.request().headers(), connection: "close" };
    const response = await route.fetch({ maxRedirects: 0, headers });
    await route.fulfill({ response, headers: { ...response.headers(), "content-security-policy": policy } });
  });
  const page = await context.newPage();
  const errors = [];
  page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
  page.on("pageerror", (error) => errors.push(String(error)));
  try {
    await scenarios[name](page, context);
    assert.deepEqual(errors, [], "browser console");
    console.log(`ok   ${name} ${width}`);
    return true;
  } catch (error) {
    console.log(`FAIL ${name} ${width}\n${error.message}\nconsole: ${errors.join("\n") || "nothing"}`);
    return false;
  } finally {
    await context.unrouteAll({ behavior: "ignoreErrors" });
    await context.close();
  }
}

(async () => {
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: "chrome" });
  const results = [];
  for (const [width, height] of [[1360, 860], [360, 740]]) {
    results.push(...await Promise.all(Object.keys(scenarios).map((name) => run(browser, name, width, height))));
  }
  await browser.close();
  const failed = results.filter((passed) => !passed).length;
  console.log(`${results.length - failed} of ${results.length} browser scenarios pass`);
  process.exitCode = failed ? 1 : 0;
})();
