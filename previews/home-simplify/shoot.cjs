// Home and Connectors shots for the "simplify Home" options board.
// Usage: node shoot.cjs <base-url> <out-dir> [localStorageKey=value ...]
//   WEB_PACKAGE_JSON must point at a package.json whose node_modules has @playwright/test.
// Signs in as the example operator, light theme, deviceScaleFactor 2, at 1440x900 and 360x800. Writes
//   home-<w>.png, home-attention-<w>.png, home-failed-<w>.png, home-connections-<w>.png (if the group exists),
//   connectors-<w>.png (every section expanded), connectors-top-<w>.png (first 10 rows) and rows.json
//   (the visible text of those rows, and which titles are cut).
// A localStorage value is stored as given, so pass JSON already encoded: 'some.key={"a":1}'.
const { createRequire } = require("module");
const path = require("path");
const fs = require("fs");
const req = createRequire(process.env.WEB_PACKAGE_JSON || path.resolve(__dirname, "package.json"));
const { chromium } = req("@playwright/test");
const [U, OUT, ...PAIRS] = process.argv.slice(2);
if (!U || !OUT) { console.error("usage: node shoot.cjs <base-url> <out-dir> [key=value ...]"); process.exit(2); }
const storage = { "open-compliance.appearance": JSON.stringify({ mode: "light", accent: "monochrome" }) };
for (const p of PAIRS) { const i = p.indexOf("="); if (i < 1) { console.error("bad pair: " + p); process.exit(2); } storage[p.slice(0, i)] = p.slice(i + 1); }
fs.mkdirSync(OUT, { recursive: true });
const sizes = [[1440, 900], [360, 800]];
const TOP_ROWS = 10;

// The app scrolls inside its own panes: grow the viewport until no pane scrolls, so one shot holds the whole page.
async function grow(page) {
  for (let i = 0; i < 5; i++) {
    const extra = await page.evaluate(() => Math.max(0, ...[...document.querySelectorAll("*")].map((el) => {
      const st = getComputedStyle(el);
      return /(auto|scroll)/.test(st.overflowY) && el.clientHeight > 0 ? el.scrollHeight - el.clientHeight : 0;
    })));
    if (extra <= 1) break;
    const vp = page.viewportSize();
    await page.setViewportSize({ width: vp.width, height: Math.min(vp.height + extra, 8000) });
    await page.waitForTimeout(400);
  }
}
const clean = (s) => s.replace(/\s+/g, " ").trim();
// One row's visible text, and whether its title is cut (ellipsis or line clamp).
const readRows = (rows) => rows.evaluateAll((els) => els.map((el) => {
  const t = (sel) => { const n = el.querySelector(sel); return n ? n.innerText.replace(/\s+/g, " ").trim() : ""; };
  // Cut = the last character of the text lies outside an ancestor that clips (ellipsis or line clamp).
  const cutText = (box) => {
    if (!box) return false;
    const walker = document.createTreeWalker(box, NodeFilter.SHOW_TEXT);
    let last = null;
    for (let n = walker.nextNode(); n; n = walker.nextNode()) if (n.data.trim()) last = n;
    if (!last) return false;
    const range = document.createRange();
    const end = last.data.replace(/\s+$/, "").length;
    range.setStart(last, end - 1); range.setEnd(last, end);
    const c = range.getBoundingClientRect();
    for (let a = last.parentElement; a && a !== el.parentElement; a = a.parentElement) {
      const st = getComputedStyle(a);
      if (st.overflowX === "visible" && st.overflowY === "visible") continue;
      const r = a.getBoundingClientRect();
      if (c.right > r.right + 1 || c.bottom > r.bottom + 1) return true;
    }
    return false;
  };
  const titleBox = el.querySelector(".oc-list-row-title");
  const metaBox = el.querySelector(".oc-list-row-meta");
  return {
    title: t(".oc-list-row-title"), status: t(".oc-list-row-status"), meta: t(".oc-list-row-meta"), date: t(".oc-list-row-date"),
    titleLines: titleBox ? Math.round(titleBox.getBoundingClientRect().height / parseFloat(getComputedStyle(titleBox.querySelector("span, a") || titleBox).lineHeight || "20")) : 0,
    titleTruncated: cutText(titleBox), metaTruncated: cutText(metaBox),
  };
}));

(async () => {
  const browser = await chromium.launch();
  const report = {};
  const failures = [];
  const step = async (name, fn) => { try { await fn(); console.log("shot", name); } catch (e) { failures.push(`${name}: ${e.message.split("\n")[0]}`); console.log("FAIL", name, e.message.split("\n")[0]); } };
  try {
    for (const [w, h] of sizes) {
      const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2 });
      await ctx.addInitScript((kv) => { for (const [k, v] of Object.entries(kv)) localStorage.setItem(k, v); }, storage);
      const page = await ctx.newPage();
      await page.goto(U + "/");
      await page.getByText("Operator").first().click();
      await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
      const r = (report[w] = {});

      // Home
      await page.goto(U + "/");
      await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
      await page.waitForLoadState("networkidle");
      await page.waitForTimeout(800);
      await grow(page);
      await page.mouse.move(0, 0);
      await step(`home-${w}`, () => page.screenshot({ path: `${OUT}/home-${w}.png`, fullPage: true }));
      const panel = page.locator("section.oc-home-stack").filter({ has: page.getByRole("heading", { name: "Needs attention", level: 2 }) });
      await step(`home-attention-${w}`, () => panel.screenshot({ path: `${OUT}/home-attention-${w}.png` }));
      r.attentionGroups = await panel.locator(".oc-home-group").evaluateAll((els) => els.map((el) => ({
        label: el.querySelector(".oc-home-group-head").innerText.replace(/\s+/g, " ").trim(),
        open: el.getAttribute("data-open"), foot: (el.querySelector(".oc-home-group-foot") || { innerText: "" }).innerText.replace(/\s+/g, " ").trim(),
      })));
      for (const [key, label] of [["failed", "Failed checks"], ["connections", "Connections"]]) {
        const group = panel.locator(".oc-home-group").filter({ has: page.locator(".oc-home-group-label", { hasText: new RegExp(`^${label}$`) }) });
        if (!(await group.count())) { r[key] = null; console.log("absent", `home-${key}-${w}`); continue; }
        const trigger = group.locator(".oc-home-group-trigger");
        if ((await trigger.getAttribute("aria-expanded")) === "false") { await trigger.click(); await page.waitForTimeout(500); await grow(page); }
        await step(`home-${key}-${w}`, () => group.screenshot({ path: `${OUT}/home-${key}-${w}.png` }));
        r[key] = {
          heading: clean(await group.locator(".oc-home-group-head").innerText()),
          rows: await readRows(group.locator("li.oc-list-row-item")),
          footer: clean(await group.locator(".oc-home-group-foot").innerText().catch(() => "")),
        };
      }
      await page.setViewportSize({ width: w, height: h });

      // Connectors
      await page.goto(U + "/connectors");
      await page.getByRole("heading", { name: "Connectors", level: 1 }).waitFor({ timeout: 20000 });
      await page.waitForLoadState("networkidle");
      await page.locator("tbody tr").first().waitFor({ timeout: 15000 });
      // Open every collapsed section (not the filter chips and not a row's menu).
      for (let i = 0; i < 12; i++) {
        const closed = page.locator('button[aria-expanded="false"]:not([role="combobox"]):not([aria-haspopup])').filter({ hasNot: page.locator("xpath=ancestor::tr") })
          .locator("xpath=self::*[not(ancestor::tr) and not(ancestor::nav) and not(ancestor::header) and not(ancestor::aside)]");
        const n = await closed.count();
        let clicked = false;
        for (let j = 0; j < n && !clicked; j++) {
          const b = closed.nth(j);
          const box = await b.boundingBox();
          const listTop = (await page.locator("table").first().boundingBox()).y;
          if (box && box.y >= listTop - 80) { await b.click(); clicked = true; await page.waitForTimeout(400); }
        }
        if (!clicked) break;
      }
      await grow(page);
      await page.mouse.move(0, 0);
      await page.locator("h1").first().hover();
      await page.waitForTimeout(500);
      await step(`connectors-${w}`, () => page.screenshot({ path: `${OUT}/connectors-${w}.png`, fullPage: true }));
      const rows = page.locator("tbody tr").filter({ has: page.locator(".oc-list-row-summary") });
      r.connectorCount = await rows.count();
      r.connectorStatuses = await rows.locator(".oc-list-row-status").evaluateAll((els) => {
        const c = {}; for (const e of els) { const k = e.innerText.replace(/\s+/g, " ").trim(); c[k] = (c[k] || 0) + 1; } return c;
      });
      r.connectorSections = await page.locator("table").evaluateAll((ts) => ts.map((t) => `${t.querySelectorAll("tbody tr").length} rows · ${(t.getAttribute("aria-label") || (t.querySelector("caption") || {}).innerText || (t.querySelector("thead") || {}).innerText || "").replace(/\s+/g, " ").trim()}`));
      r.connectorsTop = (await readRows(rows)).slice(0, TOP_ROWS);
      await step(`connectors-top-${w}`, async () => {
        const first = await page.locator("table").first().boundingBox();
        const last = await rows.nth(Math.min(TOP_ROWS, r.connectorCount) - 1).boundingBox();
        // Start a little above the first table so its section heading is in the crop.
        const y = Math.max(0, first.y - 44);
        await page.screenshot({ path: `${OUT}/connectors-top-${w}.png`, clip: { x: first.x, y, width: first.width, height: last.y + last.height - y } });
      });
      await ctx.close();
    }
  } finally { await browser.close(); }
  fs.writeFileSync(`${OUT}/rows.json`, JSON.stringify(report, null, 2) + "\n");
  console.log("wrote", `${OUT}/rows.json`);
  if (failures.length) { console.log("FAILURES\n" + failures.join("\n")); process.exit(1); }
})().catch((e) => { console.error(e); process.exit(1); });
