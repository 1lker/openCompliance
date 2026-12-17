// Screenshots of the four filter bar directions (prototype) next to main, in three states.
// Usage: node shoot-options.cjs <PROTO_URL> <MAIN_URL> <OUT_DIR> [variants, e.g. a,main]
// Files: <page>-<variant>-<width>-<rest|applied|open|date>.png, plus checks.json (what each shot measured and logged).
// The prototype reads localStorage "oc-fbar" (a|b|c|d) once at page load.
// Filters are applied through the UI once (variant a, 1440); every other shot opens the resulting URL query.
const { createRequire } = require("module");
const req = createRequire(process.env.WEB_PACKAGE_JSON || "/Users/ilkeryoru/openCompliance/apps/web/package.json");
const { chromium } = req("@playwright/test");
const fs = require("fs");
const path = require("path");

const [PROTO, MAIN, OUT, ONLY] = process.argv.slice(2);
if (!PROTO || !MAIN || !OUT) { console.error("usage: node shoot-options.cjs <PROTO_URL> <MAIN_URL> <OUT_DIR> [variants]"); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });
const SIZES = [[1440, 900], [360, 800]];
const VARIANTS = (ONLY ? ONLY.split(",") : ["a", "b", "c", "d", "main"]);
// facets: filter labels to pick a value in (null value = the first option). date: [chip label, presets to apply].
// hasDate without date: the page has a date range chip but no preset is applied (every preset empties /changes).
const PAGES = [
  { slug: "vulnerabilities", path: "/vulnerabilities", facets: [["Severity", "High"]], date: ["Found", "Last 30 days", "This year"], hasDate: true },
  { slug: "controls", path: "/controls", facets: [[0, null], [1, null]] },
  { slug: "changes", path: "/changes", facets: [[0, null]], hasDate: true },
  { slug: "risk-register", path: "/risk-register", facets: [[0, null], [1, null]] },
  { slug: "settings-activity", path: "/settings/activity", facets: [["Record type", null]], date: ["Date", "Last 90 days"], hasDate: true },
];
const DATE_CHIP = '.oc-filter-date-trigger:visible';

const checks = [];
const queries = {};

(async () => {
  const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  const session = async (base, variant, w, h) => {
    // 360 is a phone: touch and mobile, so adaptive popovers behave as on one.
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2, ...(w < 600 ? { hasTouch: true, isMobile: true } : {}) });
    await ctx.addInitScript((v) => {
      localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" }));
      if (v !== "main") localStorage.setItem("oc-fbar", v);
    }, variant);
    const page = await ctx.newPage();
    const errors = [];
    page.on("console", (m) => { if (m.type() === "error" && !/Loading the font|status of 401/.test(m.text())) errors.push(m.text().slice(0, 300)); });
    page.on("pageerror", (e) => errors.push("pageerror: " + String(e.message).slice(0, 300)));
    await page.goto(base + "/");
    await page.getByText("Operator").first().click();
    await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
    const open = async (p) => {
      // Park the pointer in the corner: left where the last click was, it shows a hover state or a tooltip in the next shot.
      await page.mouse.move(1, 1);
      await page.goto(base + p);
      await page.waitForLoadState("networkidle").catch(() => {});
      await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
      await page.waitForTimeout(800);
    };
    return { ctx, page, errors, open };
  };
  const closeOverlays = async (page) => {
    for (let i = 0; i < 3; i++) { await page.keyboard.press("Escape"); await page.waitForTimeout(150); }
  };
  // What the bar looks like in numbers: its size, whether the page or the bar overflows sideways, clipped controls.
  const measure = (page) => page.evaluate(() => {
    const bar = document.querySelector(".oc-filter-bar");
    if (!bar) return { bar: false };
    const r = bar.getBoundingClientRect();
    const clipped = [...bar.querySelectorAll("button, input, .astryx-token, .oc-filter-bar-item")].filter((el) => {
      const b = el.getBoundingClientRect();
      return b.width > 0 && (b.right > window.innerWidth + 1 || b.left < -1);
    }).map((el) => (el.innerText || el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.tagName).replace(/\s+/g, " ").trim().slice(0, 40));
    const truncated = [...bar.querySelectorAll("button, .astryx-token, span")].filter((el) => el.children.length === 0 && el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0 && getComputedStyle(el).overflow !== "visible")
      .map((el) => (el.innerText || "").trim().slice(0, 40)).filter(Boolean);
    return {
      bar: true, variant: bar.getAttribute("data-variant"), height: Math.round(r.height), width: Math.round(r.width),
      pageScrollsSideways: document.documentElement.scrollWidth > window.innerWidth + 1,
      barScrollsSideways: bar.scrollWidth > bar.clientWidth + 1,
      offscreenControls: [...new Set(clipped)], truncatedText: [...new Set(truncated)],
      endText: (bar.querySelector(".oc-filter-bar-end")?.innerText || "").replace(/\s+/g, " ").trim(),
    };
  });
  const shoot = async (s, file, extra) => {
    await s.page.screenshot({ path: path.join(OUT, file) });
    const m = await measure(s.page);
    checks.push({ file, url: s.page.url().replace(/^https?:\/\/[^/]+/, ""), ...m, ...extra, consoleErrors: s.errors.splice(0) });
    console.log("shot", file, m.bar ? `h=${m.height}${m.pageScrollsSideways ? " PAGE-SCROLLS" : ""}${m.offscreenControls.length ? " OFFSCREEN" : ""}` : "NO BAR", extra && extra.note ? `(${extra.note})` : "");
  };

  // 1. Apply the filters through the UI in variant a at 1440 and keep each page's query.
  {
    const s = await session(PROTO, "a", 1440, 900);
    for (const pg of PAGES) {
      let log = [];
      // A page whose list comes out empty is tried again with the next option of its open-choice filters.
      for (let attempt = 0; attempt < 5; attempt++) {
      log = attempt ? [`attempt ${attempt + 1}`] : [];
      try {
        await s.open(pg.path);
        const pickFacet = async (which, value) => {
          let box = typeof which === "number"
            ? s.page.locator('.oc-filter-bar-item[data-oc-filter-slot="filter"]').nth(which).locator('[role="combobox"]').first()
            : s.page.locator(".oc-filter-bar").getByRole("combobox", { name: which }).first();
          if (!(await box.isVisible().catch(() => false))) {
            await s.page.locator(".oc-filter-overflow-trigger:visible").first().click();
            await s.page.waitForTimeout(400);
            box = s.page.locator(".oc-filter-popover").getByRole("combobox", { name: which }).first();
            log.push(`${which}: in the Filters popover`);
          }
          await box.click();
          await s.page.waitForTimeout(400);
          const options = s.page.locator('[role="option"]:visible');
          const option = value ? s.page.getByRole("option", { name: value, exact: true }).locator("visible=true").first() : options.nth(Math.min(attempt, (await options.count()) - 1));
          const text = (await option.innerText()).replace(/\s+/g, " ").trim();
          await option.click();
          await s.page.waitForTimeout(500);
          await closeOverlays(s.page);
          log.push(`facet ${which} = ${text}`);
        };
        for (const [which, value] of pg.facets) await pickFacet(which, value);
        if (pg.date) {
          const [, ...presets] = pg.date;
          for (const preset of presets) {
            let chip = s.page.locator(".oc-filter-bar").locator(DATE_CHIP).first();
            if (!(await chip.isVisible().catch(() => false))) {
              await s.page.locator(".oc-filter-overflow-trigger:visible").first().click();
              await s.page.waitForTimeout(400);
              chip = s.page.locator(".oc-filter-popover").locator(DATE_CHIP).first();
              log.push("date chip: in the Filters popover");
            }
            await chip.click();
            await s.page.waitForTimeout(500);
            await s.page.locator(".oc-filter-date-presets").getByRole("button", { name: preset, exact: true }).click();
            await s.page.waitForTimeout(900);
            await closeOverlays(s.page);
            log.push(`date = ${preset}`);
            const m = await measure(s.page);
            if (!/^(0\b|No\b)/i.test(m.endText || "")) break;
            log.push(`list empty with ${preset} (${m.endText})`);
          }
        }
        await s.page.waitForTimeout(400);
        queries[pg.slug] = new URL(s.page.url()).search;
        console.log("applied", pg.slug, queries[pg.slug], "|", log.join("; "));
        const end = (await measure(s.page)).endText || "";
        if (!/^(0\b|No\b)/i.test(end) || pg.facets.every(([, v]) => v)) break;
        console.log("  empty list, next option", end);
      } catch (e) {
        queries[pg.slug] = new URL(s.page.url()).search;
        console.log("APPLY FAIL", pg.slug, e.message.split("\n")[0], "| so far:", log.join("; "), "| query:", queries[pg.slug]);
        log.push("FAILED: " + e.message.split("\n")[0]);
        await closeOverlays(s.page);
        break;
      }
      }
      checks.push({ step: "apply-through-ui", page: pg.slug, variant: "a", width: 1440, query: queries[pg.slug], log, consoleErrors: s.errors.splice(0) });
    }
    await s.ctx.close();
  }

  // 2. Every variant and width: rest, applied (by URL), open.
  for (const variant of VARIANTS) {
    for (const [w, h] of SIZES) {
      const s = await session(variant === "main" ? MAIN : PROTO, variant, w, h);
      for (const pg of PAGES) {
        const stem = `${pg.slug}-${variant}-${w}`;
        try {
          await s.open(pg.path);
          await shoot(s, `${stem}-rest.png`, { page: pg.slug, variant, width: w, state: "rest" });
          await s.open(pg.path + (queries[pg.slug] || ""));
          await shoot(s, `${stem}-applied.png`, { page: pg.slug, variant, width: w, state: "applied" });
          if (variant === "main" && w !== 360) continue;
          // The main filter surface, open.
          let note = "";
          const trigger = s.page.locator(".oc-filter-overflow-trigger:visible").first();
          const dateChip = s.page.locator(".oc-filter-bar").locator(DATE_CHIP).first();
          const firstFacet = s.page.locator('.oc-filter-bar [role="combobox"]:visible').first();
          if (variant === "d") {
            // On a phone the field is a button that opens the search as a dialog.
            const asDialog = s.page.locator('.oc-filter-token-field button[aria-haspopup="dialog"]:visible').first();
            if (await asDialog.count()) { await asDialog.click(); note = "search opened as a dialog (phone)"; }
            else { await s.page.locator(".oc-filter-token-field input:visible").first().click(); note = "search field focused"; }
          } else if (variant === "b" || variant === "main" || (variant === "a" && w === 360)) {
            if (await trigger.count()) { await trigger.click(); note = "Filters popover"; }
            else if (await firstFacet.count()) { await firstFacet.click(); note = "no Filters button: first filter's menu"; }
            else note = "no Filters button and no filter to open";
          } else {
            if (pg.hasDate && !(await dateChip.isVisible().catch(() => false)) && (await trigger.count())) { await trigger.click(); await s.page.waitForTimeout(400); note = "date chip is in the Filters popover; "; }
            const chip = s.page.locator(DATE_CHIP).first();
            if (pg.hasDate && (await chip.isVisible().catch(() => false))) { await chip.click(); note += "date range popover"; }
            else if (await firstFacet.count()) { await firstFacet.click(); note += pg.hasDate ? "date chip not found: first filter's menu" : "no date filter on this page: first filter's menu"; }
            else note += "nothing to open";
          }
          await s.page.waitForTimeout(700);
          await shoot(s, `${stem}-open.png`, { page: pg.slug, variant, width: w, state: "open", note });
          await closeOverlays(s.page);
          // The date range popover open with nothing chosen (a, b, c; pages with a date range).
          if (pg.hasDate && ["a", "b", "c"].includes(variant)) {
            await s.open(pg.path);
            let where = "in the bar";
            let chip = s.page.locator(".oc-filter-bar").locator(DATE_CHIP).first();
            if (!(await chip.isVisible().catch(() => false))) {
              await s.page.locator(".oc-filter-overflow-trigger:visible").first().click();
              await s.page.waitForTimeout(400);
              chip = s.page.locator(DATE_CHIP).first();
              where = "inside the Filters popover";
            }
            await chip.click();
            await s.page.waitForTimeout(700);
            const panel = await s.page.evaluate(() => { const el = document.querySelector(".oc-filter-date-panel"); if (!el) return null; const r = el.getBoundingClientRect(); return { left: Math.round(r.left), right: Math.round(r.right), top: Math.round(r.top), bottom: Math.round(r.bottom), viewport: [window.innerWidth, window.innerHeight] }; });
            await shoot(s, `${stem}-date.png`, { page: pg.slug, variant, width: w, state: "date", note: `date chip ${where}`, datePanel: panel });
            await closeOverlays(s.page);
          }
        } catch (e) {
          checks.push({ file: null, page: pg.slug, variant, width: w, failed: e.message.split("\n")[0], consoleErrors: s.errors.splice(0) });
          console.log("FAIL", stem, e.message.split("\n")[0]);
          await closeOverlays(s.page).catch(() => {});
        }
      }
      await s.ctx.close();
    }
  }
  await browser.close();
  // A run of only some variants keeps the other variants' entries of an earlier run.
  const before = path.join(OUT, "checks.json");
  if (ONLY && fs.existsSync(before)) {
    const old = JSON.parse(fs.readFileSync(before, "utf8"));
    checks.unshift(...old.checks.filter((c) => !c.step && !VARIANTS.includes(c.variant)));
  }
  fs.writeFileSync(path.join(OUT, "checks.json"), JSON.stringify({ proto: PROTO, main: MAIN, shotAt: new Date().toISOString(), queries, checks }, null, 2) + "\n");
  console.log("done", checks.filter((c) => c.file).length, "shots");
})().catch((e) => { console.error(e); process.exit(1); });
