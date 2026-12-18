// Before and after shots of the filter bar change, named for .claude/skills/before-after-screenshots/pair.py.
// Usage: node shoot-pairs.cjs <BEFORE_URL> <AFTER_URL> <OUT_DIR>
// Files: <before|after>-<page>-<state>-<width>.png and checks.json.
// Filters are applied through the UI once on the after side at 1440 (which also proves the controls work);
// every shot then opens the resulting URL query, on both sides.
const { createRequire } = require("module");
const req = createRequire(process.env.WEB_PACKAGE_JSON || "/Users/ilkeryoru/openCompliance/apps/web/package.json");
const { chromium } = req("@playwright/test");
const fs = require("fs");
const path = require("path");

const [BEFORE, AFTER, OUT] = process.argv.slice(2);
if (!BEFORE || !AFTER || !OUT) { console.error("usage: node shoot-pairs.cjs <BEFORE_URL> <AFTER_URL> <OUT_DIR>"); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });
const DATE_CHIP = ".oc-filter-date-trigger:visible";
// facets: [filter label, option text or null for "first option that keeps rows"]; date: preset button.
const ALL_PAGES = [
  { slug: "vulnerabilities", path: "/vulnerabilities", facets: [["Severity", "High"]], date: "Last 30 days", widths: [1440, 360], states: ["rest", "applied", "date-open", "filters-open"] },
  { slug: "changes", path: "/changes", facets: [["State", "Draft"]], date: "This year", widths: [1440, 360], states: ["rest", "applied"] },
  { slug: "settings-activity", path: "/settings/activity", facets: [["Actor", "ilker"]], date: "Last 90 days", widths: [1440, 360], states: ["rest", "applied"] },
  { slug: "controls", path: "/controls", facets: [["Framework", null], ["Owner", null], ["Evidence type", null]], widths: [1440, 360], states: ["rest", "applied"] },
  { slug: "risk-register", path: "/risk-register", facets: [["Owner", null], ["Treatment", null]], widths: [1440, 360], states: ["rest", "applied"] },
  // Two filters at 1100: applied facets should stay in the row.
  { slug: "vulnerabilities", path: "/vulnerabilities", key: "vulnerabilities-two", facets: [["Severity", "High"], ["Status", "Open"]], widths: [1100], states: ["applied"] },
  { slug: "controls", path: "/controls", key: "controls-two", facets: [["Framework", null], ["Owner", null]], widths: [1100], states: ["applied"] },
];
const PAGES = process.env.ONLY ? ALL_PAGES.filter((pg) => process.env.ONLY.split(',').includes(pg.slug)) : ALL_PAGES;
const HEIGHT = (w) => (w < 600 ? 780 : 1000);
const checks = [];
const queries = {};

(async () => {
  const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  const session = async (base, w) => {
    const ctx = await browser.newContext({ viewport: { width: w, height: HEIGHT(w) }, deviceScaleFactor: 2, ...(w < 600 ? { hasTouch: true, isMobile: true } : {}) });
    await ctx.addInitScript(() => localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" })));
    const page = await ctx.newPage();
    const errors = [];
    page.on("console", (m) => { if (m.type() === "error" && !/Loading the font|status of 401/.test(m.text())) errors.push(m.text().slice(0, 300)); });
    page.on("pageerror", (e) => errors.push("pageerror: " + String(e.message).slice(0, 300)));
    await page.goto(base + "/");
    await page.getByText("Operator").first().click();
    await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
    const open = async (p) => {
      await page.mouse.move(1, 1); // no hover state or tooltip left from the last click
      await page.goto(base + p);
      await page.waitForLoadState("networkidle").catch(() => {});
      await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
      await page.waitForTimeout(800);
    };
    return { ctx, page, errors, open };
  };
  const closeOverlays = async (page) => { for (let i = 0; i < 3; i++) { await page.keyboard.press("Escape"); await page.waitForTimeout(150); } };
  const measure = (page) => page.evaluate(() => {
    const bar = document.querySelector(".oc-filter-bar");
    if (!bar) return { bar: false };
    const vis = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
    const r = bar.getBoundingClientRect();
    const controls = [...bar.querySelectorAll('input, button[role="combobox"], .oc-filter-date-trigger, .oc-filter-overflow-trigger, .oc-filter-bar-end button, .astryx-selector')].filter(vis);
    const offscreen = [...bar.querySelectorAll("button, input, .oc-filter-applied > *")].filter(vis).filter((el) => { const b = el.getBoundingClientRect(); return b.right > window.innerWidth + 1 || b.left < -1; })
      .map((el) => (el.innerText || el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.tagName).replace(/\s+/g, " ").trim().slice(0, 40));
    const search = bar.querySelector('input[type="search"], input');
    const end = bar.querySelector(".oc-filter-bar-end");
    const applied = bar.querySelector(".oc-filter-applied");
    const panel = document.querySelector(".oc-filter-date-panel");
    const pr = panel && panel.getBoundingClientRect();
    return {
      bar: true, height: Math.round(r.height), width: Math.round(r.width),
      pageScrollsSideways: document.documentElement.scrollWidth > window.innerWidth + 1,
      barScrollsSideways: bar.scrollWidth > bar.clientWidth + 1,
      offscreenControls: [...new Set(offscreen)],
      controlHeights: [...new Set(controls.map((el) => Math.round(el.getBoundingClientRect().height)))].sort((a, b) => a - b),
      sortOnSearchLine: search && end && vis(end) ? Math.abs(search.getBoundingClientRect().top - end.getBoundingClientRect().top) < 24 : null,
      filtersButton: (bar.querySelector(".oc-filter-overflow-trigger")?.innerText || "").replace(/\s+/g, " ").trim() || null,
      appliedTokens: applied && vis(applied) ? [...applied.children].map((el) => (el.innerText || "").replace(/\s+/g, " ").trim()).filter(Boolean) : null,
      appliedLines: applied && vis(applied) ? new Set([...applied.children].filter(vis).map((el) => Math.round(el.getBoundingClientRect().top))).size : null,
      rowLines: new Set([...bar.querySelectorAll('.oc-filter-bar-item, .oc-filter-bar-end')].filter(vis).filter((el) => !el.closest(".oc-filter-applied")).map((el) => Math.round((el.getBoundingClientRect().top + el.getBoundingClientRect().bottom) / 16))).size,
      endLines: end && vis(end) ? new Set([...end.children].filter(vis).map((el) => Math.round((el.getBoundingClientRect().top + el.getBoundingClientRect().bottom) / 16))).size : null,
      tabsCentre: (() => { const t = document.querySelector('.oc-view-tabs > .oc-area-nav'); if (!t || !vis(t)) return null; const b = t.getBoundingClientRect(); return Math.round((b.top + b.bottom) / 2 * 10) / 10; })(),
      searchCentre: search ? Math.round((search.getBoundingClientRect().top + search.getBoundingClientRect().bottom) / 2 * 10) / 10 : null,
      rowLabels: [...bar.querySelectorAll('.oc-filter-bar-item[data-oc-filter-slot="filter"]')].filter(vis).map((el) => (el.innerText || "").replace(/\s+/g, " ").trim()),
      endText: (end?.innerText || "").replace(/\s+/g, " ").trim(),
      datePanel: pr ? { left: Math.round(pr.left), right: Math.round(pr.right), top: Math.round(pr.top), bottom: Math.round(pr.bottom), outside: pr.left < 0 || pr.top < 0 || pr.right > window.innerWidth || pr.bottom > window.innerHeight } : null,
    };
  });
  const shoot = async (s, side, pg, state, w, note) => {
    const file = `${side}-${pg.key || pg.slug}-${state}-${w}.png`.replace("-two-applied-", "-two-filters-");
    await s.page.screenshot({ path: path.join(OUT, file) });
    const m = await measure(s.page);
    checks.push({ file, side, page: pg.key || pg.slug, state, width: w, url: s.page.url().replace(/^https?:\/\/[^/]+/, ""), note: note || undefined, ...m, consoleErrors: s.errors.splice(0) });
    console.log("shot", file, m.bar ? `h=${m.height}` : "NO BAR", note ? `(${note})` : "", m.pageScrollsSideways ? "PAGE-SCROLLS" : "", m.offscreenControls && m.offscreenControls.length ? "OFFSCREEN" : "", m.datePanel && m.datePanel.outside ? "PANEL-OUTSIDE" : "");
  };

  // 1. Apply through the UI on the after side at 1440 and keep each query.
  {
    const s = await session(AFTER, 1440);
    for (const pg of PAGES) {
      const key = pg.key || pg.slug;
      let log = [];
      for (let attempt = 0; attempt < 5; attempt++) {
        log = attempt ? [`attempt ${attempt + 1}`] : [];
        try {
          await s.open(pg.path);
          for (const [label, value] of pg.facets) {
            let box = s.page.locator(".oc-filter-bar").getByRole("combobox", { name: label }).first();
            // A searchable filter (Actor) is a plain button that opens a listbox.
            if (!(await box.isVisible().catch(() => false))) box = s.page.locator('.oc-filter-bar-item[data-oc-filter-slot="filter"]').filter({ hasText: label }).locator('button[aria-haspopup="listbox"]').first();
            let where = "row";
            if (!(await box.isVisible().catch(() => false))) {
              await s.page.locator(".oc-filter-overflow-trigger:visible").first().click();
              await s.page.waitForTimeout(400);
              box = s.page.locator(".oc-filter-popover").getByRole("combobox", { name: label }).first();
              where = "Filters popover";
            }
            await box.click();
            await s.page.waitForTimeout(500);
            const options = s.page.locator('[role="option"]:visible');
            const option = value ? s.page.getByRole("option", { name: value, exact: true }).locator("visible=true").first() : options.nth(Math.min(attempt, (await options.count()) - 1));
            const text = (await option.innerText()).replace(/\s+/g, " ").trim();
            await option.click();
            await s.page.waitForTimeout(500);
            await closeOverlays(s.page);
            log.push(`${label} = ${text} (from the ${where})`);
          }
          if (pg.date) {
            let chip = s.page.locator(".oc-filter-bar").locator(DATE_CHIP).first();
            let where = "row";
            if (!(await chip.isVisible().catch(() => false))) {
              await s.page.locator(".oc-filter-overflow-trigger:visible").first().click();
              await s.page.waitForTimeout(400);
              chip = s.page.locator(".oc-filter-popover").locator(DATE_CHIP).first();
              where = "Filters popover";
            }
            await chip.click();
            await s.page.waitForTimeout(500);
            await s.page.locator(".oc-filter-date-presets").getByRole("button", { name: pg.date, exact: true }).click();
            await s.page.waitForTimeout(900);
            await closeOverlays(s.page);
            log.push(`date = ${pg.date} (chip in the ${where})`);
          }
          await s.page.waitForTimeout(400);
          queries[key] = new URL(s.page.url()).search;
          const end = (await measure(s.page)).endText || "";
          log.push(`count: ${end}`);
          console.log("applied", key, queries[key], "|", log.join("; "));
          if (!/^(0\b|No\b)/i.test(end) || pg.facets.every(([, v]) => v)) break;
        } catch (e) {
          queries[key] = new URL(s.page.url()).search;
          log.push("FAILED: " + e.message.split("\n")[0]);
          console.log("APPLY FAIL", key, e.message.split("\n")[0], "|", log.join("; "));
          await closeOverlays(s.page);
          break;
        }
      }
      checks.push({ step: "apply-through-ui", page: key, side: "after", width: 1440, query: queries[key], log, consoleErrors: s.errors.splice(0) });
    }
    await s.ctx.close();
  }

  // 2. Both sides, every width.
  for (const [side, base] of [["before", BEFORE], ["after", AFTER]]) {
    for (const w of [1440, 360, 1100]) {
      const pages = PAGES.filter((pg) => pg.widths.includes(w));
      if (!pages.length) continue;
      const s = await session(base, w);
      for (const pg of pages) {
        const key = pg.key || pg.slug;
        for (const state of pg.states) {
          try {
            if (state === "rest") { await s.open(pg.path); await shoot(s, side, pg, state, w); }
            if (state === "applied") { await s.open(pg.path + (queries[key] || "")); await shoot(s, side, pg, state, w); }
            if (state === "filters-open") {
              if (w !== 360) continue;
              await s.open(pg.path + (queries[key] || ""));
              await s.page.locator(".oc-filter-overflow-trigger:visible").first().click();
              await s.page.waitForTimeout(600);
              await shoot(s, side, pg, state, w, "Filters popover, filters applied");
              await closeOverlays(s.page);
            }
            if (state === "date-open") {
              await s.open(pg.path);
              let note = "";
              const inBar = side === "after" ? s.page.locator(".oc-filter-bar").locator(DATE_CHIP).first() : s.page.locator('.oc-filter-bar button[aria-label="Open calendar"]:visible').first();
              let target = inBar;
              if (!(await inBar.isVisible().catch(() => false))) {
                await s.page.locator(".oc-filter-overflow-trigger:visible").first().click();
                await s.page.waitForTimeout(500);
                target = side === "after" ? s.page.locator(DATE_CHIP).first() : s.page.locator('.oc-filter-popover button[aria-label="Open calendar"]:visible, .oc-filter-popover input[type="date"]:visible').first();
                note = "date control is inside the Filters popover; ";
              }
              if (await target.count()) { await target.click(); note += side === "after" ? "date chip's panel" : "first date field opened"; }
              else note += "no date control found to open";
              await s.page.waitForTimeout(800);
              await shoot(s, side, pg, state, w, note);
              await closeOverlays(s.page);
            }
          } catch (e) {
            checks.push({ file: null, side, page: key, state, width: w, failed: e.message.split("\n")[0], consoleErrors: s.errors.splice(0) });
            console.log("FAIL", side, key, state, w, e.message.split("\n")[0]);
            await closeOverlays(s.page).catch(() => {});
          }
        }
      }
      await s.ctx.close();
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, "checks.json"), JSON.stringify({ before: BEFORE, after: AFTER, shotAt: new Date().toISOString(), queries, checks }, null, 2) + "\n");
  console.log("done", checks.filter((c) => c.file).length, "shots");
})().catch((e) => { console.error(e); process.exit(1); });
