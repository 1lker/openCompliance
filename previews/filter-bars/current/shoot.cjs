// Baseline screenshots of every list page's filter bar (.oc-filter-bar), with an index.json of measurements.
// Usage: node shoot.cjs <BASE_URL> <OUT_DIR> [slug,slug,...]
//   BASE_URL  exactly the URL the preview was started with, e.g. http://127.0.0.1:4911
//   OUT_DIR   folder for <slug>[-<tab>]-<width>[-filters|-date].png and index.json
//   slugs     optional: only these pages (index.json then holds only them)
// Playwright comes from the web app's node_modules: set WEB_PACKAGE_JSON to another apps/web/package.json if needed.
const { createRequire } = require("module");
const req = createRequire(process.env.WEB_PACKAGE_JSON || "/Users/ilkeryoru/openCompliance/apps/web/package.json");
const { chromium } = req("@playwright/test");
const fs = require("fs");
const path = require("path");

const [BASE, OUT, ONLY] = process.argv.slice(2);
if (!BASE || !OUT) { console.error("usage: node shoot.cjs <BASE_URL> <OUT_DIR> [slugs]"); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });

const PATHS = [
  "/controls", "/evidence", "/tests", "/connectors", "/connectors/assets", "/connectors/coverage",
  "/connectors/prowler-scans", "/vulnerabilities", "/policies", "/people", "/risk-register", "/vendors",
  "/incidents", "/corrective-actions", "/changes", "/access-reviews", "/privacy/processing-activities",
  "/privacy/requests", "/privacy/dpias", "/privacy/transfer-assessments", "/audits/engagements",
  "/audits/findings", "/audits/internal", "/audits/questionnaires", "/inbox", "/my-work", "/trust-center",
  "/frameworks", "/iso-27001", "/applicability-statements", "/governance", "/settings/activity",
  "/settings/members", "/settings/api-tokens", "/settings/evidence-retention", "/settings/program-scope",
  "/settings/notifications",
];
// Record pages: the first row's link on the list page.
const RECORDS = [["control-record", "/controls"], ["policy-record", "/policies"]];
const DATE_PATHS = ["/vulnerabilities", "/changes", "/settings/activity"];
// 1728 is the width of a 16-inch MacBook Pro window: there the bar has room for inline date fields.
// SIZES=1920x1080,2560x1440 in the environment shoots other viewports instead.
const SIZES = process.env.SIZES ? process.env.SIZES.split(",").map((x) => x.split("x").map(Number)) : [[1440, 900], [360, 800], [1728, 1000]];
const TAB = '[role="tab"], [data-tab-value]';

const slugOf = (p) => p.replace(/^\//, "").replace(/[^a-z0-9]+/gi, "-").toLowerCase();
const tabSlug = (t) => t.replace(/\d+\s*$/, "").trim().replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase() || "tab";

// Measures every visible .oc-filter-bar on the page.
const measure = () => {
  const visible = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden"; };
  const label = (el) => {
    const text = (el.innerText || "").replace(/\s+/g, " ").trim();
    if (text) return text;
    const inner = el.querySelector("input, button, [aria-label]");
    return (inner && (inner.getAttribute("placeholder") || inner.getAttribute("aria-label"))) || el.getAttribute("aria-label") || "";
  };
  return [...document.querySelectorAll(".oc-filter-bar")].filter(visible).map((bar) => {
    const items = [...bar.querySelectorAll(".oc-filter-bar-item")].filter(visible);
    const end = bar.querySelector(".oc-filter-bar-end");
    const boxes = items.map((el) => el);
    // The count/sort end counts as a control group of its own when it holds something outside an item.
    if (end && visible(end) && !boxes.some((el) => end.contains(el))) boxes.push(end);
    const rects = boxes.map((el) => { const r = el.getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom), offsetTop: el.offsetTop }; });
    const sorted = [...rects].sort((a, b) => a.top - b.top);
    let lines = 0, lineBottom = -Infinity;
    for (const r of sorted) { if (r.top >= lineBottom - 1) { lines += 1; lineBottom = r.bottom; } else lineBottom = Math.max(lineBottom, r.bottom); }
    const r = bar.getBoundingClientRect();
    const endText = end && visible(end) ? label(end) : "";
    return {
      height: Math.round(r.height * 10) / 10,
      width: Math.round(r.width),
      lines,
      distinctOffsetTops: new Set(rects.map((x) => x.top)).size,
      labels: items.map((el) => `${el.getAttribute("data-oc-filter-slot") || "end"}: ${label(el)}`),
      endText,
      hasFiltersButton: !!bar.querySelector(".oc-filter-overflow-trigger"),
    };
  });
};

(async () => {
  // CHROMIUM_PATH: a Chromium binary, when the installed browsers do not match this Playwright version.
  const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  const shots = [], noBar = [], failures = [];
  const only = ONLY ? ONLY.split(",") : null;
  try {
    for (const [w, h] of SIZES) {
      const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2 });
      await ctx.addInitScript(() => localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" })));
      const page = await ctx.newPage();
      await page.goto(BASE + "/");
      await page.getByText("Operator").first().click();
      await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });

      const settle = async () => {
        await page.waitForLoadState("networkidle").catch(() => {});
        await page.waitForTimeout(600);
      };
      const open = async (p) => {
        await page.goto(BASE + p);
        await settle();
        await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
        await page.waitForTimeout(300);
      };
      // Saves a shot when a filter bar shows. Returns true when one did.
      const capture = async (slug, p, tab) => {
        const bars0 = await page.evaluate(measure);
        if (!bars0.length) return false;
        await page.locator(".oc-filter-bar").first().scrollIntoViewIfNeeded().catch(() => {});
        await page.waitForTimeout(150);
        const bars = await page.evaluate(measure);
        const stem = `${slug}${tab ? "-" + tabSlug(tab) : ""}-${w}`;
        const record = (file, variant, extra) => shots.push({
          file, path: p, url: page.url().replace(BASE, ""), tab: tab || null, width: w, variant,
          height: bars[0].height, lines: bars[0].lines, labels: bars[0].labels, endText: bars[0].endText,
          bars, ...extra,
        });
        await page.screenshot({ path: path.join(OUT, `${stem}.png`) });
        record(`${stem}.png`, null);
        console.log("shot", stem, `h=${bars[0].height} lines=${bars[0].lines}`);
        {
          const trigger = page.locator(".oc-filter-overflow-trigger:visible").first();
          if (await trigger.count()) {
            await trigger.click();
            await page.waitForTimeout(500);
            const popover = await page.evaluate(() => [...document.querySelectorAll(".oc-filter-popover")].map((el) => (el.innerText || "").split("\n").map((s) => s.trim()).filter(Boolean)).flat());
            await page.screenshot({ path: path.join(OUT, `${stem}-filters.png`) });
            record(`${stem}-filters.png`, "filters", { popoverLabels: popover });
            console.log("shot", `${stem}-filters`);
            await page.keyboard.press("Escape");
            await page.waitForTimeout(300);
            if (await page.locator(".oc-filter-popover:visible").count()) { await page.mouse.click(5, 5); await page.waitForTimeout(300); }
          }
        }
        if (w !== 360 && DATE_PATHS.includes(p) && !shots.some((s) => s.path === p && s.width === w && s.variant === "date")) {
          // The date fields sit in the bar when it has room and in the Filters popover when it does not.
          const toggle = 'button[aria-label="Open calendar"]:visible';
          let inPopover = false;
          if (!(await page.locator(`.oc-filter-bar ${toggle}`).count())) {
            const trigger = page.locator(".oc-filter-overflow-trigger:visible").first();
            if (await trigger.count()) { await trigger.click(); await page.waitForTimeout(500); inPopover = true; }
          }
          const field = page.locator(inPopover ? `.oc-filter-popover ${toggle}` : `.oc-filter-bar ${toggle}`).first();
          if (await field.count()) {
            await field.click();
            await page.waitForTimeout(700);
            await page.screenshot({ path: path.join(OUT, `${stem}-date.png`) });
            record(`${stem}-date.png`, "date", { dateFieldIn: inPopover ? "filters popover" : "bar" });
            console.log("shot", `${stem}-date`);
          } else failures.push(`${stem}: no date field found`);
          for (let i = 0; i < 3; i++) { await page.keyboard.press("Escape"); await page.waitForTimeout(200); }
          await page.mouse.click(5, 5);
          await page.waitForTimeout(200);
        }
        return true;
      };
      const visibleTabs = () => page.evaluate((sel) => [...document.querySelectorAll(sel)]
        .filter((el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && !el.closest(".oc-filter-bar"); })
        .map((el) => ({ name: (el.innerText || el.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim(), selected: el.getAttribute("aria-selected") === "true" || el.getAttribute("aria-current") === "page" || el.getAttribute("data-state") === "active" }))
        .filter((t) => t.name), TAB);
      const clickTab = async (name) => {
        const tab = page.locator(TAB).filter({ hasText: new RegExp(`^\\s*${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*$`) }).locator("visible=true").first();
        if (!(await tab.count())) return false;
        await tab.click();
        await settle();
        return true;
      };
      // The page as it opens, then every tab, then every tab that a tab reveals.
      const shootPage = async (slug, p) => {
        let any = false;
        await open(p);
        any = (await capture(slug, p, null)) || any;
        const top = await visibleTabs();
        const seen = new Set(top.map((t) => t.name));
        for (const t of top) {
          if (t.selected) continue;
          try {
            if (!(await clickTab(t.name))) { await open(p); if (!(await clickTab(t.name))) continue; }
            any = (await capture(slug, p, t.name)) || any;
            for (const sub of await visibleTabs()) {
              if (seen.has(sub.name) || sub.selected) continue;
              seen.add(sub.name);
              if (await clickTab(sub.name)) any = (await capture(slug, p, `${t.name} ${sub.name}`)) || any;
            }
          } catch (e) { failures.push(`${slug} tab "${t.name}" ${w}: ${e.message.split("\n")[0]}`); await open(p).catch(() => {}); }
        }
        if (!any) noBar.push({ path: p, slug, width: w, tabs: top.map((t) => t.name) });
      };

      for (const p of PATHS) {
        const slug = slugOf(p);
        if (only && !only.includes(slug)) continue;
        try { await shootPage(slug, p); }
        catch (e) { failures.push(`${slug}-${w}: ${e.message.split("\n")[0]}`); console.log("FAIL", slug, w, e.message.split("\n")[0]); }
      }
      for (const [slug, list] of RECORDS) {
        if (only && !only.includes(slug)) continue;
        try {
          await open(list);
          const href = await page.evaluate(() => {
            const a = document.querySelector("tbody tr a[href], [role='row'] a[href]");
            return a ? a.getAttribute("href") : null;
          });
          if (!href) { failures.push(`${slug}-${w}: no first-row link on ${list}`); continue; }
          // A row that opens a peek (?peek=control:21) has its record page at <list>/21.
          const peek = /[?&]peek=[^&]*?(?:%3A|:)(\d+)/.exec(href);
          await shootPage(slug, peek ? `${list}/${peek[1]}` : href);
        } catch (e) { failures.push(`${slug}-${w}: ${e.message.split("\n")[0]}`); console.log("FAIL", slug, w, e.message.split("\n")[0]); }
      }
      await ctx.close();
    }
  } finally { await browser.close(); }
  fs.writeFileSync(path.join(OUT, "index.json"), JSON.stringify({ baseUrl: BASE, shotAt: new Date().toISOString(), shots, noFilterBar: noBar, failures }, null, 2) + "\n");
  console.log(`\n${shots.length} shots; no filter bar: ${noBar.map((n) => `${n.path}@${n.width}`).join(", ") || "none"}`);
  if (failures.length) console.log("FAILURES\n" + failures.join("\n"));
})().catch((e) => { console.error(e); process.exit(1); });
