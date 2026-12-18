// Captures the Controls, Evidence, Tests, Frameworks and Audits screens of the Open Compliance example app: one HAR of every /api call, full-page shots, pages.json.
// Usage: node capture.cjs <origin>            (for example http://127.0.0.1:4821; run from this folder)
// WEB_PACKAGE_JSON=<repo>/apps/web/package.json picks the Playwright install; CHROMIUM=<path> picks the browser binary.
const { createRequire } = require("module");
const path = require("path");
const fs = require("fs");
const req = createRequire(process.env.WEB_PACKAGE_JSON || "/Users/ilkeryoru/openCompliance/apps/web/package.json");
const { chromium } = req("@playwright/test");

const U = (process.argv[2] || "").replace(/\/$/, "");
if (!U) { console.error("usage: node capture.cjs <origin>"); process.exit(2); }
const OUT = __dirname;
const SHOTS = path.join(OUT, "shots");
fs.mkdirSync(SHOTS, { recursive: true });
for (const f of fs.readdirSync(SHOTS)) if (f.endsWith(".png")) fs.unlinkSync(path.join(SHOTS, f));
for (const f of ["app.har", "app.full.har", "pages.json", "failures.txt"]) fs.rmSync(path.join(OUT, f), { force: true });

const pages = [];
const failures = [];
const seen = new Set();
let width = 1440;
let page;

// A tab's text holds its label twice (a hidden copy keeps its width steady) and may end in a count: "HistoryHistory", "Mappings 8Mappings 8".
const slug = (s) => s.toLowerCase().replace(/[^a-z]+/g, "-").replace(/^-|-$/g, "").replace(/^(.{3,}?)-?\1$/, "$1").slice(0, 32) || "x";
const fail = (name, e) => {
  const line = `${name}-${width}: ${String(e && e.message ? e.message : e).split("\n")[0]}`;
  failures.push(line);
  console.log("FAIL", line);
};

async function settle() {
  await page.waitForLoadState("networkidle", { timeout: 8000 }).catch(() => {});
  await page
    .waitForFunction(() => !document.querySelector('[aria-busy="true"], [class*="skeleton" i]'), null, { timeout: 6000 })
    .catch(() => {});
  await page.waitForTimeout(1500);
}

/** What the page shows as label and value facts, so a reader of pages.json can find each variation. */
function facts() {
  return page.evaluate(() => {
    const text = (el) => (el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 60);
    return [...document.querySelectorAll("dl")].map((dl) => {
      const panel = dl.closest("section.oc-panel-properties");
      const where = dl.closest(".oc-panel-read") ? "peek" : dl.closest('dialog, [role="dialog"]') ? "dialog-or-drawer" : dl.closest(".oc-settings-dialog-nav, [class*=settings-dialog]") ? "settings"
        : dl.closest(".oc-detail-pane") ? "detail-pane" : "page";
      const heading = (panel || dl.closest("section"))?.querySelector("h2, h3, h4");
      return {
        where,
        propertiesPanel: Boolean(panel),
        heading: heading ? text(heading) : null,
        labels: [...dl.querySelectorAll("dt")].map(text),
        widthPx: Math.round(dl.getBoundingClientRect().width),
      };
    });
  });
}

async function shot(name) {
  let n = name;
  for (let i = 2; seen.has(`${n}-${width}`); i++) n = `${name}-${i}`;
  seen.add(`${n}-${width}`);
  await page.mouse.move(2, 2).catch(() => {});
  const start = page.viewportSize();
  // The shell scrolls inside its own panes: grow the viewport until no pane scrolls, so the shot is the whole page.
  for (let i = 0; i < 4; i++) {
    const extra = await page.evaluate(() => Math.max(0, ...[...document.querySelectorAll("*")].map((el) => {
      const st = getComputedStyle(el);
      return /(auto|scroll)/.test(st.overflowY) && el.clientHeight > 0 ? el.scrollHeight - el.clientHeight : 0;
    })));
    if (extra <= 1) break;
    const vp = page.viewportSize();
    await page.setViewportSize({ width: vp.width, height: Math.min(vp.height + extra, 12000) });
    await page.waitForTimeout(350);
  }
  await page.screenshot({ path: path.join(SHOTS, `${n}-${width}.png`), fullPage: true });
  const entry = {
    name: `${n}-${width}`,
    url: page.url(),
    title: await page.title(),
    heading: await page.locator("h1").first().textContent({ timeout: 1000 }).then((t) => (t || "").trim()).catch(() => null),
    facts: await facts().catch(() => []),
  };
  pages.push(entry);
  fs.writeFileSync(path.join(OUT, "pages.json"), JSON.stringify(pages, null, 2));
  await page.setViewportSize(start);
  await page.waitForTimeout(150);
  console.log("shot", entry.name, entry.url.replace(U, ""), `facts=${entry.facts.length}`);
}

async function go(p) {
  await page.goto(p.startsWith("http") ? p : U + p);
  await settle();
}

async function visit(name, p, act) {
  try {
    await go(p);
    if (act) { await act(); await settle(); }
    await shot(name);
    return true;
  } catch (e) { fail(name, e); return false; }
}

const TAB_SELECTOR = '.oc-page-tabs a.oc-area-nav-link, .oc-view-tabs a.oc-area-nav-link, [role="tablist"] [role="tab"], a.oc-sb-sub-btn';

/**
 * Shoots every tab of the page at `p`: the tab row under the title, and a record's sections in the side rail.
 * A link tab counts only when it keeps the page's own path and search parameters, so the tabs of the area around a
 * record (Audits: Engagements, Findings) are left out. The tab that is already shown is the page itself.
 */
async function tabs(name, p) {
  let found = [];
  try {
    await go(p);
    found = await page.locator(TAB_SELECTOR).evaluateAll((els) => {
      const here = new URL(location.href);
      return els.map((el, index) => {
        const label = (el.textContent || "").replace(/\s+/g, " ").trim();
        const current = el.getAttribute("aria-selected") === "true" || el.hasAttribute("aria-current");
        const href = el.getAttribute("href");
        let own = true;
        if (href) {
          const to = new URL(href, location.href);
          own = to.pathname === here.pathname && [...here.searchParams].every(([k, v]) => k === "tab" || k === "section" || to.searchParams.get(k) === v);
        }
        return { index, label, href, current, own, hidden: Boolean(el.closest(".oc-panel-read, tbody")) || el.getClientRects().length === 0 };
      });
    });
  } catch (e) { fail(`${name}-tabs`, e); return; }
  let taken = 0;
  for (const tab of found) {
    if (tab.current || !tab.own || tab.hidden || taken >= 14) continue;
    taken++;
    const tabName = `${name}-${slug(tab.label)}`;
    try {
      if (tab.href) await go(tab.href);
      else {
        await go(p);
        await page.locator(TAB_SELECTOR).nth(tab.index).click({ timeout: 5000 });
        await settle();
      }
      await shot(tabName);
    } catch (e) { fail(tabName, e); }
  }
}

const PEEK_LINK = 'tbody tr a[href*="peek="]';

/** Opens the peek of row `row` on the list at `p` and returns the record link its footer offers. */
async function openPeek(p, row, peekLink = PEEK_LINK) {
  await go(p);
  const link = page.locator(peekLink).nth(row);
  await link.waitFor({ timeout: 6000 });
  await link.click({ timeout: 5000 });
  await page.locator(".oc-panel-read").first().waitFor({ timeout: 6000 }).catch(() => {});
  await settle();
  return page.evaluate(() => {
    const panel = document.querySelector(".oc-panel-read");
    if (!panel) return null;
    const open = [...panel.querySelectorAll("a[href]")].filter((a) => /^open\b/i.test((a.textContent || "").trim())
      && !/peek=/.test(a.getAttribute("href")));
    return open.length ? open[open.length - 1].getAttribute("href") : null;
  });
}

/** A register: its list, the first row's peek, the first record with every tab, and the second record. */
async function register(name, p, opts = {}) {
  const records = opts.records ?? 2;
  if (!(await visit(`${name}-list`, p))) return;
  for (let row = 0; row < records; row++) {
    const label = row === 0 ? name : `${name}-${row + 1}`;
    let href = null;
    try {
      await go(p);
      if (row > 0 && (await page.locator("tbody tr").count()) <= row) { console.log("skip", label, "the list has no such row"); continue; }
      const hasPeek = await page.locator(opts.peekLink || PEEK_LINK).nth(row).count();
      if (hasPeek) {
        href = await openPeek(p, row, opts.peekLink);
        if (row === 0) await shot(`${name}-peek`);
      } else {
        await go(p);
        href = await page.locator(opts.recordLink || "tbody tr td a[href]").nth(row).getAttribute("href", { timeout: 4000 });
      }
    } catch (e) { fail(`${label}-peek`, e); continue; }
    if (!href) { if (row === 0) fail(`${label}-record`, "the peek offers no Open link to a record page"); continue; }
    if (await visit(`${label}-record`, href) && row === 0) await tabs(`${label}-record`, href);
  }
}

const BEFORE = require(process.env.BEFORE_PAGES);
const urlOf = (name) => {
  const e = BEFORE.find((x) => x.name === name);
  if (!e) throw new Error(`no before page ${name}`);
  const u = new URL(e.url);
  return u.pathname + u.search;
};

async function wide() {
  for (const n of ["controls-list", "controls-peek", "controls-record", "tests-list", "tests-peek", "tests-record",
    "evidence-split", "evidence-second-check", "frameworks-list", "audits-engagements-record", "audits-engagements-peek"]) {
    let p;
    try { p = urlOf(`${n}-1440`); } catch (e) { fail(n, e); continue; }
    await visit(n, p);
  }
  await visit("evidence-peek", "/evidence", async () => {
    await page.locator("a.oc-list-row-trigger, tbody tr a[href*=\"peek=\"]").nth(1).click({ timeout: 5000 });
    await page.waitForURL(/peek=/, { timeout: 6000 });
    await page.locator(".oc-panel-read").first().waitFor({ timeout: 6000 }).catch(() => {});
  });
}

async function narrow() {
  for (const n of ["controls-list", "tests-list", "evidence-split", "frameworks-list"]) {
    let p;
    try { p = urlOf(`${n}-360`); } catch (e) { fail(n, e); continue; }
    await visit(n, p);
  }
}

const compactHar = require("./compact-har.cjs");

(async () => {
  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
    recordHar: { path: path.join(OUT, "app.full.har"), content: "embed", urlFilter: /\/api\// },
  });
  await context.addInitScript(() => localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" })));
  page = await context.newPage();
  try {
    await page.goto(U + "/");
    await page.getByText("Operator").first().click();
    await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
    await wide();
    width = 360;
    await page.setViewportSize({ width: 360, height: 780 });
    await narrow();
  } catch (e) { fail("run", e); }
  finally {
    await context.close();
    await browser.close();
    fs.writeFileSync(path.join(OUT, "pages.json"), JSON.stringify(pages, null, 2));
    fs.writeFileSync(path.join(OUT, "failures.txt"), failures.join("\n") + (failures.length ? "\n" : ""));
    compactHar();
    console.log(`DONE pages=${pages.length} failures=${failures.length}`);
  }
})();
