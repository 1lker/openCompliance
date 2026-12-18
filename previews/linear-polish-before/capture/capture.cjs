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
const OUT = __dirname;  // writes app.har, pages.json and shots/ here; the committed shots live in ../shots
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

async function wide() {
  // Controls: list, the first row's peek, the record and every tab.
  await register("controls", "/controls", { records: 1 });

  // Evidence: the split view, the second check, and each section.
  await visit("evidence-split", "/evidence");
  await visit("evidence-second-check", "/evidence", async () => {
    await page.locator("a.oc-list-row-trigger").nth(1).click({ timeout: 5000 });
  });
  await visit("evidence-documents", "/evidence?section=documents");
  await visit("evidence-requests", "/evidence?section=requests");
  await visit("evidence-exceptions", "/evidence?section=exceptions");

  // Tests: list, first test's peek, its own page and tabs, custom rules.
  await register("tests", "/tests", { records: 1 });
  await visit("tests-custom", "/tests?tab=custom");

  // Frameworks: catalogue, SOC 2 and ISO 27001 with every tab, a requirement, applicability.
  await visit("frameworks-list", "/frameworks");
  const packs = [
    ["framework-soc2", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017"],
    ["framework-iso27001", "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022"],
  ];
  for (const [name, p] of packs) {
    if (await visit(name, p)) await tabs(name, p);
  }
  await visit("framework-requirement", packs[0][1], async () => {
    await page.locator("button.oc-outline-line").nth(1).click({ timeout: 5000 });
  });
  await visit("framework-iso27001-requirement", packs[1][1] + "&section=requirements", async () => {
    await page.locator("button.oc-outline-line").nth(1).click({ timeout: 5000 });
  });
  await register("frameworks-applicability", "/frameworks?tab=applicability", { records: 1 });

  // Audits.
  await register("audits-engagements", "/audits/engagements", { records: 1 });
  await register("audits-internal", "/audits/internal", { records: 1 });
  await tabs("audits-internal-list", "/audits/internal");
  await register("audits-findings", "/audits/findings", { records: 1 });
  await visit("audits-questionnaires", "/audits/questionnaires");
  await register("audits-management-reviews", "/audits/internal?section=reviews", { records: 1 });
}

async function narrow() {
  await visit("controls-list", "/controls");
  const control = pages.find((x) => x.name === "controls-record-1440");
  if (control) await visit("controls-record", control.url);
  else fail("controls-record", "no record page was found at 1440");
  await visit("evidence-split", "/evidence");
  await visit("evidence-documents", "/evidence?section=documents");
  await visit("tests-list", "/tests");
  await visit("frameworks-list", "/frameworks");
  await visit("audits-engagements-list", "/audits/engagements");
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
