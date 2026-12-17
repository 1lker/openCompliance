// Captures the Open Compliance example app for offline replay: one HAR of every /api call, full-page shots, pages.json.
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
  await page.waitForTimeout(500);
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
  await page.mouse.move(2, 898).catch(() => {});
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

const CONNECTORS = ["github", "aws", "google-workspace", "google-cloud", "azure", "okta", "entra", "slack", "vercel",
  "email-domains", "people-joins", "rippling", "jumpcloud", "supabase", "cloudflare", "netlify", "heroku", "render",
  "digitalocean", "mongodb-atlas", "intune", "jamf-pro", "kandji", "azure-devops", "bitbucket", "gitlab",
  "crowdstrike-falcon", "microsoft-defender-endpoint", "datadog", "knowbe4", "onepassword", "pagerduty", "bamboohr",
  "deel", "jira", "linear", "snyk", "fleet", "sophos-central", "snowflake", "tenable-vm", "qualys-vmdr"];

async function wide() {
  await visit("home", "/");

  // b. Connectors.
  await visit("connectors-list", "/connectors");
  await visit("connectors-peek", "/connectors", async () => {
    await page.locator(PEEK_LINK).first().click({ timeout: 5000 });
    await page.locator(".oc-panel-read").first().waitFor({ timeout: 6000 });
  });
  await visit("connectors-coverage", "/connectors/coverage");
  for (const c of CONNECTORS) {
    if (await visit(`connector-${c}`, `/${c}`)) {
      const n = await page.locator(TAB_SELECTOR).count().catch(() => 0);
      if (n > 1 && ["github", "aws", "google-workspace", "okta", "entra", "slack", "vercel", "azure", "google-cloud"].includes(c)) {
        await tabs(`connector-${c}`, `/${c}`);
      }
    }
  }

  // c and d. Registers: list, peek, record, tabs.
  await register("risks", "/risk-register");
  await register("controls", "/controls");
  await register("policies", "/policies");
  await register("vendors", "/vendors");
  await register("people", "/people");
  await tabs("people-list", "/people");
  await register("audits-engagements", "/audits/engagements");
  await register("audits-findings", "/audits/findings");
  await register("internal-audits", "/audits/internal");
  await register("nonconformities", "/corrective-actions");
  await visit("audits-questionnaires", "/audits/questionnaires");
  await visit("access-reviews", "/access-reviews");
  await tabs("access-reviews", "/access-reviews");
  await register("tests", "/tests?show=all");
  await visit("test-record-settings", "/tests?rule=google-workspace.alert-center-alerts-triaged&tab=settings");
  await visit("custom-rules", "/tests?tab=custom");
  await register("vulnerabilities", "/vulnerabilities");
  await register("incidents", "/incidents");
  await register("changes", "/changes");
  await register("assets", "/connectors/assets");
  await register("processing-activities", "/privacy/processing-activities");
  await register("data-subject-requests", "/privacy/requests");
  await visit("privacy-dpias", "/privacy/dpias");
  await visit("privacy-transfer-assessments", "/privacy/transfer-assessments");
  await visit("privacy-cookies", "/privacy/cookies");
  await register("applicability-statements", "/frameworks?tab=applicability");
  await visit("governance", "/governance");
  await tabs("governance", "/governance");
  await visit("prowler-scans", "/connectors/prowler-scans");
  await visit("my-work", "/my-work");
  await visit("my-work-first-item-link", "/my-work", async () => {
    await page.locator('a[href*="peek="]').first().click({ timeout: 5000 });
    await page.locator(".oc-panel-read").first().waitFor({ timeout: 6000 });
  });
  await visit("inbox", "/inbox");
  await visit("assigned-policies", "/assigned-policies");

  // e. Evidence: the split view (a list beside a check's detail pane), its tabs and one named check.
  await visit("evidence-split", "/evidence");
  await tabs("evidence", "/evidence");
  await visit("check-detail-second-row", "/evidence", async () => {
    await page.locator("a.oc-list-row-trigger").nth(1).click({ timeout: 5000 });
  });
  await visit("check-detail-details-open", "/evidence", async () => {
    await page.locator(".oc-detail-pane").getByText("Details", { exact: true }).first().click({ timeout: 5000 });
  });

  // Frameworks: the catalogue, three framework pages with their tabs, and a requirement.
  await visit("frameworks-list", "/frameworks");
  const packs = [
    ["framework-soc2", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017"],
    ["framework-iso27001", "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022"],
    ["framework-hipaa", "/frameworks?pack=shipped%2Fhipaa-security-rule%2F45cfr164c-2020"],
  ];
  for (const [name, p] of packs) {
    if (await visit(name, p)) await tabs(name, p);
  }
  await visit("framework-requirement", packs[0][1], async () => {
    await page.locator("button.oc-outline-line").nth(1).click({ timeout: 5000 });
  });
  await visit("framework-hipaa-risk-assessment", "/frameworks/hipaa/risk-assessment");

  // d. Drawers and sheets that show read-only facts.
  await drawers();

  // f. Trust Center (operator side) and Settings.
  await visit("trust-center", "/trust-center");
  await tabs("trust-center", "/trust-center");
  await overlayShot("trust-center-document-peek", "/trust-center?section=documents", async () =>
    page.getByText("Service recovery exercise summary", { exact: true }));
  const settings = ["/settings/workspace", "/settings/workspace?section=server-health", "/settings/workspace?section=audits",
    "/settings?section=account", "/settings/members", "/settings/scim", "/settings/api-tokens", "/settings/ai-assistants",
    "/settings/notifications", "/settings/activity", "/settings/company", "/settings/program-scope",
    "/settings/responsibilities", "/settings/evidence-retention", "/settings/import"];
  const found = new Set(settings);
  try {
    await go("/settings/workspace");
    for (const href of await page.locator('[role="dialog"] a[href^="/settings"]').evaluateAll((els) => els.map((a) => a.getAttribute("href")))) found.add(href);
  } catch (e) { fail("settings-nav", e); }
  for (const p of found) await visit(`settings-${slug(p.replace(/^\/settings\/?/, "").replace("?section=", "-") || "root")}`, p);
  await tabs("settings-evidence-retention", "/settings/evidence-retention");
  await visit("settings-member-peek", "/settings/members", async () => {
    await page.locator(PEEK_LINK).first().click({ timeout: 5000 });
  });
  await visit("settings-activity-peek", "/settings/activity", async () => {
    await page.locator(PEEK_LINK).first().click({ timeout: 5000 });
  });
  await visit("settings-program-scope-entry", "/settings/program-scope", async () => {
    await page.locator('tbody tr a[href*="entry="]').first().click({ timeout: 5000 });
  });
  await visit("about-dialog", "/settings/workspace", async () => {
    await page.keyboard.press("Escape");
    await go("/");
    await page.locator("button", { hasText: "Administrator" }).last().click({ timeout: 5000 });
    await page.getByRole("menuitem", { name: /^About/ }).or(page.getByText("About", { exact: true })).first().click({ timeout: 5000 });
    await page.locator("dialog[open]").first().waitFor({ timeout: 6000 });
  });
}

// A form drawer or dialog is a native <dialog open>; a peek is .oc-panel-read; Settings is a role="dialog" element.
const OVERLAY = 'dialog[open], [role="dialog"]:visible, .oc-panel-read:visible';

/** Opens `p`, clicks what `find` returns, waits for a visible dialog, drawer or peek and shoots it. Nothing is submitted. */
async function overlayShot(name, p, find) {
  await visit(name, p, async () => {
    const target = await find();
    await target.first().click({ timeout: 5000 });
    await page.locator(OVERLAY).first().waitFor({ timeout: 6000 });
  });
}

const HEADER_PRIMARY = '.oc-header-actions button[data-variant="primary"], .oc-header-actions a[data-variant="primary"]';

async function drawers() {
  await overlayShot("drawer-check-redacted-copy", "/evidence", async () => page.locator("button:visible", { hasText: "Create redacted copy" }));
  // The primary header action of a record page opens that record's drawer or dialog.
  for (const name of ["risks", "controls", "policies", "vendors", "vulnerabilities", "incidents", "changes", "assets",
    "processing-activities", "data-subject-requests", "nonconformities", "internal-audits", "audits-findings", "audits-engagements"]) {
    const record = pages.find((x) => x.name === `${name}-record-1440`);
    if (!record) continue;
    await go(record.url).catch(() => {});
    if (!(await page.locator(HEADER_PRIMARY).count())) { console.log("skip", `drawer-${name}-primary-action`, "the record page has no primary header action"); continue; }
    await overlayShot(`drawer-${name}-primary-action`, record.url, async () => page.locator(HEADER_PRIMARY));
  }
  await overlayShot("drawer-control-pinned-document", pages.find((x) => x.name === "controls-record-1440")?.url || "/controls", async () =>
    page.getByText("Change management procedure and policy", { exact: true }));
  await overlayShot("drawer-vendor-record-review", pages.find((x) => x.name === "vendors-record-1440")?.url || "/vendors", async () =>
    page.getByRole("button", { name: "Record review" }));
  await overlayShot("drawer-vulnerability-add", "/vulnerabilities", async () => page.getByRole("button", { name: "Add vulnerability" }));
  await overlayShot("drawer-prowler-set-aws-account", "/connectors/prowler-scans", async () => page.getByRole("button", { name: "Set AWS account" }));
}

async function narrow() {
  await visit("connector-github", "/github");
  await visit("connector-aws", "/aws");
  for (const [name, p] of [["risks", "/risk-register"], ["controls", "/controls"], ["vendors", "/vendors"], ["policies", "/policies"]]) {
    const first = pages.find((x) => x.name === `${name}-record-1440`);
    if (first) await visit(`${name}-record`, first.url);
    else fail(`${name}-record`, "no record page was found at 1440");
  }
  // At this width a list row opens the record, not a peek, so the peek is opened by the address it had at 1440.
  for (const name of ["risks", "vendors"]) {
    const peek = pages.find((x) => x.name === `${name}-peek-1440`);
    if (peek) await visit(`${name}-peek`, peek.url);
    else fail(`${name}-peek`, "no peek was found at 1440");
  }
  await visit("risks-list", "/risk-register");
  await visit("check-detail", "/evidence");
}

const compactHar = require("./compact-har.cjs");

(async () => {
  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {});
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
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
    await page.setViewportSize({ width: 360, height: 800 });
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
