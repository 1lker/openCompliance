// Full-page screenshots of Home, My work, Inbox and Activity (plus a row's peek on My work and Activity)
// at 1440x900 and 360x780, light and dark, signed in as the approval example's operator.
// Usage: node shoot.cjs <base-url> <out-dir> [--widths 1440,360] [--schemes light,dark] [--only home,my-work] [--locale tr-TR]
// --locale sets the browser language (the app follows it while the account language is automatic) and adds -<lang> to names.
// Playwright comes from WEB_PACKAGE_JSON (default: ~/openCompliance/apps/web, whose Playwright matches the Chromium on disk).
const { createRequire } = require("module");
const path = require("path");
const fs = require("fs");
const req = createRequire(process.env.WEB_PACKAGE_JSON
  || path.join(process.env.HOME, "openCompliance/apps/web/package.json"));
const { chromium } = req("@playwright/test");

const argv = process.argv.slice(2);
const [BASE_RAW, OUT] = argv;
if (!BASE_RAW || !OUT) { console.error("usage: node shoot.cjs <base-url> <out-dir> [--widths ..] [--schemes ..] [--only ..]"); process.exit(2); }
const BASE = BASE_RAW.replace(/\/$/, "");
const opt = (name, fallback) => { const i = argv.indexOf(`--${name}`); return i < 0 ? fallback : argv[i + 1]; };
const WIDTHS = opt("widths", "1440,360").split(",").map(Number);
const SCHEMES = opt("schemes", "light,dark").split(",");
const ONLY = opt("only", "").split(",").filter(Boolean);
const LOCALE = opt("locale", "");
const LANG_SUFFIX = LOCALE ? `-${LOCALE.split("-")[0].toLowerCase()}` : "";
const HEIGHT = { 1440: 900, 360: 780 };
fs.mkdirSync(OUT, { recursive: true });

// name, path, and whether to also shoot the first row opened.
const SCREENS = [
  { name: "home", path: "/" },
  { name: "my-work", path: "/my-work", peek: true },
  { name: "inbox", path: "/inbox" },
  { name: "activity", path: "/settings/activity", peek: true },
].filter((s) => !ONLY.length || ONLY.includes(s.name) || ONLY.includes(`${s.name}-peek`));

// The first row's own link: the thing a person clicks to open its peek. Rows sit below the page heading.
const ROW_CANDIDATES = ".oc-list-row-trigger, .astryx-layout-content tbody tr a[href], .astryx-layout-content li a[href], .astryx-layout-content a.astryx-link:not(.oc-text-link)";
async function markFirstRow(page) {
  return page.evaluate((sel) => {
    const h1 = document.querySelector("h1");
    const floor = h1 ? h1.getBoundingClientRect().bottom + 24 : 0;
    const el = [...document.querySelectorAll(sel)].find((e) => {
      const r = e.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && r.top > floor && !e.closest('[aria-hidden="true"], nav, header');
    });
    if (!el) return null;
    el.setAttribute("data-shoot-row", "1");
    return el.textContent.trim().replace(/\s+/g, " ").slice(0, 80);
  }, ROW_CANDIDATES);
}

// The app scrolls inside its content region, so a plain full-page shot stops at the viewport. Grow the viewport by
// what the tallest scroller hides, shoot, then put the viewport back. Chromium refuses images past 16384 px.
// A peek on a narrow screen is a sheet over the whole screen: growing the viewport would stretch the sheet, so it
// gets the viewport only (grow = false).
async function shootFull(page, file, grow = true) {
  // The pointer stays where the last click landed and would paint a hover there: park it in the corner.
  await page.mouse.move(1, 1);
  await page.waitForTimeout(200);
  const base = page.viewportSize();
  if (!grow) { await page.screenshot({ path: file }); return; }
  const hidden = await page.evaluate(() => Math.max(0, ...[...document.querySelectorAll("*")].map((e) => {
    const st = getComputedStyle(e);
    return /(auto|scroll)/.test(st.overflowY) ? e.scrollHeight - e.clientHeight : 0;
  })));
  if (hidden > 0) {
    await page.setViewportSize({ width: base.width, height: Math.min(16000, base.height + hidden) });
    await page.waitForTimeout(600);
  }
  await page.screenshot({ path: file, fullPage: true });
  if (hidden > 0) { await page.setViewportSize(base); await page.waitForTimeout(300); }
}

const report = [];
const log = (...a) => { const line = a.join("  "); console.log(line); report.push(line); };

async function settle(page) {
  await page.waitForLoadState("networkidle", { timeout: 15000 }).catch(() => {});
  await page.locator('[aria-busy="true"]').first().waitFor({ state: "detached", timeout: 8000 }).catch(() => {});
  await page.waitForTimeout(1000);
}

// What the screen says about itself: heading, an empty state, a failure banner, a sign-in page.
async function describe(page) {
  return page.evaluate(() => {
    const t = (sel) => [...document.querySelectorAll(sel)].map((e) => e.textContent.trim().replace(/\s+/g, " ")).filter(Boolean);
    return {
      url: location.pathname + location.search,
      h1: t("h1").slice(0, 2),
      alerts: t('[role="alert"]').slice(0, 3),
      empty: t('.oc-empty-state, [data-empty], [class*="empty-state"], [class*="EmptyState"]').slice(0, 3).map((s) => s.slice(0, 120)),
      theme: document.documentElement.getAttribute("data-theme") || "system",
      lang: document.documentElement.lang,
    };
  });
}

(async () => {
  const browser = await chromium.launch();
  for (const width of WIDTHS) {
    for (const scheme of SCHEMES) {
      const ctx = await browser.newContext({
        viewport: { width, height: HEIGHT[width] || 900 }, deviceScaleFactor: 1, colorScheme: scheme, reducedMotion: "reduce",
        ...(LOCALE ? { locale: LOCALE } : {}),
      });
      const page = await ctx.newPage();
      const errors = [];
      page.on("pageerror", (e) => errors.push(String(e.message).split("\n")[0]));
      await page.goto(BASE + "/");
      await page.getByText(/Operator|Yönetici/).first().click({ timeout: 20000 });
      await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 30000 });
      await settle(page);
      for (const s of SCREENS) {
        const file = (suffix) => path.join(OUT, `${s.name}${suffix}-${width}-${scheme}${LANG_SUFFIX}.png`);
        try {
          await page.goto(BASE + s.path);
          await settle(page);
          if (!ONLY.length || ONLY.includes(s.name)) {
            await shootFull(page, file(""));
            log("ok", path.basename(file("")), JSON.stringify(await describe(page)));
          }
          if (s.peek) {
            const rowText = await markFirstRow(page);
            if (!rowText) { log("NO-ROW", `${s.name}-peek-${width}-${scheme}`, "no first row to open"); continue; }
            await page.locator("[data-shoot-row]").first().click({ timeout: 5000 });
            await settle(page);
            await shootFull(page, file("-peek"), width >= 768);
            log("ok", path.basename(file("-peek")), `row="${rowText}"`, JSON.stringify(await describe(page)));
          }
        } catch (e) { log("FAIL", `${s.name}-${width}-${scheme}`, String(e.message).split("\n")[0]); }
      }
      if (errors.length) log("PAGE-ERRORS", `${width}-${scheme}`, JSON.stringify([...new Set(errors)].slice(0, 5)));
      await ctx.close();
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, `shoot-report${LANG_SUFFIX}.txt`), report.join("\n") + "\n");
})().catch((e) => { console.error(e); process.exit(1); });
