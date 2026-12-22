// Screenshot app pages for a pull request, signed in as the approval example's operator.
// Run from apps/web (Playwright comes from its devDependencies):
//   node ../../.claude/skills/before-after-screenshots/capture.mjs \
//     --base http://127.0.0.1:5173 --out /tmp/shots --label before --paths /controls,/risks [--widths 1440,360] [--full] [--click "New risk"]
// --full grows the window to the page's own scroller, because the page scrolls inside the shell and not in the window.
// --click presses the first visible button, link, tab or menu item with exactly that name on every path, then shoots.
// CHROMIUM_PATH=<binary> uses an installed Chromium instead of the one Playwright downloads (cloud containers).
// Files: <out>/<label>-<path>-<width>.png, viewport width x (width < 600 ? 780 : 1000), deviceScaleFactor 2.
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";

const { chromium } = createRequire(`${process.cwd()}/package.json`)("@playwright/test");
const argv = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  if (i < 0) return fallback;
  const next = argv[i + 1];
  return next === undefined || next.startsWith("--") ? "true" : next;
};
const base = arg("base", "http://127.0.0.1:5173");
const out = arg("out", "/tmp/shots");
const label = arg("label", "shot");
const paths = arg("paths", "/").split(",");
const widths = arg("widths", "1440,360").split(",").map(Number);
const full = arg("full", "false") === "true";
const click = arg("click", "");
/** Tallest window a full shot grows to, in CSS px: Chromium cannot draw an image taller than 16,384 device px. */
const MAX_FULL_HEIGHT = 8000;
/** How often a full shot grows the window again when a list loads more rows as it grows. */
const MAX_GROW_STEPS = 6;
/** Longest wait for a page's loading placeholders to go, in ms. */
const LOADED_TIMEOUT = 30000;
/** Roles --click looks for, in this order. */
const CLICKABLE_ROLES = ["button", "link", "tab", "menuitem"];

/** Wait until the page shows no loading placeholder (`oc-skeleton-pulse`), so a shot never shows a skeleton. One kept in a closed panel does not count. */
const loaded = (page, path) =>
  page
    .waitForFunction(() => ![...document.querySelectorAll(".oc-skeleton-pulse")].some((mark) => mark.checkVisibility()), undefined, { timeout: LOADED_TIMEOUT })
    .catch(() => console.warn(`${path} still shows a loading placeholder`));

/** How many px of the page's tallest scroller are out of sight. */
const hiddenHeight = (page) =>
  page.evaluate(() => {
    const scrolls = (el) => el === document.scrollingElement || /auto|scroll/.test(getComputedStyle(el).overflowY);
    // The sidebar and a side panel scroll too, but they are narrower than half the window.
    const wide = (el) => el.clientWidth >= window.innerWidth / 2;
    const scrollers = [...document.querySelectorAll("*")].filter((el) => wide(el) && scrolls(el));
    return Math.max(0, ...scrollers.map((el) => el.scrollHeight - el.clientHeight));
  });

/** Grow the window until nothing is out of sight, so one screenshot holds the whole page. */
async function growToContent(page, width) {
  for (let step = 0; ; step += 1) {
    const { height } = page.viewportSize();
    const missing = await hiddenHeight(page);
    if (missing === 0) return;
    if (height >= MAX_FULL_HEIGHT || step === MAX_GROW_STEPS) {
      console.warn(`full shot of ${page.url()} cut at ${height}px, ${missing}px more below`);
      return;
    }
    await page.setViewportSize({ width, height: Math.min(MAX_FULL_HEIGHT, height + missing) });
    await page.waitForTimeout(700);
  }
}

/** Press the first visible control called `name`; false when the page has none. */
async function press(page, name) {
  for (const role of CLICKABLE_ROLES) {
    const target = page.getByRole(role, { name, exact: true }).filter({ visible: true }).first();
    if (await target.isVisible().catch(() => false)) {
      await target.click();
      await page.waitForTimeout(1000);
      return true;
    }
  }
  return false;
}
mkdirSync(out, { recursive: true });

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
for (const width of widths) {
  const context = await browser.newContext({ viewport: { width, height: width < 600 ? 780 : 1000 }, deviceScaleFactor: 2 });
  const page = await context.newPage();
  page.on("pageerror", (error) => console.warn(`page error on ${page.url()}: ${error.message}`));
  // The approval example's sign-in page lists its roster; "ilker" is the operator.
  await page.goto(`${base}/controls`);
  await page.waitForTimeout(3000);
  const operator = page.getByRole("button", { name: /ilker/i }).first();
  if (await operator.isVisible().catch(() => false)) {
    await operator.click();
    await page.waitForURL((url) => !/sign/i.test(url.toString()), { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(3000);
  }
  const { height } = page.viewportSize();
  for (const path of paths) {
    await page.setViewportSize({ width, height });
    await page.goto(base + path);
    await page.waitForLoadState("networkidle").catch(() => {});
    await loaded(page, path);
    await page.waitForTimeout(1500);
    if (click && !(await press(page, click))) {
      console.warn(`no "${click}" on ${path} at ${width}, no shot taken`);
      continue;
    }
    if (full) await growToContent(page, width);
    const name = `${label}-${path.replace(/^\//, "").replace(/[^a-z0-9]+/gi, "_") || "home"}-${width}.png`;
    await page.screenshot({ path: `${out}/${name}` });
    console.log(`${out}/${name}`);
  }
  await context.close();
}
await browser.close();
