// Screenshot app pages for a pull request, signed in as the approval example's operator.
// Run from apps/web (Playwright comes from its devDependencies):
//   node ../../.claude/skills/before-after-screenshots/capture.mjs \
//     --base http://127.0.0.1:5173 --out /tmp/shots --label before --paths /controls,/risks [--widths 1440,360] [--full]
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
mkdirSync(out, { recursive: true });

const browser = await chromium.launch();
for (const width of widths) {
  const context = await browser.newContext({ viewport: { width, height: width < 600 ? 780 : 1000 }, deviceScaleFactor: 2 });
  const page = await context.newPage();
  // The approval example's sign-in page lists its roster; "ilker" is the operator.
  await page.goto(`${base}/controls`);
  await page.waitForTimeout(3000);
  const operator = page.getByRole("button", { name: /ilker/i }).first();
  if (await operator.isVisible().catch(() => false)) {
    await operator.click();
    await page.waitForURL((url) => !/sign/i.test(url.toString()), { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(3000);
  }
  for (const path of paths) {
    await page.goto(base + path);
    await page.waitForLoadState("networkidle").catch(() => {});
    await page.waitForTimeout(1500);
    const name = `${label}-${path.replace(/^\//, "").replace(/[^a-z0-9]+/gi, "_") || "home"}-${width}.png`;
    await page.screenshot({ path: `${out}/${name}`, fullPage: full });
    console.log(`${out}/${name}`);
  }
  await context.close();
}
await browser.close();
