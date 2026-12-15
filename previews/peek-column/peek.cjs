// Usage: node peek.cjs <base-url> <out-dir> <side: before|after>
// Viewport-only shots with a side peek open, light theme, deviceScaleFactor 1.
const { createRequire } = require("module");
const req = createRequire(process.env.WEB_PACKAGE_JSON || require("path").resolve(__dirname, "../../apps/web/package.json"));
const { chromium } = req("@playwright/test");
const fs = require("fs");
const [U, OUT, SIDE] = process.argv.slice(2);
fs.mkdirSync(OUT, { recursive: true });
const sizes = [[2560, 1440], [1728, 1000], [1440, 900], [1024, 768]];
async function openFirstRow(page) {
  const title = page.locator("tbody tr").first().locator("a, button").filter({ hasText: /\w/ }).first();
  await title.waitFor({ timeout: 15000 });
  await title.click();
}
const shots = [
  ["tests-peek", "/tests?show=all", async (p) => { await p.locator("tbody tr").first().getByText("Change approval", { exact: true }).click(); }],
  ["risks-peek", "/risk-register", openFirstRow],
  ["connectors-peek", "/connectors", async (p) => { await p.locator("tr").filter({ hasText: "Account and Regions" }).last().locator('a[href*="peek="]').click(); }],
  ["controls-peek", "/controls", openFirstRow],
  ["tests-peek-closed-again", "/tests?show=all", async (p) => {
    await p.locator("tbody tr").first().getByText("Change approval", { exact: true }).click();
    await p.waitForTimeout(1200);
    await p.getByRole("button", { name: /close/i }).last().click();
  }, { side: "after", widths: [1728] }],
  ["reference-evidence-split", "/evidence", async (p) => {
    await p.getByRole("button", { name: /Change approval #532/ }).or(p.getByRole("link", { name: /Change approval #532/ })).first().click();
  }, { side: "after", widths: [1728, 2560] }],
];
(async () => {
  const browser = await chromium.launch();
  const failures = [];
  try {
    for (const [w, h] of sizes) {
      const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1 });
      await ctx.addInitScript(() => localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" })));
      const page = await ctx.newPage();
      await page.goto(U + "/");
      await page.getByText("Operator").first().click();
      await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
      for (const [name, path, act, only] of shots) {
        if (only && (only.side !== SIDE || !only.widths.includes(w))) continue;
        try {
          await page.goto(U + path);
          await page.waitForLoadState("networkidle");
          await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
          await act(page);
          await page.waitForLoadState("networkidle");
          await page.waitForTimeout(1200);
          await page.mouse.move(0, h - 1);
          await page.waitForTimeout(300);
          await page.screenshot({ path: `${OUT}/${name}-${w}.png` });
          console.log("shot", `${name}-${w}`, page.url().replace(U, ""));
        } catch (e) { failures.push(`${name}-${w}: ${e.message.split("\n")[0]}`); console.log("FAIL", name, w, e.message.split("\n")[0]); }
      }
      await ctx.close();
    }
  } finally { await browser.close(); }
  if (failures.length) { console.log("FAILURES\n" + failures.join("\n")); process.exit(1); }
})().catch((e) => { console.error(e); process.exit(1); });
