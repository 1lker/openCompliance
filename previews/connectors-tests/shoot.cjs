// Usage: node shoot.cjs <base-url> <out-dir> [only-page-names,comma-separated]
// Without a name list it shoots the 12 base pages; the extra pages (1728 and 360 only) are shot only when named.
const { createRequire } = require("module");
const req = createRequire(process.env.WEB_PACKAGE_JSON || require("path").resolve(__dirname, "../../apps/web/package.json"));
const { chromium } = req("@playwright/test");
const fs = require("fs");
const [U, OUT, ONLY] = process.argv.slice(2);
fs.mkdirSync(OUT, { recursive: true });
const sizes = [[1728, 1000], [2560, 1440], [1440, 900], [360, 800]];
const CHECK_712 = "github-approval-aea247c506cec09763dd8cb90c477f5d50899c990d3822510fbb03a12bde3276";
const pages = [
  ["connectors", "/connectors"],
  ["connectors-coverage", "/connectors/coverage"],
  ["connectors-prowler-scans", "/connectors/prowler-scans"],
  ["connector-github", "/github"],
  ["connector-google-workspace", "/google-workspace"],
  ["tests", "/tests"],
  ["tests-all", "/tests?show=all"],
  ["test-peek", "/tests?show=all", async (page) => {
    const row = page.locator("tbody tr").first();
    await row.waitFor({ timeout: 10000 });
    await row.click();
    await page.waitForURL(/peek=|rule=/, { timeout: 10000 });
  }],
  ["test-record", "/tests?rule=github.change-approval"],
  ["test-record-settings", "/tests?rule=google-workspace.alert-center-alerts-triaged&tab=settings"],
  ["custom-rules", "/tests?tab=custom"],
  ["check-exception-noted", `/evidence?check=${CHECK_712}`],
  // Extra shots, 1728 and 360 only.
  ["connectors-peek-aws", "/connectors", async (page) => {
    // A click on the row opens the AWS page; its test count opens the connector's peek with its tests.
    await page.locator("tr").filter({ hasText: "Account and Regions" }).last().locator('a[href*="peek="]').click();
    await page.waitForTimeout(1500);
  }, [1728, 360]],
  ["test-record-mappings", "/tests?rule=github.change-approval&tab=mappings", null, [1728, 360]],
  ["test-record-settings-hover", "/tests?rule=google-workspace.alert-center-alerts-triaged&tab=settings", async (page) => {
    await page.getByText("Minimum alert severity", { exact: true }).first().hover();
  }, [1728, 360]],
  ["reference-risks", "/risk-register", null, [1728, 360]],
  ["isms-clauses", "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=clauses", null, [1728]],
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
      for (const [name, path, act, widths] of pages) {
        if (ONLY ? !ONLY.split(",").includes(name) : widths) continue;
        if (widths && !widths.includes(w)) continue;
        try {
          await page.goto(U + path);
          await page.waitForLoadState("networkidle");
          await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
          if (act) { await act(page); await page.waitForLoadState("networkidle"); }
          await page.waitForTimeout(700);
          // The app shell scrolls inside its own panes, so grow the viewport until no pane scrolls, then shoot.
          for (let i = 0; i < 4; i++) {
            const extra = await page.evaluate(() => Math.max(0, ...[...document.querySelectorAll("*")].map((el) => {
              const st = getComputedStyle(el);
              return /(auto|scroll)/.test(st.overflowY) && el.clientHeight > 0 ? el.scrollHeight - el.clientHeight : 0;
            })));
            if (extra <= 1) break;
            const vp = page.viewportSize();
            await page.setViewportSize({ width: vp.width, height: Math.min(vp.height + extra, 20000) });
            await page.waitForTimeout(400);
          }
          await page.screenshot({ path: `${OUT}/${name}-${w}.png`, fullPage: true });
          await page.setViewportSize({ width: w, height: h });
          console.log("shot", `${name}-${w}`);
        } catch (e) { failures.push(`${name}-${w}: ${e.message.split("\n")[0]}`); console.log("FAIL", name, w, e.message.split("\n")[0]); }
      }
      await ctx.close();
    }
  } finally { await browser.close(); }
  if (failures.length) { console.log("FAILURES\n" + failures.join("\n")); process.exit(1); }
})().catch((e) => { console.error(e); process.exit(1); });
