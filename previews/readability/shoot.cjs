// PROTOTYPE shots. Usage: node shoot.cjs <base-url> <out-dir> <label> [variants]
// label "main" shoots the current screens only (no variant key); otherwise it shoots each prototype variant.
const { createRequire } = require("module");
const req = createRequire(process.env.WEB_PACKAGE_JSON || require("path").resolve(__dirname, "../../apps/web/package.json"));
const { chromium } = req("@playwright/test");
const fs = require("fs");
const [U, OUT, LABEL] = process.argv.slice(2);
fs.mkdirSync(OUT, { recursive: true });
const sizes = [[1440, 900], [360, 800]];
const runs = LABEL === "main"
  ? [["tests", "now"], ["leaver", "now"]]
  : [["tests", "a"], ["tests", "b"], ["tests", "c"], ["tests", "d"], ["leaver", "a"], ["leaver", "b"], ["leaver", "c"]];
async function grow(page) {
  for (let i = 0; i < 4; i++) {
    const extra = await page.evaluate(() => Math.max(0, ...[...document.querySelectorAll("*")].map((el) => {
      const st = getComputedStyle(el);
      return /(auto|scroll)/.test(st.overflowY) && el.clientHeight > 0 ? el.scrollHeight - el.clientHeight : 0;
    })));
    if (extra <= 1) break;
    const vp = page.viewportSize();
    await page.setViewportSize({ width: vp.width, height: Math.min(vp.height + extra, 9000) });
    await page.waitForTimeout(300);
  }
}
(async () => {
  const browser = await chromium.launch();
  const fails = [];
  for (const [what, variant] of runs) {
    for (const [w, h] of sizes) {
      const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2 });
      await ctx.addInitScript(([key, value]) => {
        localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" }));
        if (value !== "now") localStorage.setItem(key, value);
      }, [what === "tests" ? "oc-proto-tests" : "oc-proto-leaver", variant]);
      const page = await ctx.newPage();
      const shoot = async (name) => {
        await page.waitForLoadState("networkidle").catch(() => {});
        await page.waitForTimeout(700);
        await grow(page);
        await page.screenshot({ path: `${OUT}/${name}-${variant}-${w}.png`, fullPage: true });
        await page.setViewportSize({ width: w, height: h });
        console.log("shot", name, variant, w);
      };
      try {
        await page.goto(U + "/");
        await page.getByText("Operator").first().click();
        await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
        if (what === "tests") {
          for (const path of ["crowdstrike-falcon", "aws", "okta"]) {
            await page.goto(`${U}/${path}`);
            await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
            await page.getByText("Open on Tests").first().waitFor({ timeout: 15000 });
            await shoot(`tests-${path}`);
          }
        } else {
          await page.goto(`${U}/people`);
          await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
          await page.getByRole("tab", { name: /Leavers/ }).first().click().catch(async () => { await page.getByText("Leavers", { exact: true }).first().click(); });
          await page.getByText("Tomasz Wierzba").first().click();
          await page.getByText(/Systems/).first().waitFor({ timeout: 15000 });
          await shoot("leaver");
          console.log("url", page.url());
        }
      } catch (e) { fails.push(`${what}-${variant}-${w}: ${e.message.split("\n")[0]}`); console.log("FAIL", what, variant, w, e.message.split("\n")[0]); }
      await ctx.close();
    }
  }
  await browser.close();
  if (fails.length) console.log("FAILURES\n" + fails.join("\n"));
})().catch((e) => { console.error(e); process.exit(1); });
