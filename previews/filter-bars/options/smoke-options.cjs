// Applies Severity = High through each variant's own UI on /vulnerabilities and reports whether the URL changed.
// Usage: node smoke-options.cjs <PROTO_URL> <SHOT_DIR>
const { createRequire } = require("module");
const { chromium } = createRequire(process.env.WEB_PACKAGE_JSON || "/Users/ilkeryoru/openCompliance/apps/web/package.json")("@playwright/test");
const [B, OUT] = process.argv.slice(2);
require("fs").mkdirSync(OUT, { recursive: true });
(async () => {
  const b = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  for (const v of (process.argv[4] || "a,b,c,d").split(",")) for (const [w, h] of [[1440, 900], [360, 800]]) {
    const ctx = await b.newContext({ viewport: { width: w, height: h }, ...(w < 600 ? { hasTouch: true, isMobile: true } : {}) });
    await ctx.addInitScript((x) => localStorage.setItem("oc-fbar", x), v);
    const page = await ctx.newPage();
    const steps = [];
    try {
      await page.goto(B + "/"); await page.getByText("Operator").first().click();
      await page.getByRole("heading", { name: "Home", level: 1 }).waitFor();
      await page.goto(B + "/vulnerabilities"); await page.waitForLoadState("networkidle"); await page.waitForTimeout(900);
      const t = { timeout: 5000 };
      if (v === "d") {
        await page.locator('.oc-filter-token-field input:visible, .oc-filter-token-field button[aria-haspopup="dialog"]:visible').first().click(t); await page.waitForTimeout(600);
        steps.push("menu: " + (await page.locator('[role="option"]:visible, [role="menuitem"]:visible').allInnerTexts()).map((x) => x.replace(/\s+/g, " ").trim()).slice(0, 10).join(" | "));
        await page.screenshot({ path: `${OUT}/smoke-d-${w}-1-menu.png` });
        await page.locator('[role="option"]:visible, [role="menuitem"]:visible').filter({ hasText: /^Severity/ }).first().click(t); await page.waitForTimeout(500);
        steps.push("after field: " + (await page.locator('[role="option"]:visible, [role="menuitem"]:visible').allInnerTexts()).map((x) => x.replace(/\s+/g, " ").trim()).slice(0, 10).join(" | "));
        await page.screenshot({ path: `${OUT}/smoke-d-${w}-2-values.png` });
        // Variant d opens a small builder (field, operator, value, Apply) after the field is picked.
        await page.locator('button[role="combobox"]:visible').filter({ hasText: "Select…" }).first().click(t); await page.waitForTimeout(400);
        steps.push("value options: " + (await page.locator('[role="option"]:visible').allInnerTexts()).join(" | "));
        await page.locator('[role="option"]:visible').filter({ hasText: /^High$/ }).first().click(t); await page.waitForTimeout(300);
        await page.screenshot({ path: `${OUT}/smoke-d-${w}-3-chosen.png` });
        // Choosing the value applies the filter and closes the builder; Apply is only there for typed values.
        await page.getByRole("button", { name: "Apply", exact: true }).click({ timeout: 800 }).catch(() => {}); await page.waitForTimeout(700);
        steps.push("builder: field, operator, value");
      } else {
        let box = page.locator(".oc-filter-bar").getByRole("combobox", { name: "Severity" }).first();
        if (!(await box.isVisible().catch(() => false))) {
          steps.push("Severity not in the bar; opening Filters");
          await page.locator(".oc-filter-overflow-trigger:visible").first().click(t); await page.waitForTimeout(400);
          box = page.locator(".oc-filter-popover").getByRole("combobox", { name: "Severity" }).first();
        }
        await box.click(t); await page.waitForTimeout(400);
        await page.getByRole("option", { name: "High", exact: true }).locator("visible=true").first().click(t); await page.waitForTimeout(700);
      }
      steps.push("url: " + page.url().replace(B, ""));
      await page.keyboard.press("Escape"); await page.keyboard.press("Escape"); await page.waitForTimeout(300);
      await page.screenshot({ path: `${OUT}/smoke-${v}-${w}-applied.png` });
      console.log(v, w, /severity=high/.test(page.url()) ? "OK" : "NOT APPLIED", "|", steps.join(" ; "));
    } catch (e) { await page.screenshot({ path: `${OUT}/smoke-${v}-${w}-fail.png` }).catch(() => {}); console.log(v, w, "FAIL", e.message.split("\n")[0], "|", steps.join(" ; ")); }
    await ctx.close();
  }
  await b.close();
})();
