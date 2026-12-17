// Usage: node crawl.cjs <base-url> <out-dir> [only,names]
const { createRequire } = require("module");
const req = createRequire(process.env.WEB_PACKAGE_JSON || require("path").resolve(__dirname, "../../apps/web/package.json"));
const { chromium } = req("@playwright/test");
const fs = require("fs");
const [U, OUT, ONLY] = process.argv.slice(2);
fs.mkdirSync(OUT, { recursive: true });
const sizes = [[1440, 900], [360, 800]];
const paths = ["/overview","/my-work","/inbox","/evidence","/evidence?tab=documents","/evidence?tab=requests","/controls","/policies","/assigned-policies","/people","/risk-register","/vendors","/incidents","/changes","/vulnerabilities","/frameworks","/iso-27001","/applicability-statements","/governance","/access-reviews","/audits","/audits/engagements","/audits/findings","/audits/internal","/audits/questionnaires","/corrective-actions","/connectors","/connectors/coverage","/connectors/assets","/connectors/prowler-scans","/tests","/tests?show=all","/tests?provider=crowdstrike-falcon","/crowdstrike-falcon","/aws","/github","/okta","/google-workspace","/email-domains","/people-joins","/fleet","/privacy","/privacy/cookies","/privacy/dpias","/privacy/transfer-assessments","/privacy/processing-activities","/privacy/requests","/trust-center","/settings","/settings/members","/settings/activity","/settings/workspace","/settings/notifications","/settings/responsibilities","/settings/program-scope","/settings/api-tokens","/settings/ai-assistants","/settings/evidence-retention","/settings/import","/settings/company","/settings/scim"];
const name = (p) => p.replace(/^\//, "").replace(/[\/?=&]+/g, "_") || "home";
// record pages: opened by clicking the first row/link of a list
const firsts = [["controls","/controls"],["policies","/policies"],["risk-register","/risk-register"],["vendors","/vendors"],["incidents","/incidents"],["vulnerabilities","/vulnerabilities"],["frameworks","/frameworks"],["audits_engagements","/audits/engagements"],["evidence","/evidence"],["tests_show_all","/tests?show=all"],["crowdstrike-falcon","/crowdstrike-falcon"],["changes","/changes"],["access-reviews","/access-reviews"]];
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
  for (const [w, h] of sizes) {
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1 });
    await ctx.addInitScript(() => localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "light", accent: "monochrome" })));
    const page = await ctx.newPage();
    await page.goto(U + "/");
    await page.getByText("Operator").first().click();
    await page.getByRole("heading", { name: "Home", level: 1 }).waitFor({ timeout: 20000 });
    const shoot = async (n) => {
      await page.waitForLoadState("networkidle").catch(() => {});
      await page.waitForTimeout(600);
      await grow(page);
      await page.screenshot({ path: `${OUT}/${n}-${w}.jpg`, type: "jpeg", quality: 72, fullPage: true });
      await page.setViewportSize({ width: w, height: h });
      console.log("shot", n, w);
    };
    for (const p of paths) {
      const n = name(p);
      if (ONLY && !ONLY.split(",").includes(n)) continue;
      try { await page.goto(U + p); await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 }); await shoot(n); }
      catch (e) { fails.push(`${n}-${w}: ${e.message.split("\n")[0]}`); console.log("FAIL", n, w); }
    }
    for (const [n0, p] of firsts) {
      const n = `record_${n0}`;
      if (ONLY && !ONLY.split(",").includes(n)) continue;
      try {
        await page.goto(U + p);
        await page.getByRole("heading", { level: 1 }).first().waitFor({ timeout: 15000 });
        await page.waitForLoadState("networkidle").catch(() => {});
        // the first link that leaves this page: table rows first, then lists; never breadcrumbs or tabs
        const root = page.locator("main, [role=main]");
        await root.locator("tbody tr a[href], [role=list] a[href], li a[href]").first().waitFor({ timeout: 8000 });
        const index = await root.evaluate((el) => {
          const here = location.pathname + location.search;
          for (const sel of ["tbody tr a[href]", "[role=list] a[href]", "li a[href]"]) {
            const hit = [...el.querySelectorAll(sel)].find((a) => {
              const u = new URL(a.href);
              return u.origin === location.origin && u.pathname + u.search !== here && !a.closest("nav, [role=tablist], [aria-label*=readcrumb]");
            });
            if (hit) { hit.setAttribute("data-crawl-first", ""); return sel; }
          }
          return null;
        });
        if (!index) throw new Error("no record link on the page");
        const link = root.locator("[data-crawl-first]");
        const before = page.url();
        await link.click();
        await page.waitForFunction((b) => location.href !== b, before, { timeout: 8000 });
        await shoot(n);
        console.log("url", n, page.url());
      } catch (e) { fails.push(`${n}-${w}: ${e.message.split("\n")[0]}`); console.log("FAIL", n, w); }
    }
    await ctx.close();
  }
  await browser.close();
  if (fails.length) console.log("FAILURES\n" + fails.join("\n"));
})().catch((e) => { console.error(e); process.exit(1); });
