// Contact sheets of the option shots: one per page and width, rows = main, a, b, c, d; columns = rest, applied, open, date.
// Usage: node sheets.cjs <OPTIONS_DIR>   (writes <OPTIONS_DIR>/sheets/<page>-<width>.png)
const { createRequire } = require("module");
const { chromium } = createRequire(process.env.WEB_PACKAGE_JSON || "/Users/ilkeryoru/openCompliance/apps/web/package.json")("@playwright/test");
const fs = require("fs"), path = require("path");
const DIR = path.resolve(process.argv[2]);
fs.mkdirSync(path.join(DIR, "sheets"), { recursive: true });
const NAMES = { main: "main (today)", a: "A: chips + date chip", b: "B: Filters button + applied chips", c: "C: two rows", d: "D: one search field with tokens" };
(async () => {
  const b = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  for (const pg of ["vulnerabilities", "controls", "changes", "risk-register", "settings-activity"]) for (const w of [1440, 360]) {
    const cellW = w === 1440 ? 640 : 360, cropH = w === 1440 ? 400 : 640;
    const cell = (v, st) => { const f = `${pg}-${v}-${w}-${st}.png`; return fs.existsSync(path.join(DIR, f)) ? `<div class="c"><img src="file://${path.join(DIR, f)}"></div>` : `<div class="c none">not shot</div>`; };
    const html = `<style>body{margin:16px;font:14px -apple-system,sans-serif;background:#fff}h1{font-size:18px;margin:0 0 12px}
      .r{display:grid;grid-template-columns:repeat(4,${cellW}px);gap:10px;margin-bottom:6px}.h{font-weight:600;margin:14px 0 6px}.k{color:#666;font-size:12px}
      .c{width:${cellW}px;height:${cropH}px;overflow:hidden;border:1px solid #ccc;border-radius:6px}.c img{width:${cellW}px;display:block}.none{display:grid;place-items:center;color:#999}</style>
      <h1>/${pg.replace("settings-", "settings/")} at ${w} px</h1><div class="r k"><div>rest</div><div>applied</div><div>open</div><div>date (nothing chosen)</div></div>
      ${["main", "a", "b", "c", "d"].map((v) => `<div class="h">${NAMES[v]}</div><div class="r">${["rest", "applied", "open", "date"].map((st) => cell(v, st)).join("")}</div>`).join("")}`;
    const tmp = path.join(DIR, "sheets", `.${pg}-${w}.html`);
    fs.writeFileSync(tmp, html);
    const page = await b.newPage({ viewport: { width: cellW * 4 + 62, height: 800 }, deviceScaleFactor: w === 1440 ? 1 : 1.5 });
    await page.goto("file://" + tmp); await page.waitForLoadState("networkidle");
    await page.screenshot({ path: path.join(DIR, "sheets", `${pg}-${w}.png`), fullPage: true });
    await page.close(); fs.unlinkSync(tmp);
    console.log("sheet", pg, w);
  }
  await b.close();
})();
