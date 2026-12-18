// node pair.cjs <beforeDir> <afterDir> <outDir> name[:beforeName] ...
const { createRequire } = require("module");
const fs = require("fs"), path = require("path");
const { chromium } = createRequire("/Users/ilkeryoru/openCompliance/apps/web/package.json")("@playwright/test");
const [bDir, aDir, out, ...names] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ deviceScaleFactor: 1, viewport: { width: 800, height: 600 } });
  for (const spec of names) {
    const [name, bName = name] = spec.split(":");
    const b = "data:image/png;base64," + fs.readFileSync(path.join(bDir, bName + ".png")).toString("base64");
    const a = "data:image/png;base64," + fs.readFileSync(path.join(aDir, name + ".png")).toString("base64");
    await page.setContent(`<html><body style="margin:0;background:#fff;font:600 28px system-ui">
      <div id=w style="display:inline-flex;gap:24px;padding:16px;align-items:flex-start">
      <div><div style="padding:0 0 12px">Before</div><img id=b src="${b}"></div>
      <div style="width:2px;align-self:stretch;background:#d0d0d0"></div>
      <div><div style="padding:0 0 12px">After</div><img id=a src="${a}"></div></div></body></html>`);
    await page.evaluate(async () => {
      for (const id of ["b", "a"]) { const i = document.getElementById(id); await i.decode(); i.style.width = i.naturalWidth / 2 + "px"; }
    });
    const box = await page.locator("#w").boundingBox();
    await page.setViewportSize({ width: Math.ceil(box.width), height: Math.ceil(box.height) });
    const file = path.join(out, `${name}-pair.png`);
    await page.locator("#w").screenshot({ path: file });
    console.log(file.split("/").pop(), (fs.statSync(file).size / 1e6).toFixed(2) + " MB");
  }
  await browser.close();
})();
