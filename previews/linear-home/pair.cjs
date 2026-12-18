// Before | after pair: two shots side by side at their own width, 30 px apart, each under a caption.
// Usage: node pair.cjs <before.png> <after.png> <out.png> "<before caption>" "<after caption>"
const { createRequire } = require("module");
const path = require("path");
const fs = require("fs");
const req = createRequire(process.env.WEB_PACKAGE_JSON
  || path.join(process.env.HOME, "openCompliance/apps/web/package.json"));
const { chromium } = req("@playwright/test");

const [before, after, out, capBefore, capAfter] = process.argv.slice(2);
if (!capAfter) { console.error("usage: node pair.cjs <before> <after> <out> <cap-before> <cap-after>"); process.exit(2); }
const png = (f) => {
  const b = fs.readFileSync(f);
  return { src: `data:image/png;base64,${b.toString("base64")}`, w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
};
const esc = (s) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
(async () => {
  const [a, b] = [png(before), png(after)];
  const width = a.w + b.w + 30;
  const col = (img, cap) => `<div><div class="cap">${esc(cap)}</div><img src="${img.src}" width="${img.w}" height="${img.h}"></div>`;
  const html = `<!doctype html><html><head><style>
    html,body{margin:0;background:#e8e8e8;font:600 ${a.w < 600 ? 22 : 30}px -apple-system,system-ui,sans-serif;color:#111}
    .row{display:flex;gap:30px;align-items:flex-start;width:${width}px}
    .cap{height:60px;line-height:60px;padding:0 12px;white-space:nowrap;overflow:hidden}
    img{display:block}
  </style></head><body><div class="row">${col(a, capBefore)}${col(b, capAfter)}</div></body></html>`;
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width, height: 800 } });
  await page.setContent(html);
  await page.screenshot({ path: out, fullPage: true });
  await browser.close();
  console.log("PAIR", out);
})().catch((e) => { console.error(e); process.exit(1); });
