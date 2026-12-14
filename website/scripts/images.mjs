// Renders the social card, the GitHub social preview and the icons with Playwright.
// Run from the repository root: node website/scripts/images.mjs
// Outputs are committed, so the website build itself needs no browser.
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const inter = readFileSync(join(root, "assets/fonts/inter-latin.woff2")).toString("base64");
const pixel = readFileSync(join(root, "assets/fonts/departure-mono.woff2")).toString("base64");
const shot = readFileSync(join(root, "assets/images/home-detail-1880.webp")).toString("base64");
const { pixelIcons } = await import("../lib/pixel-icons.mjs");

const base = `
@font-face { font-family: Inter; src: url(data:font/woff2;base64,${inter}) format("woff2"); font-weight: 100 900; }
@font-face { font-family: Pixel; src: url(data:font/woff2;base64,${pixel}) format("woff2"); }
* { box-sizing: border-box; margin: 0; }
body { font-family: Pixel, monospace; -webkit-font-smoothing: antialiased; }
`;

// The logo: a black square with the pixel check, drawn on a 24-unit grid.
const mark = (size, fill = "#121211", check = "#f3f0e7") =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" shape-rendering="crispEdges"><rect width="24" height="24" fill="${fill}"/><path fill="${check}" d="${pixelIcons.check}"/></svg>`;

function card(width, height) {
  return `<!doctype html><html><head><style>${base}
  body { width: ${width}px; height: ${height}px; overflow: hidden; position: relative; color: #121211;
    background-color: #f3f0e7; background-image: radial-gradient(#cfc9b8 1.5px, transparent 1.7px); background-size: 24px 24px; }
  .text { position: absolute; left: 64px; top: 56px; width: 600px; }
  .brand { display: flex; align-items: center; gap: 16px; font-size: 33px; }
  h1 { margin-top: 44px; font-size: 66px; line-height: 1.12; font-weight: 400; }
  h1 .hl { background: #121211; color: #f3f0e7; padding: 0 8px; }
  p { margin-top: 26px; font-family: Inter, sans-serif; font-size: 25px; line-height: 1.4; color: #33322e; }
  .chips { margin-top: 30px; display: flex; flex-wrap: wrap; gap: 10px; }
  .chips span { padding: 8px 12px; border: 3px solid #121211; background: #fbfaf6; font-size: 20px; }
  .foot { position: absolute; left: 64px; bottom: 40px; font-size: 20px; color: #6b685f; display: flex; gap: 12px; align-items: center; }
  .foot b { font-weight: 400; color: #0b6b35; }
  .shot { position: absolute; left: ${width - 500}px; top: 110px; width: 820px; border: 3px solid #121211; background: #fff; box-shadow: 12px 12px 0 #12a150; }
  .bar { height: 34px; background: #fbfaf6; border-bottom: 3px solid #121211; display: flex; gap: 8px; align-items: center; padding-left: 12px; font-size: 14px; color: #6b685f; }
  .bar i { width: 13px; height: 13px; border: 3px solid #121211; background: #d3cec0; }
  .bar span { margin-left: 8px; letter-spacing: .06em; }
  .shot img { display: block; width: 100%; }
  .dither { position: absolute; left: 0; right: 0; bottom: 0; height: 12px; background: repeating-linear-gradient(90deg, #121211 0 4px, transparent 4px 8px); opacity: .9; }
  </style></head><body>
  <div class="shot"><div class="bar"><i></i><i></i><i></i><span>OPEN-COMPLIANCE</span></div><img src="data:image/webp;base64,${shot}"></div>
  <div class="text">
    <div class="brand">${mark(48)}Open Compliance</div>
    <h1>Open-source <span class="hl">compliance</span> automation</h1>
    <p>Self-hosted and free. 22 frameworks, 40 evidence connectors.</p>
    <div class="chips"><span>SOC 2</span><span>ISO 27001</span><span>GDPR</span><span>HIPAA</span><span>EU AI Act</span></div>
  </div>
  <div class="foot"><b>■ Apache 2.0</b> · github.com/1lker/openCompliance</div>
  <div class="dither"></div>
  </body></html>`;
}

function icon(size, padding = 0) {
  return `<!doctype html><html><head><style>${base} body { width: ${size}px; height: ${size}px; display: grid; place-items: center; background: ${padding ? "#f3f0e7" : "transparent"}; }</style></head><body>${mark(size - padding * 2)}</body></html>`;
}

const browser = await chromium.launch();
async function render(htmlText, width, height, out, transparent = false) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 1 });
  await page.setContent(htmlText, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: join(root, out), omitBackground: transparent });
  await page.close();
  console.log(out);
}

await render(card(1200, 630), 1200, 630, "public/og.png");
await render(card(1280, 640), 1280, 640, "social-preview.png");
await render(icon(32), 32, 32, "public/favicon-32.png", true);
await render(icon(180, 0), 180, 180, "public/apple-touch-icon.png");
await render(icon(512, 0), 512, 512, "public/icon-512.png", true);
await browser.close();
