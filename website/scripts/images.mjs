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
const font = readFileSync(join(root, "assets/fonts/inter-latin.woff2")).toString("base64");
const shot = readFileSync(join(root, "assets/images/home-1440.webp")).toString("base64");

const base = `
@font-face { font-family: Inter; src: url(data:font/woff2;base64,${font}) format("woff2"); font-weight: 100 900; }
* { box-sizing: border-box; margin: 0; }
body { font-family: Inter, sans-serif; -webkit-font-smoothing: antialiased; }
`;

const mark = (size, fill = "#0b0b0c", check = "#fff") =>
  `<svg width="${size}" height="${size}" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="${fill}"/><path d="M9 16.5l4.5 4.5L23 11.5" fill="none" stroke="${check}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

function card(width, height) {
  return `<!doctype html><html><head><style>${base}
  body { width: ${width}px; height: ${height}px; overflow: hidden; position: relative; background: #fff; color: #0b0b0c; }
  .grid { position: absolute; inset: 0;
    background:
      radial-gradient(520px 320px at 18% 20%, rgba(21,128,61,.16), transparent 70%),
      linear-gradient(to right, #ececef 1px, transparent 1px) 0 0 / 48px 48px,
      linear-gradient(to bottom, #ececef 1px, transparent 1px) 0 0 / 48px 48px; }
  .grid::after { content: ""; position: absolute; inset: 0; background: linear-gradient(100deg, rgba(255,255,255,.2) 0%, #fff 75%); }
  .text { position: absolute; left: 72px; top: 60px; width: 560px; }
  .brand { display: flex; align-items: center; gap: 14px; font-size: 30px; font-weight: 650; letter-spacing: -0.02em; }
  h1 { margin-top: 40px; font-size: 62px; line-height: 1.02; letter-spacing: -0.045em; font-weight: 750; }
  p { margin-top: 22px; font-size: 24px; line-height: 1.4; color: #4b4d54; }
  .chips { margin-top: 30px; display: flex; flex-wrap: wrap; gap: 10px; }
  .chips span { padding: 8px 14px; border-radius: 999px; border: 1px solid #d6d6db; background: #fff; font-size: 19px; font-weight: 550; }
  .foot { position: absolute; left: 72px; bottom: 44px; font-size: 20px; color: #5d5f66; display: flex; gap: 10px; align-items: center; }
  .foot b { color: #15803d; font-weight: 600; }
  .shot { position: absolute; left: ${width - 520}px; top: 92px; width: 900px; border-radius: 16px; overflow: hidden; border: 1px solid #d6d6db; box-shadow: 0 40px 80px -30px rgba(16,24,40,.4); background: #fff; }
  .bar { height: 30px; background: #f4f4f5; border-bottom: 1px solid #e4e4e7; display: flex; gap: 7px; align-items: center; padding-left: 14px; }
  .bar i { width: 11px; height: 11px; border-radius: 50%; background: #d4d4d8; }
  .shot img { display: block; width: 100%; }
  </style></head><body>
  <div class="grid"></div>
  <div class="shot"><div class="bar"><i></i><i></i><i></i></div><img src="data:image/webp;base64,${shot}"></div>
  <div class="text">
    <div class="brand">${mark(48)}Open Compliance</div>
    <h1>Open-source compliance automation</h1>
    <p>Self-hosted. Free. 22 frameworks and 40 evidence connectors.</p>
    <div class="chips"><span>SOC 2</span><span>ISO 27001</span><span>GDPR</span><span>HIPAA</span><span>EU AI Act</span></div>
  </div>
  <div class="foot"><b>Apache 2.0</b> · github.com/1lker/openCompliance</div>
  </body></html>`;
}

function icon(size, padding = 0) {
  return `<!doctype html><html><head><style>${base} body { width: ${size}px; height: ${size}px; display: grid; place-items: center; background: ${padding ? "#fff" : "transparent"}; }</style></head><body>${mark(size - padding * 2)}</body></html>`;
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
