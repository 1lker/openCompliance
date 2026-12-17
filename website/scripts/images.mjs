// Renders the social card, the GitHub social preview and the icons with Playwright.
// Run from the repository root: node website/scripts/images.mjs
// Outputs are committed, so the website build itself needs no browser.
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { markup, raw } from "../lib/html.mjs";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const inter = readFileSync(join(root, "assets/fonts/inter-latin.woff2")).toString("base64");
const serif = readFileSync(join(root, "assets/fonts/source-serif-latin.woff2")).toString("base64");
const shot = readFileSync(join(root, "assets/images/home-detail-1880.webp")).toString("base64");

const base = raw(`
@font-face { font-family: Inter; src: url(data:font/woff2;base64,${inter}) format("woff2"); font-weight: 100 900; }
@font-face { font-family: Serif; src: url(data:font/woff2;base64,${serif}) format("woff2"); font-weight: 200 900; }
* { box-sizing: border-box; margin: 0; }
body { font-family: Inter, sans-serif; -webkit-font-smoothing: antialiased; }
`);

// The logo: a rounded square with a check, as in lib/html.mjs.
const mark = (size, fill = "#1c1b18", check = "#fbfaf7") =>
  markup`<svg width="${size}" height="${size}" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="${fill}"/><path d="M9 16.5l4.5 4.5L23 11.5" fill="none" stroke="${check}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

const PRODUCT_LOOK = `
  body { color: #18181b; background: #ffffff; }
  h1 { font-family: Inter, sans-serif; font-weight: 650; font-size: 66px; line-height: 1.06; letter-spacing: -0.035em; }
  p { color: #52525b; }
  .foot { color: #52525b; }
  .tag { background: #ecebfd; color: #5753c9; }
  .stage { background: #f4f4f8; }
  .stage::before { background: radial-gradient(70% 60% at 30% 0%, #e3e1fb, transparent 70%); }
  .shot { border-color: #e4e4e7; box-shadow: 0 32px 64px -24px rgba(24,24,27,.3); }
`;

function card(width, height, product = false) {
  // product: the app's own look (Inter, indigo) for the GitHub social preview; the website card keeps the site's serif.
  const look = product ? raw(PRODUCT_LOOK) : raw("");
  return markup`<!doctype html><html><head><style>${base}
  body { width: ${width}px; height: ${height}px; overflow: hidden; position: relative; color: #1c1b18; background: #fbfaf7; }
  .text { position: absolute; left: 72px; top: 64px; width: 560px; }
  .brand { display: flex; align-items: center; gap: 14px; font-size: 28px; font-weight: 600; letter-spacing: -0.01em; }
  h1 { margin-top: 52px; font-family: Serif, serif; font-weight: 400; font-size: 74px; line-height: 1.02; letter-spacing: -0.025em; }
  p { margin-top: 26px; font-size: 25px; line-height: 1.45; color: #6e6b63; }
  .foot { position: absolute; left: 72px; bottom: 52px; font-size: 21px; color: #6e6b63; display: flex; gap: 12px; align-items: center; }
  .tag { padding: 5px 14px; border-radius: 999px; background: #e2eee5; color: #165536; font-weight: 500; }
  .stage { position: absolute; left: ${width - 520}px; top: 64px; width: 900px; height: ${height}px; padding: 40px 0 0 40px; border-radius: 28px; background: #f3f1ea; }
  .stage::before { content: ""; position: absolute; inset: 0; border-radius: 28px; background: radial-gradient(70% 60% at 30% 0%, #e2eee5, transparent 70%); }
  .shot { position: relative; border-radius: 14px; overflow: hidden; border: 1px solid #e4e0d5; box-shadow: 0 32px 64px -24px rgba(28,27,24,.3); background: #fff; }
  .shot img { display: block; width: 100%; }
  ${look}
  </style></head><body>
  <div class="stage"><div class="shot"><img src="data:image/webp;base64,${shot}"></div></div>
  <div class="text">
    <div class="brand">${product ? mark(44, "#5753c9", "#ffffff") : mark(44)}Open Compliance</div>
    <h1>Open-source compliance automation</h1>
    <p>${product ? "SOC 2, ISO 27001, GDPR and 26 more frameworks. Self-hosted and free." : "SOC 2, ISO 27001, GDPR, HIPAA and the EU AI Act. Self-hosted and free."}</p>
  </div>
  <div class="foot"><span class="tag">Apache 2.0</span>github.com/1lker/openCompliance</div>
  </body></html>`;
}

function icon(size, padding = 0) {
  return markup`<!doctype html><html><head><style>${base} body { width: ${size}px; height: ${size}px; display: grid; place-items: center; background: ${padding ? "#fbfaf7" : "transparent"}; }</style></head><body>${mark(size - padding * 2)}</body></html>`;
}

const browser = await chromium.launch();
async function render(htmlText, width, height, out, transparent = false) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 1 });
  // Reviewed: the page is built above from constants and committed fonts and images, nothing from outside.
  await page.setContent(String(htmlText), { waitUntil: "load" }); // nosemgrep
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: join(root, out), omitBackground: transparent });
  await page.close();
  console.log(out);
}

await render(card(1200, 630), 1200, 630, "public/og.png");
await render(card(1280, 640, true), 1280, 640, "social-preview.png");
await render(icon(32), 32, 32, "public/favicon-32.png", true);
await render(icon(180, 0), 180, 180, "public/apple-touch-icon.png");
await render(icon(512, 0), 512, 512, "public/icon-512.png", true);
await browser.close();
