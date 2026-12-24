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
const display = readFileSync(join(root, "assets/fonts/schibsted-grotesk-latin.woff2")).toString("base64");
const shot = readFileSync(join(root, "assets/images/home-2880.webp")).toString("base64");

const base = raw(`
@font-face { font-family: Inter; src: url(data:font/woff2;base64,${inter}) format("woff2"); font-weight: 100 900; }
@font-face { font-family: Display; src: url(data:font/woff2;base64,${display}) format("woff2"); font-weight: 400 900; }
* { box-sizing: border-box; margin: 0; }
body { font-family: Inter, sans-serif; -webkit-font-smoothing: antialiased; }
`);

// The logo: an open ring closed by a dot, as in lib/html.mjs. With a tile it is the app icon: the glyph in white on the tile.
// Reviewed: the values below are fixed sizes and colours from this file (`nosemgrep`).
const GLYPH = (ring, dot) => `<path d="M51.41 27.16A20 20 0 1 1 36.84 12.59" fill="none" stroke="${ring}" stroke-width="9.5"/><circle cx="46.14" cy="17.86" r="6" fill="${dot}"/>`; // nosemgrep
const mark = (size, tile = "") =>
  raw(tile
    ? `<svg width="${size}" height="${size}" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="${tile}"/><g transform="translate(9.6 9.6) scale(.7)">${GLYPH("#fff", "#fff")}</g></svg>` // nosemgrep
    : `<svg width="${size}" height="${size}" viewBox="0 0 64 64">${GLYPH("#14161c", "#4f48c4")}</svg>`); // nosemgrep

// The app's sidebar takes this much of a 1440 px screenshot; the card starts beside it.
const SIDEBAR = 262;
const SHOT_WIDTH = 1240;

// The website's social card and the GitHub social preview differ in size only.
function card(width, height) {
  return markup`<!doctype html><html><head><style>${base}
  body { width: ${width}px; height: ${height}px; overflow: hidden; position: relative; color: #14161c; background: #fff; }
  .text { position: absolute; left: 64px; top: 60px; width: 600px; }
  .brand { display: flex; align-items: center; gap: 14px; font-size: 28px; font-weight: 600; letter-spacing: -0.01em; }
  h1 { margin-top: 48px; font-family: Display, sans-serif; font-weight: 600; font-size: 68px; line-height: 1.02; letter-spacing: -0.038em; }
  p { margin-top: 28px; font-size: 24px; line-height: 1.45; color: #3a3e49; }
  .foot { position: absolute; left: 64px; bottom: 52px; font-size: 21px; color: #5f6472; }
  .stage { position: absolute; left: ${width - 480}px; top: 0; width: 480px; height: ${height}px; padding: 60px 0 0 44px; background: #ecebfc; overflow: hidden; }
  .shot { width: ${SHOT_WIDTH}px; height: ${height}px; overflow: hidden; border-radius: 14px 0 0 0; background: #fff; }
  .shot img { display: block; width: ${SHOT_WIDTH}px; margin-left: -${Math.round((SIDEBAR * SHOT_WIDTH) / 1440)}px; }
  </style></head><body>
  <div class="stage"><div class="shot"><img src="data:image/webp;base64,${shot}"></div></div>
  <div class="text">
    <div class="brand">${mark(46)}Open Compliance</div>
    <h1>Open-source compliance automation</h1>
    <p>SOC 2, ISO 27001, GDPR, HIPAA and the EU AI Act. Self-hosted and free.</p>
  </div>
  <div class="foot">Apache 2.0 · github.com/1lker/openCompliance</div>
  </body></html>`;
}

// An icon: the glyph on a tile. `bleed` fills the corners with the tile's colour, for systems that cut their own shape.
function icon(size, tile, bleed = false) {
  return markup`<!doctype html><html><head><style>${base} body { width: ${size}px; height: ${size}px; display: grid; place-items: center; background: ${bleed ? tile : "transparent"}; }</style></head><body>${mark(size, tile)}</body></html>`;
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
await render(card(1280, 640), 1280, 640, "social-preview.png");
const SITE_TILE = "#1d6b45";
await render(icon(32, SITE_TILE), 32, 32, "public/favicon-32.png", true);
await render(icon(180, SITE_TILE, true), 180, 180, "public/apple-touch-icon.png");
await render(icon(512, SITE_TILE), 512, 512, "public/icon-512.png", true);
// The app's own icons are the same files (apps/web/src/ui/brand).
await render(icon(32, SITE_TILE), 32, 32, "../apps/web/src/ui/brand/favicon-32.png", true);
await render(icon(180, SITE_TILE, true), 180, 180, "../apps/web/src/ui/brand/apple-touch-icon.png");
await browser.close();
