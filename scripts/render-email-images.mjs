#!/usr/bin/env node
// Draws the pictures of the emails the server sends: many mail programs show no SVG, so each drawing
// in apps/api/crates/views/src/notifications/email is kept as SVG and sent as a PNG, once for a light
// and once for a dark page. Run it after changing a drawing, and commit the PNG files with it.
//
//   node scripts/render-email-images.mjs
//
// It needs Playwright's Chromium; CHROMIUM_PATH names another one.
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { chromium } = createRequire(join(root, "apps/web/package.json"))("@playwright/test");
const source = join(root, "apps/api/crates/views/src/notifications/email");
const output = join(source, "png");
/** Pixels per CSS pixel: sharp on a phone's screen. */
const SCALE = 3;
const THEMES = {
  light: { ink: "#141413", tint: "#e3dfd3", paper: "#ffffff", dot: "#1d6b45", halo: "#ffffff" },
  dark: { ink: "#f1efe8", tint: "#5a554c", paper: "#1f1e1d", dot: "#6cc896", halo: "none" },
};
const mark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="4 4 56 56"><g fill="none">
  <path class="ring" d="M51.41 27.16A20 20 0 1 1 36.84 12.59"/><circle class="dot" cx="46.14" cy="17.86" r="6"/></g></svg>`;
const read = (folder) =>
  readdirSync(join(source, folder))
    .filter((name) => name.endsWith(".svg"))
    .map((name) => [name.slice(0, -4), readFileSync(join(source, folder, name), "utf8")]);

// A program that darkens the page by itself keeps the light picture, so its ink stands on a white edge
// that nobody sees on a white page.
const halo = ({ halo }, radius) =>
  halo === "none" ? "" : `filter:${"drop-shadow(0 0 0.6px #fff) ".repeat(radius)};`;
const drawings = (theme) => [
  ...read("art").map(([name, svg]) => ({
    name,
    size: 96,
    svg: svg.replace(/<svg([^>]*)>/, '<svg$1><g filter="url(#hand)">').replace("</svg>", "</g></svg>"),
    style: `overflow:visible;${halo(theme, 3)}`,
  })),
  ...read("icons").map(([name, svg]) => ({ name: `icon-${name}`, size: 18, svg, style: halo(theme, 2) })),
  { name: "mark", size: 24, svg: mark, style: halo(theme, 2) },
];

mkdirSync(output, { recursive: true });
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
const page = await browser.newPage({ deviceScaleFactor: SCALE });
for (const [mode, theme] of Object.entries(THEMES)) {
  for (const { name, size, svg, style } of drawings(theme)) {
    await page.setContent(`<style>
      body{margin:0;background:transparent}
      #picture{width:${size}px;height:${size}px;color:${theme.ink}}
      #picture svg{display:block;width:100%;height:100%;${style}}
      .ink{stroke:${theme.ink};stroke-width:3;stroke-linecap:round;stroke-linejoin:round;fill:none}
      .heavy{stroke-width:4.5} .paper{fill:${theme.paper}} .tint{fill:${theme.tint}}
      .ring{stroke:${theme.ink};stroke-width:9.5} .dot{fill:${theme.dot}}
    </style>
    <svg width="0" height="0" style="position:absolute"><filter id="hand" x="-10%" y="-10%" width="120%" height="120%">
      <feTurbulence type="fractalNoise" baseFrequency="0.045" numOctaves="1" seed="7"/>
      <feDisplacementMap in="SourceGraphic" scale="3.2" xChannelSelector="R" yChannelSelector="G"/>
    </filter></svg><div id="picture">${svg}</div>`);
    const picture = await page.locator("#picture").screenshot({ omitBackground: true });
    writeFileSync(join(output, `${name}-${mode}.png`), picture);
  }
}
await browser.close();
