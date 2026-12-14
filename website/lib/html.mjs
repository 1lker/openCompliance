import { pixelIcons } from "./pixel-icons.mjs";

// Small helpers for building the pages as HTML strings.

export function esc(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// Joins template parts, dropping false, null and undefined so conditionals read cleanly.
export function html(strings, ...values) {
  let out = "";
  strings.forEach((part, index) => {
    out += part;
    if (index < values.length) {
      const value = values[index];
      if (Array.isArray(value)) out += value.filter((v) => v !== false && v != null).join("");
      else if (value !== false && value != null) out += value;
    }
  });
  return out;
}

// A pixel icon (see pixel-icons.mjs), drawn on a 24x24 grid with crisp edges.
export function icon(name, { size = 24, label } = {}) {
  const body = pixelIcons[name];
  if (!body) throw new Error(`Unknown icon: ${name}`);
  const a11y = label ? `role="img" aria-label="${esc(label)}"` : 'aria-hidden="true"';
  return `<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="currentColor" shape-rendering="crispEdges" ${a11y}><path d="${body}"/></svg>`;
}

export const logo = `<svg class="logo-mark" width="28" height="28" viewBox="0 0 24 24" shape-rendering="crispEdges" aria-hidden="true"><rect width="24" height="24" fill="currentColor"/><path fill="var(--logo-check)" d="${pixelIcons.check}"/></svg>`;

// Crops of the screenshots without the sidebar (see scripts/images.py), as [width, height].
const details = { home: [940, 605], evidence: [940, 600], controls: [940, 530], frameworks: [940, 585] };

// A screenshot of the app inside a light browser frame. `name` is a file stem in assets/images.
export function screenshot(name, alt, { eager = false, caption, sizes = "(min-width: 1200px) 1120px, 94vw" } = {}) {
  const load = eager ? 'fetchpriority="high"' : 'loading="lazy"';
  let img = `<img src="/assets/images/${name}-1440.webp" srcset="/assets/images/${name}-1440.webp 1440w, /assets/images/${name}-2880.webp 2880w" sizes="${sizes}" width="1440" height="900" alt="${esc(alt)}" ${load} decoding="async">`;
  if (details[name]) {
    // On a phone the full screen is too small to read, so show the crop without the sidebar.
    const [w, h] = details[name];
    img = `<picture><source media="(max-width: 760px)" srcset="/assets/images/${name}-detail-${w}.webp ${w}w, /assets/images/${name}-detail-${w * 2}.webp ${w * 2}w" sizes="94vw" width="${w}" height="${h}">${img}</picture>`;
  }
  return frame(img, caption);
}

// A crop of a screenshot without the sidebar (see scripts/images.py), for half-width sections.
export function detail(name, alt) {
  const [w, h] = details[name];
  const img = `<img src="/assets/images/${name}-detail-${w}.webp" srcset="/assets/images/${name}-detail-${w}.webp ${w}w, /assets/images/${name}-detail-${w * 2}.webp ${w * 2}w" sizes="(min-width: 960px) 660px, 94vw" width="${w}" height="${h}" alt="${esc(alt)}" loading="lazy" decoding="async">`;
  return frame(img);
}

function frame(img, caption) {
  return html`<figure class="shot">
    <div class="shot-frame"><div class="shot-bar" aria-hidden="true"><span class="shot-dots"><i></i><i></i><i></i></span><span class="shot-title">open-compliance</span></div>${img}</div>
    ${caption ? `<figcaption>${caption}</figcaption>` : ""}
  </figure>`;
}

export function faq(items) {
  return html`<div class="faq">${items.map(
    ([q, a]) => html`<details><summary><h3>${q}</h3><span class="faq-sign" aria-hidden="true"></span></summary><div class="faq-body">${a}</div></details>`,
  )}</div>`;
}
