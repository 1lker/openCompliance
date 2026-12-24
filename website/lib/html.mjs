// Small helpers for building the pages as HTML.
//
// `markup` is a template tag that escapes every value it interpolates, unless the value is markup
// already: the result of another `markup` template, of `raw`, or of a helper below. So a
// name, a label or a number from the page data can never turn into a tag. Text written as HTML on
// purpose in this repository (a page's lead, a FAQ answer, a rendered doc) goes in through `raw`.

class Markup {
  #value;
  constructor(value) {
    this.#value = value;
  }
  toString() {
    return this.#value;
  }
}

function escapeText(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// HTML written in this repository, trusted as is.
export function raw(value) {
  return value instanceof Markup ? value : new Markup(String(value));
}

function part(value) {
  if (value === false || value == null) return "";
  if (Array.isArray(value)) return value.map(part).join("");
  if (value instanceof Markup) return value.toString();
  return escapeText(value);
}

// Joins template parts, escaping each value and dropping false, null and undefined so conditionals
// read cleanly. Arrays are joined without separators.
export function markup(strings, ...values) {
  let out = strings[0];
  values.forEach((value, index) => {
    out += part(value) + strings[index + 1];
  });
  return new Markup(out);
}

const paths = {
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="M16 16l5 5"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  shield: '<path d="M12 3l7 3v5.5c0 4.4-3 8.2-7 9.5-4-1.3-7-5.1-7-9.5V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
  plug: '<path d="M9 3v5M15 3v5M7 8h10v3a5 5 0 01-10 0V8zM12 16v5"/>',
  layers: '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/>',
  file: '<path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>',
  alert: '<path d="M12 4l9 16H3l9-16z"/><path d="M12 10v4M12 17.5v.01"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0113 0M16 4.5a3.5 3.5 0 010 7M18 14a6 6 0 013.5 6"/>',
  clipboard: '<rect x="6" y="4" width="12" height="17" rx="2"/><path d="M9 4V3h6v1M9 11l2 2 4-4M9 17h6"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
  inbox: '<path d="M4 13l2.5-8h11L20 13v6H4v-6z"/><path d="M4 13h5l1 2h4l1-2h5"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/>',
  code: '<path d="M9 8l-4 4 4 4M15 8l4 4-4 4"/>',
  sparkle: '<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3zM19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16z"/>',
  server: '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/><path d="M8 7.5v.01M8 16.5v.01"/>',
  lock: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
  eye: '<path d="M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7-9.5-7-9.5-7z"/><circle cx="12" cy="12" r="3"/>',
  scale: '<path d="M12 4v16M7 20h10M5 8h14M5 8l-3 6a3 3 0 006 0L5 8zM19 8l-3 6a3 3 0 006 0l-3-6z"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  github:
    '<path fill="currentColor" stroke="none" d="M12 2C6.5 2 2 6.6 2 12.2c0 4.5 2.9 8.3 6.8 9.7.5.1.7-.2.7-.5v-1.7c-2.8.6-3.4-1.4-3.4-1.4-.5-1.2-1.1-1.5-1.1-1.5-.9-.6.1-.6.1-.6 1 .1 1.5 1.1 1.5 1.1.9 1.6 2.4 1.1 2.9.8.1-.7.4-1.1.6-1.4-2.2-.3-4.6-1.1-4.6-5 0-1.1.4-2 1-2.7-.1-.3-.4-1.3.1-2.7 0 0 .8-.3 2.8 1a9.4 9.4 0 015 0c1.9-1.3 2.8-1 2.8-1 .5 1.4.2 2.4.1 2.7.6.7 1 1.6 1 2.7 0 3.9-2.4 4.7-4.6 5 .4.3.7.9.7 1.9v2.8c0 .3.2.6.7.5a10.2 10.2 0 006.8-9.7C22 6.6 17.5 2 12 2z"/>',
  star: '<path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.8l-5.2 2.8 1-5.8-4.3-4.1 5.9-.9L12 3.5z"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 00-2-2H6a2 2 0 00-2 2v8a2 2 0 002 2h2"/>',
};

export function icon(name, { size = 20, label } = {}) {
  const body = paths[name];
  if (!body) throw new Error(`Unknown icon: ${name}`);
  const a11y = label ? markup`role="img" aria-label="${label}"` : raw('aria-hidden="true"');
  return markup`<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" ${a11y}>${raw(body)}</svg>`;
}

export const logo = raw(`<svg class="logo-mark" width="28" height="28" viewBox="0 0 64 64" fill="none" aria-hidden="true"><path d="M51.41 27.16A20 20 0 1 1 36.84 12.59" stroke="currentColor" stroke-width="9.5"/><circle cx="46.14" cy="17.86" r="6" fill="var(--accent)"/></svg>`);

// Crops of the screenshots without the sidebar (see scripts/images.py), as [width, height].
const details = { controls: [940, 530], frameworks: [940, 585] };

// The app's home screen, in the visitor's appearance: the whole screen on a computer and the
// phone layout on a phone, where the wide one would be too small to read.
export function homeScreen(alt) {
  const dark = "(prefers-color-scheme: dark)";
  const phone = "(max-width: 760px)";
  const wide = (name) => `/assets/images/${name}-1440.webp 1440w, /assets/images/${name}-2880.webp 2880w`;
  const sizes = "(min-width: 1320px) 1240px, 94vw";
  return markup`<picture>
      <source media="${phone} and ${dark}" srcset="/assets/images/phone-home-dark-720.webp" width="720" height="1560">
      <source media="${phone}" srcset="/assets/images/phone-home-720.webp" width="720" height="1560">
      <source media="${dark}" srcset="${wide("home-dark")}" sizes="${sizes}">
      <img src="/assets/images/home-1440.webp" srcset="${wide("home")}" sizes="${sizes}" width="1440" height="766" alt="${alt}" loading="lazy" decoding="async">
    </picture>`;
}

// A crop of a screenshot without the sidebar (see scripts/images.py), for the guides.
export function detail(name, alt) {
  const [w, h] = details[name];
  const img = markup`<img src="/assets/images/${name}-detail-${w}.webp" srcset="/assets/images/${name}-detail-${w}.webp ${w}w, /assets/images/${name}-detail-${w * 2}.webp ${w * 2}w" sizes="(min-width: 960px) 660px, 94vw" width="${w}" height="${h}" alt="${alt}" loading="lazy" decoding="async">`;
  return frame(img);
}

function frame(img) {
  return markup`<figure class="shot">
    <div class="shot-frame">${img}</div>
  </figure>`;
}

// Questions are text; answers are HTML written in this repository.
export function faq(items) {
  return markup`<div class="faq">${items.map(
    ([q, a]) => markup`<details><summary><h3>${q}</h3><span class="faq-sign" aria-hidden="true"></span></summary><div class="faq-body">${raw(a)}</div></details>`,
  )}</div>`;
}

/** Plain text of an answer for structured data: removes tags until none is left, so a tag split
 * around another (`<<b>i>`) cannot survive one pass. */
export function stripTags(text) {
  let previous;
  do {
    previous = text;
    text = text.replace(/<[^>]*>/g, "");
  } while (text !== previous);
  return text;
}
