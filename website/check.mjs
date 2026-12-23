// Checks the built website in website/dist: titles, descriptions, headings, links and images.
// Run after the build: node website/check.mjs
import { basePath, directories } from "./lib/paths.mjs";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = join(dirname(fileURLToPath(import.meta.url)), "dist");
const problems = [];
const titles = new Map();
const descriptions = new Map();

// Decodes the entities the `markup` tag (lib/html.mjs) writes, in one pass so "&amp;quot;" stays "&quot;".
const entities = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"' };
function unescape(value) {
  return value.replace(/&(?:amp|lt|gt|quot);/g, (entity) => entities[entity]);
}

function exists(href) {
  const path = href.split("#")[0].split("?")[0];
  if (!path.startsWith(basePath + "/")) return false;
  const plain = join(dist, path.slice(basePath.length));
  if (path.endsWith("/")) return existsSync(join(plain, "index.html"));
  return (existsSync(plain) && statSync(plain).isFile()) || (!directories && existsSync(`${plain}.html`));
}

const redirects = new Set();
const pages = readdirSync(dist, { recursive: true }).filter((f) => f.endsWith(".html"));
for (const file of pages) {
  const text = readFileSync(join(dist, file), "utf8");
  const say = (message) => problems.push(`${file}: ${message}`);
  if (directories && text.includes('<meta http-equiv="refresh"')) {
    const target = text.match(/content="0;url=(https:\/\/github\.com\/[^"]+)"/)?.[1];
    if (!target || !text.includes(`<a href="${target}">`)) say("missing redirect destination or fallback link");
    redirects.add(file);
    continue;
  }
  const title = text.match(/<title>([^<]*)<\/title>/)?.[1] ?? "";
  const description = text.match(/<meta name="description" content="([^"]*)"/)?.[1] ?? "";
  const plainTitle = unescape(title);
  const plainDescription = unescape(description);

  if (!title) say("no <title>");
  if (plainTitle.length > 80) say(`title is ${plainTitle.length} characters (keep it at 80 or fewer)`);
  if (plainDescription.length < 70 || plainDescription.length > 170) say(`description is ${plainDescription.length} characters (70 to 170)`);
  if (titles.has(title)) say(`same title as ${titles.get(title)}`);
  if (descriptions.has(description)) say(`same description as ${descriptions.get(description)}`);
  titles.set(title, file);
  descriptions.set(description, file);

  const h1s = text.match(/<h1[\s>]/g) ?? [];
  if (h1s.length !== 1) say(`${h1s.length} h1 headings (a page needs exactly one)`);
  if (file !== "404.html" && !text.includes('<link rel="canonical" href="https://')) say("no canonical URL");
  if (!text.includes('property="og:image"')) say("no og:image");

  for (const [, img] of text.matchAll(/<img\b([^>]*)>/g)) {
    // An owner's logo beside its name is decorative (lib/marks.mjs); every other image needs words.
    const decorative = img.includes('class="mark"') && img.includes('alt=""');
    if (!decorative && !/\balt="[^"]+"/.test(img)) say(`image without alt text: ${img.slice(0, 80)}`);
    if (!/\bwidth="\d+"/.test(img) || !/\bheight="\d+"/.test(img)) say(`image without width and height: ${img.slice(0, 80)}`);
  }
  for (const [, href] of text.matchAll(/\s(?:href|src|data-source)="(\/[^"]*)"/g)) {
    // Vercel serves its Web Analytics and Speed Insights scripts under /_vercel/ itself.
    if (!href.startsWith("/_vercel/") && !exists(href)) say(`broken internal link ${href}`);
  }
  for (const [, srcset] of text.matchAll(/\ssrcset="([^"]+)"/g)) {
    for (const candidate of srcset.split(",")) {
      const src = candidate.trim().split(/\s+/)[0];
      if (src.startsWith("/") && !exists(src)) say(`broken image candidate ${src}`);
    }
  }
  for (const [, id] of text.matchAll(/href="#([^"]+)"/g)) {
    if (!text.includes(`id="${id}"`)) say(`link to missing anchor #${id}`);
  }
  for (const [, json] of text.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) {
    try {
      JSON.parse(json);
    } catch {
      say("structured data is not valid JSON");
    }
  }
  if (/\sstyle="/.test(text)) say("inline style attribute (the content security policy blocks it)");
}

const sitemap = readFileSync(join(dist, "sitemap.xml"), "utf8");
const listed = new Set([...sitemap.matchAll(/<loc>([^<]*)<\/loc>/g)].map(([, loc]) => new URL(unescape(loc)).pathname));
for (const file of pages) {
  if (file === "404.html" || redirects.has(file)) continue;
  const path = basePath + "/" + file.replace(/(^|\/)index\.html$/, "$1").replace(/\.html$/, "");
  if (!listed.has(path)) problems.push(`sitemap.xml: missing ${path}`);
}

// The README's quick start and the install guide install the same release the site's install commands pin.
const { facts } = await import("./lib/facts.mjs");
for (const file of ["README.md", "docs/install.md"]) {
  const text = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", file), "utf8");
  const pin = `--branch v${facts.release} `;
  if (!text.includes(pin)) problems.push(`${file}: the install commands do not pin release ${facts.release} (${pin.trim()})`);
}

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`Checked ${pages.length} pages: no problems.`);
