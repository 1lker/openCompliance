// Builds the public website into website/dist. Run npm ci in website/ first.
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { directories, mount, outputFile } from "./lib/paths.mjs";
import { buildDocs } from "./lib/docs.mjs";
import { site } from "./site.config.mjs";
import { markup } from "./lib/html.mjs";
import { absolute, layout } from "./lib/layout.mjs";
import { lastChanged } from "./lib/dates.mjs";
import { llms, llmsFull, robots } from "./lib/crawlers.mjs";

const root = dirname(fileURLToPath(import.meta.url));
const dist = join(root, "dist");

async function starCount() {
  if (process.env.OC_SITE_OFFLINE) return null;
  try {
    const response = await fetch(site.repoApi, {
      headers: { accept: "application/vnd.github+json", "user-agent": "open-compliance-website-build" },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) return null;
    const count = (await response.json()).stargazers_count;
    if (typeof count !== "number" || count < site.showStarsFrom) return null;
    return count >= 1000 ? `${(count / 1000).toFixed(count >= 10000 ? 0 : 1)}k` : String(count);
  } catch {
    return null;
  }
}

function hashed(file, ...prefix) {
  const content = Buffer.concat([...prefix, file].map((name) => readFileSync(join(root, "assets", name))));
  const hash = createHash("sha256").update(content).digest("hex").slice(0, 10);
  const [name, ext] = file.split(".");
  return { href: `/assets/${name}.${hash}.${ext}`, content };
}

rmSync(dist, { recursive: true, force: true });
mkdirSync(join(dist, "assets"), { recursive: true });
cpSync(join(root, "assets", "fonts"), join(dist, "assets", "fonts"), { recursive: true });
cpSync(join(root, "assets", "images"), join(dist, "assets", "images"), { recursive: true });
cpSync(join(root, "public"), dist, { recursive: true });

const css = hashed("site.css", "theme.css");
const docsCss = hashed("docs.css", "theme.css");
const js = hashed("site.js");
const docsJs = hashed("docs.js");
for (const asset of [css, docsCss, js, docsJs]) {
  writeFileSync(join(dist, asset.href), asset.content);
}

const stars = await starCount();
const pages = buildDocs(root, dist, { css: docsCss.href, js: docsJs.href });
for (const file of readdirSync(join(root, "pages")).sort()) {
  if (!file.endsWith(".mjs")) continue;
  const page = (await import(pathToFileURL(join(root, "pages", file)).href)).default;
  page.file = `website/pages/${file}`;
  pages.push(page);
  const output = page.output ?? outputFile(page.path);
  mkdirSync(dirname(join(dist, output)), { recursive: true });
  writeFileSync(join(dist, output), mount(layout(page, { stars, cssHref: css.href, jsHref: js.href })));
}

// GitHub Pages has no server-side redirects. Mirror the former guide URLs
// from Vercel without publishing the contributor documents or indexing them.
if (directories) {
  const { redirects } = JSON.parse(readFileSync(join(root, "vercel.json"), "utf8"));
  for (const { source, destination, has } of redirects) {
    // A redirect that depends on a request header has no static equivalent.
    if (has || !source.startsWith("/docs/")) continue;
    const output = join(dist, outputFile(source));
    mkdirSync(dirname(output), { recursive: true });
    writeFileSync(output, String(markup`<!doctype html>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<meta http-equiv="refresh" content="0;url=${destination}">
<link rel="canonical" href="${destination}">
<title>${source}</title>
<a href="${destination}">${destination}</a>`));
  }
}

// The day a page was last reviewed, or the last commit to its source. A page with neither has no date.
const changed = lastChanged(site.repo);
const indexed = pages.filter((p) => p.sitemap !== false && !p.noindex).sort((a, b) => a.path.localeCompare(b.path));
const urls = indexed.map((p) => {
  const date = p.updated ?? changed.get(p.file);
  return markup`  <url><loc>${absolute(p.path)}</loc>${date && markup`<lastmod>${date}</lastmod>`}</url>
`;
});
writeFileSync(
  join(dist, "sitemap.xml"),
  String(markup`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls}</urlset>
`),
);
writeFileSync(join(dist, "robots.txt"), robots());
writeFileSync(join(dist, "llms.txt"), llms(indexed));
writeFileSync(join(dist, "llms-full.txt"), llmsFull(indexed));

const expires = new Date(Date.now() + 1000 * 60 * 60 * 24 * 300).toISOString().replace(/\.\d+Z$/, "Z");
mkdirSync(join(dist, ".well-known"), { recursive: true });
writeFileSync(
  join(dist, ".well-known", "security.txt"),
  `Contact: ${site.repo}/security/advisories/new\nPolicy: ${site.repo}/blob/main/SECURITY.md\nPreferred-Languages: en, tr\nCanonical: ${site.url}/.well-known/security.txt\nExpires: ${expires}\n`,
);

console.log(`Built ${pages.length} pages into ${dist}${stars ? ` (stars: ${stars})` : ""}`);
