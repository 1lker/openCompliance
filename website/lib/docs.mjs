import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import GithubSlugger from "github-slugger";
import MarkdownIt from "markdown-it";
import { basePath, mount, outputFile, route } from "./paths.mjs";
import { site } from "../site.config.mjs";
import { icon, logo, markup, raw } from "./html.mjs";
import { absolute, breadcrumbSchema, headMeta, organization } from "./layout.mjs";
import { language, t } from "./docs-i18n.mjs";

// Only public guides belong here. This order also drives previous and next.
const groups = {
  start: [
    "README", "install", "self-hosting", "hardening", "helm",
    "updates", "find-your-way", "concepts", "glossary", "languages", "migrations",
  ],
  connectors: [
    "first-connector", "connector-setup",
    "connectors/1password-setup", "connectors/anthropic-setup", "connectors/auth0-setup",
    "connectors/aws-account-setup", "connectors/azure-devops-services-setup", "connectors/azure-setup",
    "connectors/bamboohr-setup", "connectors/bitbucket-cloud-setup", "connectors/clerk-setup",
    "connectors/cloudflare-setup", "connectors/confluence-setup", "connectors/crowdstrike-falcon-setup",
    "connectors/datadog-setup", "connectors/deel-setup", "connectors/digitalocean-setup",
    "connectors/doppler-setup",
    "connectors/email-domain-setup", "connectors/fleet-setup", "connectors/github-app-setup",
    "connectors/gitlab-setup", "connectors/google-cloud-setup", "connectors/google-workspace-setup",
    "connectors/hetzner-setup", "connectors/hibob-setup", "connectors/jamf-pro-setup", "connectors/jira-cloud-setup",
    "connectors/jumpcloud-setup", "connectors/kandji-iru-setup", "connectors/knowbe4-setup",
    "connectors/kubernetes-setup", "connectors/linear-setup", "connectors/microsoft-defender-for-endpoint-setup",
    "connectors/microsoft-entra-id-setup", "connectors/microsoft-intune-setup", "connectors/mongodb-atlas-setup",
    "connectors/netlify-setup", "connectors/notion-setup", "connectors/oci-setup",
    "connectors/okta-setup", "connectors/openai-setup", "connectors/pagerduty-setup",
    "connectors/people-joins-setup", "connectors/personio-setup", "connectors/posthog-setup",
    "connectors/qualys-vmdr-setup", "connectors/render-setup", "connectors/rippling-setup",
    "connectors/sentinelone-setup", "connectors/sentry-setup", "connectors/slack-setup",
    "connectors/snowflake-setup", "connectors/snyk-setup", "connectors/sophos-central-setup",
    "connectors/supabase-setup", "connectors/tailscale-setup", "connectors/tenable-vulnerability-management-setup",
    "connectors/terraform-setup",
    "connectors/vercel-setup", "connectors/website-setup", "connectors/zendesk-setup",
    "jamf-pro-setup", "kandji-setup",
    "microsoft-intune-setup", "qualys-vmdr-setup", "snowflake-setup",
    "snyk-setup", "tenable-vm-setup", "task-sync",
  ],
  frameworks: [
    "first-framework", "framework-packs", "iso-27001", "hipaa-risk-assessment", "controls", "tests", "risks",
    "governance",
    "policies", "people", "access-reviews", "vendor-register", "vulnerabilities",
    "changes", "response", "privacy",
  ],
  evidence: [
    "first-audit", "internal-audits", "approval-example", "evidence-documents", "signature-requests",
    "offline-verification", "trust-center",
  ],
  integration: ["api", "embedding", "cli", "infrastructure-code", "ai-drafting"],
  operate: [
    "operations", "sign-in-and-access", "saml", "permissions",
    "notifications", "workspace-recovery", "recovery-drill",
    "server-encryption", "encryption-rotation", "cryptography", "security-scans",
  ],
};

const pages = Object.entries(groups).flatMap(([topic, ids]) =>
  ids.map((id) => ({
    group: t(topic), label: t(id), file: `docs/${id}.md`, path: id === "README" ? "/docs" : `/docs/${id}`,
  })),
);

function resolveLink(file, href, dist) {
  if (/^(?:[a-z]+:|\/|#)/i.test(href)) return href;
  const [relative, suffix] = href.split(/([?#].*)/);
  const target = posix.join(posix.dirname(file), relative);
  if (/^docs\/images\/[\w.-]+\.(png|gif)$/i.test(target)) {
    const asset = join(dist, "assets", target);
    mkdirSync(dirname(asset), { recursive: true });
    copyFileSync(join(dist, "../..", target), asset);
    return `/assets/${target}` + (suffix ?? "");
  }
  const path = pages.find((page) => page.file === target)?.path;
  return (path ?? `${site.repo}/blob/main/${target}`) + (suffix ?? "");
}

// The guide screenshot directory contains PNG and GIF files. Read intrinsic
// dimensions so the browser can reserve their space before they load.
function publishImage(dist, file, token) {
  const src = resolveLink(file, token.attrGet("src"), dist);
  const asset = src.split(/[?#]/)[0];
  if (!/^\/assets\/docs\/images\/[\w.-]+\.(png|gif)$/i.test(asset)) {
    throw new Error(`${file}: use a local PNG or GIF from docs/images for ${src}`);
  }
  const data = readFileSync(join(dist, asset));
  const gif = asset.toLowerCase().endsWith(".gif");
  token.attrSet("src", src);
  token.attrSet("width", String(gif ? data.readUInt16LE(6) : data.readUInt32BE(16)));
  token.attrSet("height", String(gif ? data.readUInt16LE(8) : data.readUInt32BE(20)));
  token.attrSet("loading", "lazy");
}

const steps = {
  "/docs/install": "terminal",
  "/docs/first-framework": "layers",
  "/docs/first-connector": "plug",
  "/docs/first-audit": "clipboard",
};

// HTML in the Markdown sources is escaped (markdown-it's default), so a doc can only add markup
// through Markdown syntax.
const markdown = new MarkdownIt();
markdown.renderer.rules.link_open = (tokens, i, options, env, renderer) => {
  const step = env.overview && steps[tokens[i].attrGet("href")];
  return renderer.renderToken(tokens, i, options) + (step ? icon(step, { size: 28 }) : "");
};
markdown.renderer.rules.table_open = () => '<div class="table-scroll" tabindex="0"><table>';
markdown.renderer.rules.table_close = () => "</table></div>";

// Search results show about this much of a description, and one shorter than the minimum says too little.
const DESCRIPTION_MAX = 160;
const DESCRIPTION_MIN = 70;

// The guide's own opening sentences, as far as a search result shows them.
function summary(page, paragraphs) {
  let text = "";
  for (const sentence of paragraphs.join(" ").replace(/\s*\([^()]*\)/g, "").split(/(?<=[.!?])\s+(?=\p{Lu}|\d)/u)) {
    const longer = text ? `${text} ${sentence}` : sentence;
    if (longer.length > DESCRIPTION_MAX) {
      if (text.length >= DESCRIPTION_MIN) break;
      return `${longer.slice(0, DESCRIPTION_MAX - 1).replace(/[\s,;:(]+\S*$/, "")}…`;
    }
    text = longer;
  }
  return text.length >= DESCRIPTION_MIN
    ? text
    : t("description").replace("{label}", page.label).replace("{topic}", page.group.toLocaleLowerCase(language));
}

// The Markdown a reader copies or an agent downloads, with links that work away from the repository.
function portable(file, source, dist) {
  return source.replace(/(\]\()([^)\s]+)(?=[)\s])/g, (_, open, href) => {
    const target = resolveLink(file, href, dist);
    return open + (target.startsWith("/") ? absolute(target) : target);
  });
}

function render(page, source, index, dist) {
  const slugger = new GithubSlugger();
  const tokens = markdown.parse(source, {});
  const outline = [];
  const paragraphs = [];
  let section;
  let title;
  for (const [i, token] of tokens.entries()) {
    if (token.type === "fence" || token.type === "code_block") {
      section.text += ` ${token.content.trim()}`;
      continue;
    }
    if (token.type !== "inline") continue;
    for (const child of token.children) {
      if (child.type === "image") publishImage(dist, page.file, child);
      if (child.type === "link_open") child.attrSet("href", resolveLink(page.file, child.attrGet("href"), dist));
    }
    const text = token.children.map((child) => child.type.endsWith("break") ? " " : child.content).join("").trim();
    const previous = tokens[i - 1];
    if (previous.type === "heading_open") {
      const id = slugger.slug(text);
      previous.attrSet("id", id);
      if (previous.tag === "h1") title = text;
      if (previous.tag === "h2") outline.push({ id, text });
      section = { title, heading: text, url: basePath + route(page.path) + (text === title ? "" : `#${id}`), text: "" };
      index.push(section);
    } else {
      section.text += ` ${text}`;
      if (previous.type === "paragraph_open" && previous.level === 0 && /[.!?:]$/.test(text)) {
        // "The connector reads:" leads to a list, which the description leaves out with the asides in brackets.
        paragraphs.push(text.replace(/:$/, "."));
      }
    }
  }
  return { title, outline, description: summary(page, paragraphs), body: markdown.renderer.render(tokens, markdown.options, { overview: page.path === "/docs" }) };
}

function sidebar(page) {
  return Object.keys(groups).map(t).map((group) => markup`<section><p class="group">${group}</p>
    ${pages.filter((p) => p.group === group).map((p) =>
      markup`<a href="${p.path}"${page === p && raw(' aria-current="page"')}>${p.label}</a>`)}
  </section>`);
}

const clientMessages = Object.fromEntries(
  ["copy", "copied", "open", "prompt", "loading", "empty", "hint", "retry"].map((key) => [key, t(key)]),
);

function layout(page, { title, outline, description, body }, previous, next, assets) {
  const meta = {
    path: page.path,
    type: "article",
    title: `${title}${page.file.startsWith("docs/connectors/") ? ` · ${page.group}` : ""} · Open Compliance`,
    description,
  };
  meta.schema = [
    {
      "@context": "https://schema.org",
      "@type": "TechArticle",
      headline: title,
      description: meta.description,
      url: absolute(page.path),
      inLanguage: "en",
      image: `${site.url}/og.png`,
      publisher: organization,
    },
    breadcrumbSchema([
      ["Home", "/"],
      [t("docs"), "/docs"],
      ...(page.path === "/docs" ? [] : [[title, page.path]]),
    ]),
  ];
  const toc = outline.map(({ id, text }) => markup`<a href="#${id}">${text}</a>`);
  return markup`<!doctype html>
<html lang="${language}">
<head>
${headMeta(meta)}
<link rel="alternate" type="text/markdown" href="/assets/${page.file}">
<link rel="stylesheet" href="${assets.css}">
<script defer src="${assets.js}"></script>
</head>
<body>
<a class="skip" href="#article">${t("skip")}</a>
<header><div class="bar">
  <a href="/" class="brand">${logo} Open Compliance</a>
  <a href="/docs" class="home">${t("docs")}</a>
  <button id="search" aria-label="${t("search")}">${icon("search")}<span>${t("search")}</span><kbd>⌘ K</kbd></button>
  <a class="repo" href="${site.repo}">${icon("github")} GitHub</a>
  <button id="menu" aria-label="${t("menu")}" aria-expanded="false" aria-controls="navigation">${icon("menu")}</button>
</div></header>
<div class="frame">
  <noscript><a href="#navigation" class="browse">${t("menu")} ↓</a></noscript>
  <nav id="navigation" tabindex="-1" aria-label="${t("navigation")}">${sidebar(page)}</nav>
  <main id="article" tabindex="-1">
    <div class="crumb">${page.group} <span>/</span> ${page.label}</div>
    ${toc.length > 0 && markup`<details><summary>${t("contents")}</summary>${toc}</details>`}
    <article lang="en" class="${page.path === "/docs" ? "overview" : ""}">${raw(body)}</article>
    <footer>
      ${previous && markup`<a href="${previous.path}">← ${previous.label}</a>`}
      ${next && markup`<a href="${next.path}">${next.label} →</a>`}
    </footer>
  </main>
  <aside>
    <div class="actions">
      <button id="copy" data-source="/assets/${page.file}">${icon("copy", { size: 16 })}<span aria-live="polite">${t("copy")}</span></button>
      <a href="${site.repo}/edit/main/${page.file}">${icon("github", { size: 16 })}${t("edit")}</a>
    </div>
    ${toc.length > 0 && markup`<nav aria-label="${t("contents")}"><h2>${t("contents")}</h2>${toc}</nav>`}
  </aside>
</div>
<dialog data-messages="${JSON.stringify(clientMessages)}" aria-label="${t("search")}">
  <div class="query">${icon("search")}<input type="search" aria-label="${t("search")}" placeholder="${t("search")}…" autofocus><button id="close" aria-label="${t("close")}">Esc</button></div>
  <div id="results" aria-live="polite"></div>
</dialog>
</body>
</html>`;
}

export function buildDocs(root, dist, assets) {
  const index = [];
  for (const [i, page] of pages.entries()) {
    const source = join(root, "..", page.file);
    const download = join(dist, "assets", page.file);
    const output = join(dist, outputFile(page.path));
    mkdirSync(dirname(download), { recursive: true });
    mkdirSync(dirname(output), { recursive: true });
    const text = readFileSync(source, "utf8");
    page.markdown = portable(page.file, text, dist);
    writeFileSync(download, page.markdown);
    const content = render(page, text, index, dist);
    page.title = content.title;
    page.description = content.description;
    writeFileSync(output, mount(layout(page, content, pages[i - 1], pages[i + 1], assets)));
  }
  for (const section of index) section.text = section.text.replace(/\s+/g, " ").trim();
  writeFileSync(join(dist, "assets", "search.json"), JSON.stringify(index));
  return pages;
}
