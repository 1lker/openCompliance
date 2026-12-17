import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import GithubSlugger from "github-slugger";
import MarkdownIt from "markdown-it";
import { site } from "../site.config.mjs";
import { icon, logo, markup, raw } from "./html.mjs";

const groups = {
  "Get started": {
    README: "Overview",
    install: "Install",
    "first-framework": "First framework",
    "first-connector": "First connector",
    "first-audit": "First audit",
  },
  Use: {
    controls: "Scope and controls",
    "framework-packs": "Frameworks",
    risks: "Risks",
    "access-reviews": "People and access reviews",
    response: "Incidents, exercises and findings",
    privacy: "Privacy",
    "trust-center": "Trust Center",
    policies: "Policies",
    "vendor-register": "Vendors",
    "connector-setup": "Connectors and tests",
    "evidence-documents": "Evidence documents",
    "offline-verification": "Audit handoff",
    "sign-in-and-access": "Members and sign-in",
    saml: "SAML sign-in",
    permissions: "Permissions",
    notifications: "Notifications",
    migrations: "Import data",
    api: "API tokens",
    cli: "Command-line client",
    "task-sync": "Task sync",
    languages: "Languages",
  },
  Learn: { concepts: "Concepts", glossary: "Glossary", "approval-example": "Approval example" },
  "Connector guides": {
    "jamf-pro-setup": "Jamf Pro",
    "kandji-setup": "Kandji",
    "microsoft-intune-setup": "Microsoft Intune",
    "qualys-vmdr-setup": "Qualys VMDR",
    "snowflake-setup": "Snowflake",
    "snyk-setup": "Snyk",
    "tenable-vm-setup": "Tenable VM",
  },
  Operate: {
    "self-hosting": "Self-hosting",
    helm: "Kubernetes with Helm",
    operations: "Operations",
    "workspace-recovery": "Backup and restore",
    "recovery-drill": "Recovery drill",
    "security-scans": "Security scans",
  },
  Contribute: {
    development: "Development",
    maintainers: "Maintainers",
    "connector-and-check-plan": "Check design",
    "astryx-workflow-and-theme-audit": "Interface review",
    "decisions/0001-runtime": "Runtime",
    "decisions/0002-authentication": "Authentication",
    "decisions/0003-cloud-install": "Cloud installs",
  },
};

const pages = Object.entries(groups).flatMap(([group, entries]) =>
  Object.entries(entries).map(([id, label]) => ({
    group, label, file: `docs/${id}.md`, path: id === "README" ? "/docs" : `/docs/${id}`,
  })),
);

function resolveLink(file, href) {
  if (/^(?:[a-z]+:|\/|#)/i.test(href)) return href;
  const [relative, suffix] = href.split(/([?#].*)/);
  const target = posix.join(posix.dirname(file), relative);
  const path = pages.find((page) => page.file === target)?.path;
  return (path ?? `${site.repo}/blob/main/${target}`) + (suffix ?? "");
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

function render(page, source, index) {
  const slugger = new GithubSlugger();
  const tokens = markdown.parse(source, {});
  const outline = [];
  let section;
  let title;
  for (const [i, token] of tokens.entries()) {
    if (token.type !== "inline") continue;
    for (const child of token.children) {
      if (child.type === "link_open") child.attrSet("href", resolveLink(page.file, child.attrGet("href")));
    }
    const text = token.children.map((child) => child.content).join("").trim();
    const previous = tokens[i - 1];
    if (previous.type === "heading_open") {
      const id = slugger.slug(text);
      previous.attrSet("id", id);
      if (previous.tag === "h1") title = text;
      if (previous.tag === "h2") outline.push({ id, text });
      section = { title, heading: text, url: page.path + (text === title ? "" : `#${id}`), text: "" };
      index.push(section);
    } else {
      section.text += ` ${text}`;
    }
  }
  return { title, outline, body: markdown.renderer.render(tokens, markdown.options, { overview: page.path === "/docs" }) };
}

function sidebar(page) {
  return Object.keys(groups).map((group) => markup`<section><h2>${group}</h2>
    ${pages.filter((p) => p.group === group).map((p) =>
      markup`<a href="${p.path}"${page === p && raw(' aria-current="page"')}>${p.label}</a>`)}
  </section>`);
}

const docsScript = markup`<script defer src="/assets/docs.js"></script>`;

function layout(page, { title, outline, body }, previous, next) {
  const description = `${page.label} in Open Compliance. Browse ${page.group.toLowerCase()} documentation, related guides and step-by-step instructions for your workspace.`;
  const toc = outline.map(({ id, text }) => markup`<a href="#${id}">${text}</a>`);
  return markup`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · Open Compliance</title>
<meta name="description" content="${description}">
<link rel="canonical" href="${site.url}${page.path}">
<meta property="og:image" content="${site.url}/og.png">
<link rel="icon" href="/favicon.svg">
<link rel="stylesheet" href="/assets/docs.css">
${docsScript}
</head>
<body>
<a class="skip" href="#article">Skip to content</a>
<header><div class="bar">
  <a href="/" class="brand">${logo} Open Compliance</a>
  <a href="/docs" class="home">Docs</a>
  <button id="search" aria-label="Search documentation">${icon("search")}<span>Search docs</span><kbd>⌘ K</kbd></button>
  <a class="repo" href="${site.repo}">${icon("github")} GitHub</a>
  <button id="menu" aria-label="Navigation" aria-expanded="false" aria-controls="navigation">${icon("menu")}</button>
</div></header>
<div class="frame">
  <nav id="navigation" aria-label="Documentation">${sidebar(page)}</nav>
  <main id="article" tabindex="-1">
    <div class="crumb">${page.group} <span>/</span> ${page.label}</div>
    ${toc.length > 0 && markup`<details><summary>On this page</summary>${toc}</details>`}
    <article class="${page.path === "/docs" ? "overview" : ""}">${raw(body)}</article>
    <footer>
      ${previous && markup`<a href="${previous.path}">← ${previous.label}</a>`}
      ${next && markup`<a href="${next.path}">${next.label} →</a>`}
    </footer>
  </main>
  <aside>
    <div class="actions">
      <button id="copy" data-source="/assets/${page.file}">${icon("copy", { size: 16 })}<span aria-live="polite">Copy as Markdown</span></button>
      <a href="${site.repo}/edit/main/${page.file}">${icon("github", { size: 16 })}Edit on GitHub</a>
    </div>
    ${toc.length > 0 && markup`<nav aria-label="On this page"><h2>On this page</h2>${toc}</nav>`}
  </aside>
</div>
<dialog aria-label="Search documentation">
  <div class="query"><input type="search" aria-label="Search docs" placeholder="Search docs…" autofocus><button id="close" aria-label="Close search">Esc</button></div>
  <div id="results" aria-live="polite"></div>
</dialog>
</body>
</html>`;
}

export function buildDocs(root, dist) {
  const index = [];
  for (const name of ["docs.css", "docs.js"]) {
    copyFileSync(join(root, "assets", name), join(dist, "assets", name));
  }
  for (const [i, page] of pages.entries()) {
    const source = join(root, "..", page.file);
    const download = join(dist, "assets", page.file);
    const output = join(dist, page.path + ".html");
    mkdirSync(dirname(download), { recursive: true });
    mkdirSync(dirname(output), { recursive: true });
    copyFileSync(source, download);
    const content = render(page, readFileSync(source, "utf8"), index);
    writeFileSync(output, String(layout(page, content, pages[i - 1], pages[i + 1])));
  }
  writeFileSync(join(dist, "assets", "search.json"), JSON.stringify(index));
  return pages;
}
