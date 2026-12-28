import { analyticsEnabled, site, vercelInsightsEnabled } from "../site.config.mjs";
import { facts } from "./facts.mjs";
import { icon, logo, markup, raw, stripTags } from "./html.mjs";
import { t } from "./docs-i18n.mjs";

export function absolute(path) {
  return site.url + path;
}

const nav = [
  ["/frameworks", "Frameworks"],
  ["/ai-compliance", "AI compliance"],
  ["/open-source-compliance-software", "Why open source"],
  [site.docs, t("docs")],
];

function header(current, stars) {
  const links = nav.map(([href, label]) => markup`<a href="${href}"${href === current && raw(' aria-current="page"')}>${label}</a>`);
  return markup`<header class="site-header">
  <div class="wrap header-row">
    <a class="brand" href="/" aria-label="Open Compliance home">${logo}<span>Open Compliance</span></a>
    <nav class="nav" aria-label="Main">${links}</nav>
    <div class="header-actions">
      <a class="btn btn-ghost btn-sm github-btn" href="${site.repo}">${icon("github", { size: 18 })}<span>GitHub</span>${stars && markup`<span class="stars">${icon("star", { size: 14 })}${stars}</span>`}</a>
      <a class="btn btn-primary btn-sm get-started" href="/#install">Get started</a>
      <details class="menu">
        <summary aria-label="Menu">${icon("menu")}</summary>
        <nav class="menu-panel" aria-label="Main">${links}<a href="${site.repo}">GitHub</a></nav>
      </details>
    </div>
  </div>
</header>`;
}

function footer() {
  const consent = analyticsEnabled() && markup`<button type="button" class="link-button" data-consent-open>Cookie settings</button>`;
  return markup`<footer class="site-footer">
  <div class="wrap footer-grid">
    <div class="footer-brand">
      <a class="brand" href="/">${logo}<span>Open Compliance</span></a>
      <p>Open-source, self-hosted compliance automation. Apache 2.0 licensed.</p>
      <a class="btn btn-ghost btn-sm" href="${site.repo}">${icon("star", { size: 16 })}Star on GitHub</a>
    </div>
    <div>
      <h2>Frameworks</h2>
      <ul>
        <li><a href="/soc-2">SOC 2</a></li>
        <li><a href="/iso-27001">ISO 27001</a></li>
        <li><a href="/gdpr">GDPR</a></li>
        <li><a href="/hipaa">HIPAA</a></li>
        <li><a href="/ai-compliance">EU AI Act and NIST AI RMF</a></li>
        <li><a href="/frameworks">All ${facts.frameworks} frameworks</a></li>
      </ul>
    </div>
    <div>
      <h2>More frameworks</h2>
      <ul>
        <li><a href="/nis2">NIS2</a></li>
        <li><a href="/dora">DORA</a></li>
        <li><a href="/nist-csf">NIST CSF 2.0</a></li>
        <li><a href="/kvkk">KVKK</a></li>
        <li><a href="/cmmc">CMMC 2.0</a></li>
        <li><a href="/cyber-essentials">Cyber Essentials</a></li>
        <li><a href="/cyber-resilience-act">Cyber Resilience Act</a></li>
        <li><a href="/essential-eight">Essential Eight</a></li>
      </ul>
      <h2 class="footer-sub">Compare</h2>
      <ul>
        <li><a href="/vanta-alternative">Vanta alternative</a></li>
        <li><a href="/drata-alternative">Drata alternative</a></li>
        <li><a href="/secureframe-alternative">Secureframe alternative</a></li>
      </ul>
    </div>
    <div>
      <h2>Project</h2>
      <ul>
        <li><a href="${site.repo}">Source code</a></li>
        <li><a href="${site.docs}">${t("navigation")}</a></li>
        <li><a href="${site.repo}/blob/main/docs/self-hosting.md">Self-hosting guide</a></li>
        <li><a href="${site.repo}/blob/main/CONTRIBUTING.md">Contributing</a></li>
        <li><a href="${site.repo}/blob/main/SECURITY.md">Security policy</a></li>
        <li><a href="/open-source-compliance-software">Why open source</a></li>
      </ul>
    </div>
  </div>
  <div class="wrap footer-base">
    <span>Open Compliance is not affiliated with AICPA, ISO, NIST or any regulator. Framework names belong to their owners.</span>
    <span class="footer-legal"><a href="/privacy">Privacy</a>${consent}</span>
  </div>
</footer>`;
}

function consentBanner() {
  if (!analyticsEnabled()) return "";
  const { googleAnalyticsId, posthogKey } = site.analytics;
  const tools = [googleAnalyticsId && "Google Analytics", posthogKey && "PostHog"].filter(Boolean);
  return markup`<div class="consent" data-consent hidden role="region" aria-label="Cookie consent">
  <p><strong>Analytics cookies?</strong> We would like to count visits to see which pages help people. We load ${tools.join(" and ")} only if you accept. <a href="/privacy">Privacy notice</a></p>
  <div class="consent-actions">
    <button type="button" class="btn btn-ghost btn-sm" data-consent-choice="denied">Decline</button>
    <button type="button" class="btn btn-primary btn-sm" data-consent-choice="granted">Accept</button>
  </div>
</div>`;
}

// JSON inside a <script> element: "<" is written as \u003c, so no value can close the element.
function json(value) {
  return raw(JSON.stringify(value).replaceAll("<", "\\u003c"));
}

// Structured data for search engines, one JSON-LD script element per item.
function structuredData(items = []) {
  return items.map((item) => markup`<script type="application/ld+json">${json(item)}</script>`);
}

// The scripts at the end of the body: analytics settings, the site script and Vercel's scripts.
function scripts(jsHref) {
  return markup`${analyticsEnabled() && markup`<script type="application/json" id="oc-analytics">${json(site.analytics)}</script>`}
<script src="${jsHref}" defer></script>
${vercelInsightsEnabled() && markup`<script src="/_vercel/insights/script.js" defer></script>
<script src="/_vercel/speed-insights/script.js" defer></script>`}`;
}

// What search engines, link previews and browsers read, the same on every page and guide.
export function headMeta(page) {
  const url = absolute(page.path);
  const ogImage = `${site.url}/og.png`;
  return markup`<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${page.title}</title>
<meta name="description" content="${page.description}">
<link rel="canonical" href="${url}">
${page.noindex ? markup`<meta name="robots" content="noindex">` : markup`<meta name="robots" content="index, follow, max-image-preview:large">`}
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#101116" media="(prefers-color-scheme: dark)">
<meta property="og:type" content="${page.type === "article" ? "article" : "website"}">
<meta property="og:site_name" content="Open Compliance">
<meta property="og:title" content="${page.socialTitle ?? page.title}">
<meta property="og:description" content="${page.description}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${ogImage}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Open Compliance: open-source compliance automation">
<meta property="og:locale" content="en_US">
${page.type === "article" && page.updated && markup`<meta property="article:modified_time" content="${page.updated}">`}
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${page.socialTitle ?? page.title}">
<meta name="twitter:description" content="${page.description}">
<meta name="twitter:image" content="${ogImage}">
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon-32.png" sizes="32x32" type="image/png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
${structuredData(page.schema)}`;
}

export function layout(page, { stars, cssHref, jsHref }) {
  return markup`<!doctype html>
<html lang="en">
<head>
${headMeta(page)}
<link rel="preload" href="/assets/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/assets/fonts/schibsted-grotesk-latin.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${cssHref}">
</head>
<body class="${page.bodyClass ?? ""}">
<a class="skip" href="#main">Skip to content</a>
${header(page.path, stars)}
<main id="main">
${page.body}
</main>
${footer()}
${consentBanner()}
${scripts(jsHref)}
</body>
</html>
`;
}

// The closing call to action used at the end of most pages.
export function ctaBand({ title = "Run your compliance program on your own server", text } = {}) {
  return markup`<section class="cta-band">
  <div class="wrap cta-inner">
    <div>
      <h2>${title}</h2>
      <p>${text ?? "Free and open source under Apache 2.0. Install it with Docker Compose in a few minutes, or on Google Cloud, AWS or Oracle Cloud in one step."}</p>
    </div>
    <div class="cta-actions">
      <a class="btn btn-primary btn-lg" href="${site.repo}">${icon("github", { size: 18 })}Get it on GitHub</a>
      <a class="btn btn-ghost btn-lg" href="${site.repo}/blob/main/docs/self-hosting.md">Read the install guide</a>
    </div>
  </div>
</section>`;
}

// The project behind the site, as the publisher of its pages.
export const organization = {
  "@type": "Organization",
  "@id": `${site.url}/#organization`,
  name: site.name,
  url: `${site.url}/`,
  logo: { "@type": "ImageObject", url: `${site.url}/icon-512.png`, width: 512, height: 512 },
  sameAs: [site.repo],
};

// The questions a page shows, each as [question, answer as HTML].
export function faqSchema(questions) {
  return {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: questions.map(([question, answer]) => ({
      "@type": "Question",
      name: question,
      acceptedAnswer: { "@type": "Answer", text: stripTags(String(answer)) },
    })),
  };
}

export function breadcrumbSchema(trail) {
  return {
    "@context": "https://schema.org",
    "@type": "BreadcrumbList",
    itemListElement: trail.map(([name, path], index) => ({
      "@type": "ListItem",
      position: index + 1,
      name,
      item: absolute(path),
    })),
  };
}
