import { site } from "../site.config.mjs";
import { detail, esc, faq, html, icon } from "./html.mjs";
import { absolute, breadcrumbSchema, ctaBand } from "./layout.mjs";

const months = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
function longDate(iso) {
  const [y, m, d] = iso.split("-").map(Number);
  return `${d} ${months[m - 1]} ${y}`;
}

// A guide page: one framework or topic, explained plainly, then what Open Compliance does for it.
export function guide(spec) {
  const {
    path,
    title,
    socialTitle,
    description,
    eyebrow,
    h1,
    lead,
    updated,
    facts,
    sections,
    helps,
    questions,
    related,
    source,
    file,
  } = spec;
  const toc = [...sections.map((s) => [s.id, s.title]), ["open-compliance", helps.title], questions ? ["questions", "Questions"] : null].filter(Boolean);
  const body = html`
<div class="wrap article-head">
  <nav class="crumbs" aria-label="Breadcrumb"><a href="/">Home</a><span aria-hidden="true">/</span><a href="/frameworks">Frameworks</a><span aria-hidden="true">/</span><span aria-current="page">${esc(eyebrow)}</span></nav>
  <p class="eyebrow">${esc(eyebrow)}</p>
  <h1>${h1}</h1>
  <p class="lead">${lead}</p>
  <p class="byline">Last reviewed <time datetime="${updated}">${longDate(updated)}</time> · <a href="${site.repo}/edit/main/website/pages/${file}">Suggest an edit</a></p>
</div>
<div class="wrap article-grid">
  <aside class="toc" aria-label="On this page">
    <p>On this page</p>
    <ol>${toc.map(([id, label]) => `<li><a href="#${id}">${esc(label)}</a></li>`)}</ol>
  </aside>
  <article class="prose">
    <section class="facts" aria-label="At a glance">
      <h2 class="facts-title">At a glance</h2>
      <dl>${facts.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`)}</dl>
    </section>
    ${sections.map((s) => html`<section id="${s.id}"><h2>${esc(s.title)}</h2>${s.html}</section>`)}
    <section id="open-compliance" class="helps">
      <h2>${esc(helps.title)}</h2>
      ${helps.intro}
      <ul class="check-list">${helps.points.map((p) => `<li>${icon("check", { size: 24 })}<span>${p}</span></li>`)}</ul>
      ${helps.image ? detail(helps.image[0], helps.image[1]) : ""}
    </section>
    ${questions ? html`<section id="questions"><h2>Questions</h2>${faq(questions)}</section>` : ""}
    ${source ? `<p class="source-note">${source}</p>` : ""}
    <nav class="related" aria-label="Related guides">
      <h2>Related guides</h2>
      <div class="related-grid">${related.map(([href, label, text]) => `<a class="related-card" href="${href}"><strong>${esc(label)}</strong><span>${esc(text)}</span>${icon("arrow", { size: 24 })}</a>`)}</div>
    </nav>
  </article>
</div>
${ctaBand()}`;

  return {
    path,
    title,
    socialTitle,
    description,
    type: "article",
    updated,
    body,
    schema: [
      {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: socialTitle ?? title,
        description,
        url: absolute(path),
        dateModified: updated,
        inLanguage: "en",
        image: `${site.url}/og.png`,
        author: { "@type": "Organization", name: "Open Compliance contributors", url: site.repo },
        publisher: { "@type": "Organization", name: "Open Compliance", url: site.url, logo: { "@type": "ImageObject", url: `${site.url}/apple-touch-icon.png` } },
        about: eyebrow,
      },
      breadcrumbSchema([
        ["Home", "/"],
        ["Frameworks", "/frameworks"],
        [eyebrow, path],
      ]),
    ],
  };
}
