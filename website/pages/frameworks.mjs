import { site } from "../site.config.mjs";
import { frameworks } from "../lib/frameworks.mjs";
import { icon, markup } from "../lib/html.mjs";
import { breadcrumbSchema, ctaBand } from "../lib/layout.mjs";

const total = frameworks.reduce((sum, f) => sum + f.requirements, 0);

export default {
  path: "/frameworks",
  title: `${frameworks.length} compliance frameworks in one open-source platform | Open Compliance`,
  socialTitle: `${frameworks.length} compliance frameworks, ready to activate`,
  description:
    "SOC 2, ISO 27001, GDPR, HIPAA, NIS2, DORA, the EU AI Act, NIST CSF, CMMC, FedRAMP and more: every framework pack Open Compliance ships, with what each contains.",
  schema: [
    breadcrumbSchema([
      ["Home", "/"],
      ["Frameworks", "/frameworks"],
    ]),
    {
      "@context": "https://schema.org",
      "@type": "ItemList",
      name: "Compliance frameworks in Open Compliance",
      itemListElement: frameworks.map((f, i) => ({ "@type": "ListItem", position: i + 1, name: f.name })),
    },
  ],
  body: markup`
<section class="page-head">
  <div class="wrap">
    <h1>${frameworks.length} frameworks, one program</h1>
    <p class="lead">Every framework is a versioned pack of requirements. Activate the ones that apply to you, map each control once, and see your progress per framework. ${total.toLocaleString("en-US")} requirements in total.</p>
  </div>
</section>
<section class="wrap fw-section">
  <div class="fw-grid">
    ${frameworks.map((f) => {
      const inner = markup`<span class="fw-top"><strong>${f.name}</strong><span class="region">${f.region}</span></span>
        <span class="detail">${f.detail}</span>
        <span class="count">${f.requirements.toLocaleString("en-US")} requirements</span>
        ${f.page && markup`<span class="guide">Read the guide ${icon("arrow", { size: 14 })}</span>`}`;
      return f.page ? markup`<a class="fw-card" href="${f.page}">${inner}</a>` : markup`<div class="fw-card">${inner}</div>`;
    })}
  </div>
  <div class="prose fw-more">
    <h2>Reuse your work for the next framework</h2>
    <p>When you add another framework, its page suggests which of the controls you already have may answer its requirements, and what each suggestion rests on. Nothing counts until a person accepts it.</p>
    <p>Where a framework has levels, such as CMMC, FedRAMP, NIST SP 800-53 and Essential Eight, choose yours and only its requirements count. A single requirement can be marked as not applicable, with the reason on record for your auditor.</p>
    <h2>Need another framework?</h2>
    <p>A framework pack is a JSON file of requirements with identifiers, titles and parents. Import your own, such as an internal control set or a customer's security schedule, and map your controls to it. The <a href="${site.repo}/blob/main/docs/framework-packs.md">framework pack format</a> is documented in the repository, and new shipped packs are welcome as pull requests.</p>
    <p>Packs for copyrighted standards, such as SOC 2 and ISO/IEC 27001, carry identifiers, short headings and summaries in our own words, never the text of the standard. Packs for public-domain and openly licensed sources, such as NIST and US federal regulations, carry the official text.</p>
  </div>
</section>
${ctaBand()}
`,
};
