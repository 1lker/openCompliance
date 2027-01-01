import { site } from "../site.config.mjs";
import { facts, installCommands, namedFrameworks } from "../lib/facts.mjs";
import { faqSchema, organization } from "../lib/layout.mjs";
import { faq, homeScreen, icon, markup } from "../lib/html.mjs";
import { mark, markNames } from "../lib/marks.mjs";
import { tracedControl, tracedRequirements } from "../lib/trace.mjs";

// One real check of this repository, as the example workspace shows it (apps/api/approval-example.json).
const pullRequests = [
  ["passed", "Passed", "#720", "Approved by someone other than the author, on the exact commit that was merged."],
  ["failed", "Failed", "#712", "Merged at commit 26af4e2 with no independent approval before the merge."],
  ["insufficient", "Insufficient evidence", "#532", "The approval is there, but the dismissal history could not be read. So it does not pass."],
];

const program = [
  ["Policies", `${facts.policyTemplates} templates or your own Word and PDF files, versioned revisions, and a signature list for each person.`],
  ["Risks", `A register with ${facts.starterRisks} starter risks, treatment plans and review dates.`],
  ["Vendors", "Security reviews, documents and renewal dates for each supplier, and the DORA register of information."],
  ["Access reviews", "Who has access to what, with each decision to keep or remove it on record. You make the change in the source system."],
  ["Vulnerabilities", "Findings from scanners, Amazon Inspector, Dependabot and penetration tests, each with an owner and a date to fix it by, and a mark when it is known to be exploited."],
  ["Incidents and changes", "A record of what happened, who approved it and what was fixed, with the NIS2 and DORA reporting deadlines."],
  ["Audits", "Your auditor signs in to a scoped view, asks for evidence and leaves findings."],
  ["Privacy", "Processing activities, impact assessments, requests from people and a cookie banner."],
  ["Questionnaires", "Answers to customer security questions from your own library, filled into the customer's file."],
  ["Trust Center", "A public security page for customers, on your own domain, with the policies you choose to publish."],
  ["My work", "Each person sees only what is overdue, due soon and waiting on them."],
  ["API and AI assistants", "Scoped tokens, an MCP server and a command that says which requirements a Terraform plan for AWS would break."],
];

// The lines from the control to each requirement. The list has a fixed row height (site.css), and
// the lines leave from the middle of the last of the three equal cards beside it.
const ROW = 36;
const FAN_WIDTH = 150;
const CARD_GAP = 28;
const fanHeight = tracedRequirements.length * ROW;
const fanStart = fanHeight - (fanHeight - 2 * CARD_GAP) / 6;
const fan = markup`<svg class="trace-fan" viewBox="0 0 ${FAN_WIDTH} ${fanHeight}" preserveAspectRatio="none" aria-hidden="true">${tracedRequirements.map((_, index) => {
  const end = index * ROW + ROW / 2;
  return markup`<path pathLength="1" d="M0 ${fanStart}C80 ${fanStart} 60 ${end} ${FAN_WIDTH} ${end}"/>`;
})}</svg>`;

const resultIcons = {
  passed: "M3.5 8.5l3 3 6-7",
  failed: "M4.5 4.5l7 7M11.5 4.5l-7 7",
  insufficient: "M8 4v5M8 11.6v.1",
};
const result = (kind, label) =>
  markup`<span class="result ${kind}"><svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="${resultIcons[kind]}"/></svg>${label}</span>`;

const questions = [
  [
    "Is Open Compliance really free?",
    "<p>Yes. The whole platform is open source under the Apache 2.0 licence, including connectors, audits and the Trust Center. There is no paid edition and no per-seat pricing. You pay only for the server you run it on, and it fits on a small virtual machine.</p>",
  ],
  [
    "Can Open Compliance get me SOC 2 or ISO 27001 certified?",
    "<p>No software can. A SOC 2 report comes from a licensed CPA firm and an ISO 27001 certificate from an accredited certification body. Open Compliance helps you prepare: it tracks your controls, collects the evidence auditors ask for, and gives your auditor a scoped view of it.</p>",
  ],
  [
    "Where is my data stored?",
    "<p>On your own server. Open Compliance is self-hosted only: we do not run a hosted version and we never see your evidence, credentials or audit records. Connector credentials stay on the server and are never sent to the browser.</p>",
  ],
  [
    "How is it different from Vanta, Drata or Secureframe?",
    '<p>Those are hosted services you subscribe to. Open Compliance is software you run yourself, with the source code open for anyone to read and change. <a href="/open-source-compliance-software">Read the full comparison</a>, including what you take on when you host it yourself.</p>',
  ],
  [
    "What do I need to run it?",
    markup`<p>A Linux server with Docker Engine 28 or newer and Docker Compose. The <a href="${site.repo}/blob/main/docs/self-hosting.md">self-hosting guide</a> covers HTTPS, external PostgreSQL, backups and upgrades.</p>`,
  ],
  [
    "Is it too much for a small team?",
    "<p>It does not have to be. The first setup can start you with draft controls, policies, risks and vendors chosen from your answers. An administrator can take features the team does not use off the menu. Their records stay, and a feature can come back at any time.</p>",
  ],
  [
    "Can I add a framework that is not listed?",
    markup`<p>Yes. A framework pack is a JSON file of requirements. You can import your own pack, such as an internal control set or a customer's security schedule, and map your controls to it. See <a href="${site.repo}/blob/main/docs/framework-packs.md">framework packs</a>.</p>`,
  ],
];

export default {
  path: "/",
  title: "Open Compliance: open-source SOC 2, ISO 27001 and GDPR compliance",
  socialTitle: "Open Compliance: open-source compliance automation",
  description:
    `Free, self-hosted compliance automation for ${namedFrameworks}. Connect your stack, collect evidence, prepare for audits.`,
  bodyClass: "home",
  schema: [
    {
      "@context": "https://schema.org",
      "@type": "SoftwareApplication",
      name: "Open Compliance",
      url: site.url,
      description:
        `Open-source, self-hosted compliance automation for ${namedFrameworks}.`,
      applicationCategory: "BusinessApplication",
      applicationSubCategory: "Governance, risk and compliance",
      operatingSystem: "Linux (Docker)",
      softwareVersion: facts.release,
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
      image: `${site.url}/og.png`,
      screenshot: `${site.url}/assets/images/home-1440.webp`,
      sameAs: [site.repo],
      publisher: { "@id": organization["@id"] },
    },
    {
      "@context": "https://schema.org",
      "@type": "SoftwareSourceCode",
      name: "Open Compliance",
      codeRepository: site.repo,
      programmingLanguage: ["Rust", "TypeScript"],
      license: "https://www.apache.org/licenses/LICENSE-2.0",
    },
    {
      "@context": "https://schema.org",
      "@type": "WebSite",
      name: "Open Compliance",
      url: `${site.url}/`,
      inLanguage: "en",
      publisher: { "@id": organization["@id"] },
    },
    { "@context": "https://schema.org", ...organization },
    faqSchema(questions),
  ],
  body: markup`
<section class="hero wrap">
  <h1>Open-source compliance automation that shows its evidence</h1>
  <div>
    <p>Connect your stack, and every check keeps what it saw, the rule it applied and each requirement it counts toward. Runs on your own server, free.</p>
    <div class="actions">
      ${site.demoUrl ? markup`<a class="btn btn-primary btn-lg" href="${site.demoUrl}">Try the live demo</a>` : markup`<a class="btn btn-primary btn-lg" href="#install">Install it</a>`}
      <a class="btn btn-ghost btn-lg" href="${site.repo}">${icon("github", { size: 18 })}Star on GitHub</a>
    </div>
  </div>
</section>

<section class="wrap trace" aria-labelledby="trace-title">
  <h2 class="visually-hidden" id="trace-title">One check, from the pull request to the requirements it supports</h2>
  <ol class="trace-chain">
    <li>
      <h3>What GitHub returned</h3>
      <p class="trace-name">${mark("GitHub")}Pull request #712</p>
      <dl><div><dt>Merged</dt><dd>14 Dec 2026, 13:20 UTC</dd></div><div><dt>Commit</dt><dd><code>26af4e2</code></dd></div><div><dt>Reviews</dt><dd>0</dd></div></dl>
    </li>
    <li>
      <h3>What the rule decided</h3>
      <p class="trace-name">Change approval${result("failed", "Failed")}</p>
      <p>No independent approval before the merge.</p>
    </li>
    <li>
      <h3>The control it belongs to</h3>
      <p class="trace-name">${tracedControl}</p>
      <p>Reviewed every month</p>
    </li>
  </ol>
  ${fan}
  <div class="trace-requirements">
    <h3>Requirements this control supports</h3>
    <ul>${tracedRequirements.map(({ name, page, requirements }) => markup`<li>${page ? markup`<a href="${page}">${name}</a>` : markup`<strong>${name}</strong>`}<span>${requirements}</span></li>`)}</ul>
  </div>
</section>
<p class="wrap trace-more"><a href="/frameworks">See all ${facts.frameworks} frameworks ${icon("arrow", { size: 16 })}</a></p>

<section class="wrap section" aria-labelledby="results-title">
  <h2 id="results-title">If it could not check, it says so</h2>
  <p class="section-lead">Three real pull requests from this project, read by the same rule.</p>
  <ul class="results">${pullRequests.map(([kind, label, number, text]) => markup`<li>${result(kind, label)}<h3>${mark("GitHub")}Pull request ${number}</h3><p>${text}</p></li>`)}</ul>
</section>

<section class="product" aria-labelledby="product-title">
  <div class="wrap">
    <div class="product-head">
      <h2 id="product-title">See what needs you next</h2>
      <p>For whoever runs the program: the next audit, failed tests and overdue work on one screen.</p>
    </div>
    <div class="product-shot">${homeScreen("The Open Compliance home screen: what is late and needs attention, the stages of the next audit, test results and each active framework's progress")}</div>
  </div>
</section>

<section class="wrap section columns" aria-labelledby="connectors-title">
  <div>
    <h2 id="connectors-title">${facts.connectors} read\u2011only connectors</h2>
    <p class="section-lead">They read your cloud, code, identity and devices on a schedule. Credentials stay on your server and never reach the browser.</p>
  </div>
  <ul class="connectors">${markNames.map((name) => markup`<li>${mark(name)}${name}</li>`)}</ul>
</section>

<section class="wrap section program" aria-labelledby="program-title">
  <h2 id="program-title">The whole program in one place</h2>
  <dl>${program.map(([name, text]) => markup`<div><dt>${name}</dt><dd>${text}</dd></div>`)}</dl>
</section>

<section class="install" id="install" aria-labelledby="install-title">
  <div class="wrap columns-even">
    <div>
      <h2 id="install-title">Four commands to a running copy</h2>
      <p>You need a Linux server with Docker Engine 28 or newer and Docker Compose. One-step installs exist for <a href="${site.repo}/blob/main/deploy/cloud/README.md">Google Cloud, AWS and Oracle Cloud</a>.</p>
    </div>
    <div class="install-code">
      <pre id="install-code" tabindex="0" role="region" aria-label="Install commands"><code>${installCommands}</code></pre>
      <button type="button" class="copy" data-copy="#install-code" aria-label="Copy the install commands">${icon("copy", { size: 16 })}<span>Copy</span></button>
    </div>
  </div>
</section>

<section class="wrap section columns" aria-labelledby="faq-title">
  <h2 id="faq-title">Questions</h2>
  ${faq(questions)}
</section>
`,
};
