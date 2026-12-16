import { site } from "../site.config.mjs";
import { faq, icon, markup } from "./html.mjs";
import { breadcrumbSchema, ctaBand } from "./layout.mjs";

// An honest comparison page for people searching for an alternative to a hosted compliance tool.
// Only state facts about the other product that its own public pages show, and date them.
// Every value below is text; only the FAQ answers are HTML.
export function alternative({ file, slug, vendor, checked, vendorFacts, strengths, questions, title, description }) {
  const path = `/${slug}`;
  const rows = [
    ["How you get it", "Download and run it yourself", `Hosted subscription from ${vendor}`],
    ["Price", "Free under Apache 2.0. You pay only for your server.", vendorFacts.price],
    ["Where evidence and credentials live", "On your server or cloud account", `In ${vendor}'s cloud`],
    ["Source code", "Open. Read every check, mapping and rule.", "Closed"],
    ["Frameworks", "22 packs included, plus your own custom packs", vendorFacts.frameworks],
    ["Seats", "Unlimited people, auditors and policy signers", vendorFacts.seats ?? "Set by your plan"],
    ["Running it", "You run upgrades and backups (one-step installs help)", `${vendor} runs it for you`],
    ["Support", "Community on GitHub", `${vendor}'s support team`],
  ];
  return {
    path,
    title,
    description,
    updated: checked,
    schema: [
      breadcrumbSchema([
        ["Home", "/"],
        ["Why open source", "/open-source-compliance-software"],
        [`${vendor} alternative`, path],
      ]),
      {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        mainEntity: questions.map(([q, a]) => ({
          "@type": "Question",
          name: q,
          acceptedAnswer: { "@type": "Answer", text: stripTags(String(a)) },
        })),
      },
    ],
    body: markup`
<section class="page-head">
  <div class="wrap">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="/">Home</a><span aria-hidden="true">/</span><a href="/open-source-compliance-software">Why open source</a><span aria-hidden="true">/</span><span aria-current="page">${vendor} alternative</span></nav>
    <p class="eyebrow">${vendor} alternative</p>
    <h1>An open-source alternative to ${vendor}</h1>
    <p class="lead">Open Compliance is free, self-hosted compliance automation for SOC 2, ISO 27001, GDPR, HIPAA, the EU AI Act and 17 more frameworks. If you are comparing it with ${vendor}, here is an honest look at what is the same, what is different and who each one suits.</p>
    <p class="byline">Last checked against ${vendor}'s public pages on <time datetime="${checked}">${longDate(checked)}</time> · <a href="${site.repo}/edit/main/website/pages/${file}">Suggest an edit</a></p>
  </div>
</section>
<section class="wrap narrow prose os-body">
  <h2>Open Compliance and ${vendor} side by side</h2>
  <div class="table-scroll">
  <table class="compare">
    <thead><tr><th></th><th>Open Compliance</th><th>${vendor}</th></tr></thead>
    <tbody>${rows.map(([k, a, b]) => markup`<tr><td>${k}</td><td>${a}</td><td>${b}</td></tr>`)}</tbody>
  </table>
  </div>
  <p class="source-note">${vendorFacts.source} ${vendor} is a trademark of its owner and is named here only for comparison. Open Compliance is not affiliated with ${vendor}.</p>

  <h2>What both do</h2>
  <p>Both track your controls, collect evidence from your cloud, code and identity tools on a schedule, manage policies and their acknowledgements, keep a risk register and vendor reviews, and give your auditor a place to see what they need. Neither one issues a SOC 2 report or an ISO 27001 certificate: that comes from a licensed CPA firm or an accredited certification body.</p>

  <h2>Why teams choose Open Compliance</h2>
  <ul class="check-list">
    <li>${icon("check", { size: 18 })}<span><strong>No subscription.</strong> The whole platform is free under Apache 2.0, with no paid edition and no per-seat pricing.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Your evidence never leaves your infrastructure.</strong> Useful when contracts, regulators or data residency rules make a third-party evidence store hard to accept.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Every rule is readable.</strong> You can see exactly why a check passed or failed, change it, or send an improvement back.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Frameworks hosted tools rarely cover,</strong> such as KVKK, BİG Rehberi, Essential Eight and NYDFS Part 500, and any custom pack you import.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Incomplete evidence never passes.</strong> Connector health, source coverage and the check result are tracked separately.</span></li>
  </ul>

  <h2>When ${vendor} may suit you better</h2>
  <ul>${strengths.map((s) => markup`<li>${s}</li>`)}</ul>

  <h2>Moving from ${vendor}</h2>
  <p>Open Compliance can import controls, evidence, policies and framework mappings from another platform's exports, so you do not start from zero. See <a href="${site.repo}/blob/main/docs/migrations.md">import from another platform</a>, then <a href="${site.repo}/blob/main/docs/self-hosting.md">install it on your own server</a> in a few minutes.</p>

  <h2>Questions</h2>
  ${faq(questions)}
</section>
${ctaBand({ title: `Try the open-source alternative to ${vendor}`, text: "Install it on your own server in a few minutes, or star the repository to follow releases." })}
`,
  };
}

function longDate(iso) {
  return new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
}

/** Plain text of an answer for structured data: removes tags until none is left, so a tag split
 * around another (`<<b>i>`) cannot survive one pass. */
function stripTags(text) {
  let previous;
  do {
    previous = text;
    text = text.replace(/<[^>]*>/g, "");
  } while (text !== previous);
  return text;
}
