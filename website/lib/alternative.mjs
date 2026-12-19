import { site } from "../site.config.mjs";
import { faq, icon, markup } from "./html.mjs";
import { breadcrumbSchema, ctaBand } from "./layout.mjs";
import { facts, namedFrameworks } from "./facts.mjs";

// An honest comparison page for people searching for an alternative to a hosted compliance tool.
// Only state facts about the other product that its own public pages show, and date them.
// Every value below is text; only the FAQ answers are HTML.
export function alternative({ file, slug, vendor, checked, vendorFacts, strengths, questions, title, description, importer = false }) {
  const path = `/${slug}`;
  const rows = [
    ["How you get it", "Download and run it yourself", `Hosted subscription from ${vendor}`],
    ["Price", "Free under Apache 2.0. You pay only for your server.", vendorFacts.price],
    ["Where evidence and credentials live", "On your server or cloud account", `In ${vendor}'s cloud`],
    ["Source code", "Open. Read every check, mapping and rule.", "Closed"],
    ["Frameworks", `${facts.frameworks} packs included, plus your own custom packs`, vendorFacts.frameworks],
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
    <p class="lead">Open Compliance is free, self-hosted compliance automation for ${namedFrameworks}. If you are comparing it with ${vendor}, here is an honest look at what is the same, what is different and who each one suits.</p>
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
  ${importer
    ? markup`<p>Open Compliance imports a read-only snapshot of your ${vendor} workspace, taken through ${vendor}'s API, and shows a preview before it changes anything. See <a href="${site.repo}/blob/main/docs/migrations.md">import from another platform</a> for the exact scope.</p>`
    : markup`<p>There is no importer for ${vendor} yet: Open Compliance imports from Drata and CISO Assistant only. You can still bring most of your program across with the file imports below, so you do not start from zero.</p>`}
  <div class="table-scroll">
  <table class="compare">
    <thead><tr><th>How</th><th>What</th></tr></thead>
    <tbody>${moving(vendor, importer).map(([k, v]) => markup`<tr><td>${k}</td><td>${v}</td></tr>`)}</tbody>
  </table>
  </div>
  <p>Then <a href="${site.repo}/blob/main/docs/self-hosting.md">install it on your own server</a>.</p>

  <h2>Questions</h2>
  ${faq(questions)}
</section>
${ctaBand({ title: `Try an open-source alternative to ${vendor}`, text: "Install it on your own server in a few minutes, or star the repository to follow releases." })}
`,
  };
}

// What carries over from the other product, what needs a person, and what does not carry over.
function moving(vendor, importer) {
  if (importer) {
    return [
      ["Carries over", `Controls with their codes, evidence files with their dates, policies written in ${vendor} (as plain text), framework mappings and the links between policies and controls.`],
      ["From your other tools", "People from your HR or identity connector, and training completions from a CSV export or the KnowBe4 connector."],
      ["By hand", "Risks and vendors. Policy files kept as uploads can be imported as Markdown or Word files, each as a draft."],
      ["Does not carry over", `Test and monitoring results, readiness flags and audit status are kept as history only and never become passing checks here. Integrations are connected again, and files over 8 MiB or of an unsupported type are listed in the report and skipped.`],
    ];
  }
  return [
    ["With a file import", "Your control list as CSV or JSON, with the requirement codes it maps to. Policies as Markdown or Word files, each as a draft. A custom framework as a CSV of requirements."],
    ["From your other tools", "People from your HR or identity connector, and training completions from a CSV export or the KnowBe4 connector."],
    ["By hand", "Evidence files, uploaded to their controls, and your risks and vendors."],
    ["Does not carry over", `${vendor}'s test results, monitoring history and audit history. Connect your systems here and the checks start from their first run.`],
  ];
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
