import { site } from "../site.config.mjs";
import { facts } from "../lib/facts.mjs";
import { faq, icon, markup } from "../lib/html.mjs";
import { breadcrumbSchema, ctaBand, faqSchema } from "../lib/layout.mjs";

const rows = [
  ["Where it runs", "Your server or cloud account", "The vendor's cloud"],
  ["Where your evidence and credentials live", "Your infrastructure only", "The vendor's infrastructure"],
  ["Price", "Free (Apache 2.0); you pay for your server", "Annual subscription, often priced by company size, seats or frameworks"],
  ["Source code", "Open: read every check, mapping and rule", "Closed"],
  ["Add a framework or check", "Import a pack, build a test on your own data, or contribute a check", "Request it from the vendor"],
  ["Auditor network and services", "Bring your own auditor", "Often bundled or referred"],
  ["Upgrades, backups and uptime", "You run them (one-step installs and nightly backups help)", "The vendor runs them"],
  ["Support", "Community on GitHub", "Vendor support team"],
];

const questions = [
  ["Is open-source compliance software good enough for a real audit?", "<p>Auditors care about your controls and evidence, not which tool holds them. What matters is that evidence is complete, timestamped and traceable to the system it came from. Open Compliance records what each check observed and which rule version judged it, and exports packages auditors can verify offline.</p>"],
  ["What do I give up by self-hosting?", "<p>Someone on your team runs the server: upgrades, backups and monitoring. The one-step installs for Google Cloud, AWS and Oracle Cloud set up HTTPS and nightly backups and update with a single command. With Docker Compose, one command turns on HTTPS and another a nightly backup. It is still your server. If you have no one to own that, a hosted tool may suit you better.</p>"],
  ["Can I migrate from a SaaS compliance tool?", markup`<p>Yes. Open Compliance can import controls, evidence, policies and framework mappings from another platform's exports. See <a href="${site.repo}/blob/main/docs/migrations.md">import from another platform</a>.</p>`],
];

export default {
  path: "/open-source-compliance-software",
  title: "Open-source compliance software: a self-hosted alternative | Open Compliance",
  socialTitle: "Open-source compliance software: a self-hosted alternative to SaaS",
  description:
    "How open-source, self-hosted compliance automation compares with hosted tools like Vanta, Drata and Secureframe: cost, data location, flexibility, and what you take on.",
  schema: [
    breadcrumbSchema([
      ["Home", "/"],
      ["Why open source", "/open-source-compliance-software"],
    ]),
    faqSchema(questions),
  ],
  body: markup`
<section class="page-head">
  <div class="wrap">
    <h1>Open-source compliance software</h1>
    <p class="lead">Compliance automation does not have to be a subscription. Open Compliance is a self-hosted, open-source alternative to hosted tools such as Vanta, Drata and Secureframe. Here is an honest comparison.</p>
  </div>
</section>
<section class="wrap prose os-body">
  <h2>Open Compliance compared with hosted compliance tools</h2>
  <div class="table-scroll">
  <table class="compare">
    <thead><tr><th></th><th>Open Compliance</th><th>Hosted SaaS tools</th></tr></thead>
    <tbody>${rows.map(([k, a, b]) => markup`<tr><td>${k}</td><td>${a}</td><td>${b}</td></tr>`)}</tbody>
  </table>
  </div>
  <p class="source-note">Hosted tools differ from each other and change often; check each vendor's current offer. Vanta, Drata and Secureframe are trademarks of their owners and are named here only for comparison.</p>

  <h2>Compare with a specific tool</h2>
  <p><a href="/vanta-alternative">Vanta</a> · <a href="/drata-alternative">Drata</a> · <a href="/secureframe-alternative">Secureframe</a></p>

  <h2>Who Open Compliance fits</h2>
  <ul class="check-list">
    <li>${icon("check", { size: 18 })}<span><strong>Startups preparing for a first SOC 2 or ISO 27001</strong> that want automation without a five-figure subscription.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Companies that cannot send evidence to a third party</strong>, such as those in finance, health, defence or the public sector, or with data residency rules.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Teams with frameworks SaaS tools rarely cover</strong>, such as KVKK, BİG Rehberi, Essential Eight or an internal control set.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Consultants and auditors</strong> who want one installation per client, under their own control.</span></li>
    <li>${icon("check", { size: 18 })}<span><strong>Engineers who want to read the rules</strong> that decide whether a control passes.</span></li>
  </ul>

  <h2>What you get</h2>
  <p>The full platform, with nothing held back for a paid edition: ${facts.frameworks} framework packs, ${facts.connectors} read-only connectors, controls, tests and evidence, policies with acknowledgements, risks, vendors, incidents, changes, vulnerabilities, access reviews, privacy records, audits with scoped auditor access, a public Trust Center, a versioned API and an MCP server for AI assistants.</p>

  <h2>Questions</h2>
  ${faq(questions)}
</section>
${ctaBand()}
`,
};
