import { site } from "../site.config.mjs";
import { frameworks } from "../lib/frameworks.mjs";
import { detail, faq, html, icon, screenshot } from "../lib/html.mjs";
import { ctaBand } from "../lib/layout.mjs";

const features = [
  ["layers", "22 frameworks", "SOC 2, ISO 27001, GDPR, HIPAA, NIS2, DORA, the EU AI Act and more, with 171 starter controls already mapped."],
  ["plug", "40 read-only connectors", "AWS, Azure, Google Cloud, GitHub, Okta, Entra ID, Google Workspace, Jamf, Intune, CrowdStrike, Snyk and more collect evidence on a schedule."],
  ["file", "Policies people actually sign", "29 policy templates, versioned revisions and acknowledgements that each person finds in their own list."],
  ["alert", "Risks, vendors and incidents", "A risk register with a 58-risk starter library, vendor reviews, incidents, changes, vulnerabilities and access reviews."],
  ["clipboard", "Audits with your auditor", "Scoped, time-boxed auditor access, requests and findings in one place, and a signed handoff package they can verify offline."],
  ["globe", "Trust Center", "A public security page for your customers, served on its own domain if you like, with no sign-in or API surface exposed."],
  ["inbox", "My work for everyone", "Each person sees only what is overdue, due soon and waiting on them, with a daily digest and Slack, Teams or webhook alerts."],
  ["key", "Sign-in you control", "Single sign-on with OpenID Connect and MFA, separate roles for your team, auditors and policy signers, and a full activity log."],
  ["sparkle", "API and AI assistants", "A versioned API with scoped tokens, and a read-only MCP server so AI assistants can answer questions about your program."],
];

const steps = [
  ["1", "Install it", "Run it on your own server with Docker Compose, or on Google Cloud, AWS or Oracle Cloud with one command. Your data never leaves your infrastructure."],
  ["2", "Connect your stack", "Turn on read-only connectors for your cloud, code, identity and devices. Checks run on a schedule and keep what they observed."],
  ["3", "Walk into the audit ready", "Controls, evidence, policies and risks are mapped to your frameworks. Invite your auditor to see exactly what you share."],
];

const questions = [
  [
    "Is Open Compliance really free?",
    "<p>Yes. The whole platform is open source under the Apache 2.0 licence, including connectors, audits and the Trust Center. There is no paid edition and no per-seat pricing. You pay only for the server you run it on, and it fits on a small virtual machine.</p>",
  ],
  [
    "Can Open Compliance get me SOC 2 or ISO 27001 certified?",
    "<p>No software can. A SOC 2 report comes from a licensed CPA firm and an ISO 27001 certificate from an accredited certification body. Open Compliance gets you ready: it tracks your controls, collects the evidence auditors ask for, and gives your auditor a scoped view of it.</p>",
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
    `<p>A Linux server with Docker Engine 28 or newer and Docker Compose. The <a href="${site.repo}/blob/main/docs/self-hosting.md">self-hosting guide</a> covers HTTPS, external PostgreSQL, backups and upgrades.</p>`,
  ],
  [
    "Can I add a framework that is not listed?",
    `<p>Yes. A framework pack is a JSON file of requirements. You can import your own pack, such as an internal control set or ISO/IEC 42001, and map your controls to it. See <a href="${site.repo}/blob/main/docs/framework-packs.md">framework packs</a>.</p>`,
  ],
];

const install = `git clone https://github.com/1lker/openCompliance.git
cd openCompliance
export OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)
docker compose up --build -d`;

export default {
  path: "/",
  title: "Open Compliance: open-source SOC 2, ISO 27001 and GDPR compliance",
  socialTitle: "Open Compliance: open-source compliance automation",
  description:
    "Free, self-hosted compliance automation for SOC 2, ISO 27001, GDPR, HIPAA, the EU AI Act and 17 more frameworks. Connect your stack, collect evidence, pass your audit.",
  bodyClass: "home",
  schema: [
    {
      "@context": "https://schema.org",
      "@type": "SoftwareApplication",
      name: "Open Compliance",
      url: site.url,
      description:
        "Open-source, self-hosted compliance automation for SOC 2, ISO 27001, GDPR, HIPAA, the EU AI Act and 17 more frameworks.",
      applicationCategory: "BusinessApplication",
      applicationSubCategory: "Governance, risk and compliance",
      operatingSystem: "Linux (Docker)",
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
      image: `${site.url}/og.png`,
      screenshot: `${site.url}/assets/images/home-1440.webp`,
      sameAs: [site.repo],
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
    },
  ],
  body: html`
<section class="hero">
  <div class="wrap hero-grid">
    <div class="hero-copy">
      <a class="pill" href="${site.repo}"><span class="dot" aria-hidden="true"></span><span>Open source · Apache 2.0 · Self-hosted</span></a>
      <h1>Open-source <span class="hl">compliance</span> automation</h1>
      <p class="hero-sub">Get ready for SOC 2, ISO 27001, GDPR, HIPAA and the EU AI Act on your own server. Connect your stack, collect evidence automatically, and walk into your audit with everything in one place.</p>
      <div class="hero-actions">
        <a class="btn btn-primary btn-lg" href="${site.repo}">${icon("star")}Star on GitHub</a>
        ${site.demoUrl ? `<a class="btn btn-ghost btn-lg" href="${site.demoUrl}">${icon("eye")}Live demo</a>` : `<a class="btn btn-ghost btn-lg" href="#install">${icon("terminal")}Install in 5 min</a>`}
      </div>
      <dl class="stats">
        <div class="stat"><dt><span>Frameworks</span></dt><dd><b>22</b></dd></div>
        <div class="stat"><dt><span>Connectors</span></dt><dd><b>40</b></dd></div>
        <div class="stat"><dt><span>Controls</span></dt><dd><b>171</b></dd></div>
        <div class="stat"><dt><span>Per seat</span></dt><dd><b>$0</b></dd></div>
      </dl>
    </div>
    <div class="term" role="img" aria-label="Example of scheduled checks: four pass, one fails and one needs attention">
      <div class="term-bar"><span class="shot-dots" aria-hidden="true"><i></i><i></i><i></i></span><span>checks · today 09:00</span></div>
      <div class="term-body" aria-hidden="true">
        <div class="term-line"><span class="st-pass">[PASS]</span><span class="term-muted">okta</span><span>MFA enforced for every admin</span></div>
        <div class="term-line"><span class="st-pass">[PASS]</span><span class="term-muted">github</span><span>Branch protection on main</span></div>
        <div class="term-line"><span class="st-fail">[FAIL]</span><span class="term-muted">aws</span><span>S3 bucket without encryption</span></div>
        <div class="term-line"><span class="st-warn">[WARN]</span><span class="term-muted">gws</span><span>2 users without 2-step</span></div>
        <div class="term-line"><span class="st-pass">[PASS]</span><span class="term-muted">gcp</span><span>Audit logs kept 400 days</span></div>
        <div class="term-line"><span class="st-pass">[PASS]</span><span class="term-muted">jamf</span><span>Disk encryption on 48/48</span></div>
        <div class="term-sum">4 passed · 1 failed · 1 to review<br>SOC 2 CC6.1 evidence updated <span class="cursor"></span></div>
      </div>
    </div>
  </div>
  <div class="wrap hero-shot">
    ${screenshot("home", "The Open Compliance home screen: items that need attention, check coverage and audit readiness", { eager: true })}
  </div>
</section>
<div class="dither" aria-hidden="true"></div>

<section class="section band" aria-labelledby="frameworks-title">
  <div class="wrap">
    <div class="section-head center">
      <p class="eyebrow">Frameworks</p>
      <h2 id="frameworks-title">One program, 22 frameworks</h2>
      <p>Map a control once and see it count toward every framework it supports. Activate only what applies to you.</p>
    </div>
    <ul class="chips chips-center">${frameworks.map((f) => `<li>${f.page ? `<a href="${f.page}">${f.name}</a>` : `<span>${f.name}</span>`}</li>`)}</ul>
    <p class="center more-link"><a href="/frameworks">See every framework and what each pack contains ${icon("arrow", { size: 16 })}</a></p>
  </div>
</section>

<section class="section" aria-labelledby="how-title">
  <div class="wrap">
    <div class="section-head center">
      <p class="eyebrow">How it works</p>
      <h2 id="how-title">From install to audit in three steps</h2>
    </div>
    <ol class="steps">${steps.map(([n, t, d]) => `<li><span class="step-n">${n}</span><h3>${t}</h3><p>${d}</p></li>`)}</ol>
  </div>
</section>

<section class="section" aria-labelledby="split-1">
  <div class="wrap split">
    <div class="split-text">
      <p class="eyebrow">Evidence</p>
      <h2 id="split-1">Evidence that proves itself</h2>
      <p>Every check stores what it observed and which rule version judged it. Auditors see the reasoning, not just a green tick.</p>
      <ul class="check-list">
        <li>${icon("check", { size: 24 })}<span>Incomplete evidence never passes by default.</span></li>
        <li>${icon("check", { size: 24 })}<span>Coverage, connector health and the result are tracked separately, so a broken integration cannot look like a pass.</span></li>
        <li>${icon("check", { size: 24 })}<span>Export evidence bundles your auditor can verify offline.</span></li>
      </ul>
    </div>
    ${detail("evidence", "A check in Open Compliance with its rule, coverage and the observations behind the result")}
  </div>
</section>

<section class="section" aria-labelledby="split-2">
  <div class="wrap split split-rev">
    <div class="split-text">
      <p class="eyebrow">Controls</p>
      <h2 id="split-2">Controls with an owner and a date</h2>
      <p>Start from a library of 171 controls mapped to your frameworks. Each one has an owner, a review date and the evidence that backs it.</p>
      <ul class="check-list">
        <li>${icon("check", { size: 24 })}<span>See which requirements still have no control.</span></li>
        <li>${icon("check", { size: 24 })}<span>Record scope and the Statement of Applicability next to the controls.</span></li>
        <li>${icon("check", { size: 24 })}<span>Import controls, evidence and policies from another platform.</span></li>
      </ul>
    </div>
    ${detail("controls", "The controls register with owners, mapped SOC 2 criteria, review dates and evidence state")}
  </div>
</section>

<section class="section" aria-labelledby="split-3">
  <div class="wrap split">
    <div class="split-text">
      <p class="eyebrow">Frameworks</p>
      <h2 id="split-3">Readiness you can measure</h2>
      <p>Activate the frameworks that apply to you and see, for each one, which requirements have a control and how close you are to ready.</p>
      <ul class="check-list">
        <li>${icon("check", { size: 24 })}<span>Official identifiers and edition for every pack, with its licence and source.</span></li>
        <li>${icon("check", { size: 24 })}<span>Applicability statements with the reason for every exclusion.</span></li>
        <li>${icon("check", { size: 24 })}<span>Import a custom pack for internal or customer requirements.</span></li>
      </ul>
    </div>
    ${detail("frameworks", "The frameworks list with SOC 2 active, ISO 27001, GDPR, KVKK, NIS2, DORA and the EU AI Act ready to activate")}
  </div>
</section>

<section class="section band" aria-labelledby="features-title">
  <div class="wrap">
    <div class="section-head center">
      <p class="eyebrow">Features</p>
      <h2 id="features-title">Your whole compliance program, not just a checklist</h2>
    </div>
    <div class="feature-grid">${features.map(([i, t, d]) => `<div class="feature"><span class="feature-icon">${icon(i)}</span><h3>${t}</h3><p>${d}</p></div>`)}</div>
  </div>
</section>

<section class="section" id="install" aria-labelledby="install-title">
  <div class="wrap split">
    <div class="split-text">
      <p class="eyebrow">Self-hosted</p>
      <h2 id="install-title">Running in five minutes</h2>
      <p>You need Docker Engine 28 or newer with Compose. The first start prints a one-time link that makes you the administrator.</p>
      <ul class="check-list">
        <li>${icon("server", { size: 24 })}<span>One-step installs for <a href="${site.repo}/blob/main/deploy/cloud/README.md">Google Cloud, AWS and Oracle Cloud</a> with HTTPS and nightly backups.</span></li>
        <li>${icon("lock", { size: 24 })}<span>Credentials stay on your server and never reach the browser.</span></li>
        <li>${icon("eye", { size: 24 })}<span>A demo workspace with synthetic data to look around first.</span></li>
      </ul>
    </div>
    <div class="code-card">
      <div class="code-head"><span>Terminal</span><button type="button" class="copy" data-copy="#install-code" aria-label="Copy the install commands">${icon("copy", { size: 16 })}<span>Copy</span></button></div>
      <pre id="install-code"><code>${install}</code></pre>
    </div>
  </div>
</section>

<section class="section band" aria-labelledby="why-title">
  <div class="wrap">
    <div class="section-head center">
      <p class="eyebrow">Why open source</p>
      <h2 id="why-title">Compliance software you can read</h2>
      <p>Trust is the product. You should be able to see exactly how a check decides, where your data goes and what your auditor can see.</p>
    </div>
    <div class="why-grid">
      <div class="why"><span class="feature-icon">${icon("server")}</span><h3>Your data stays yours</h3><p>Evidence, credentials and audit records live on infrastructure you control. Nothing is sent to us.</p></div>
      <div class="why"><span class="feature-icon">${icon("scale")}</span><h3>No per-seat pricing</h3><p>Invite your whole company, every auditor and every policy signer. The licence is Apache 2.0.</p></div>
      <div class="why"><span class="feature-icon">${icon("code")}</span><h3>Every rule is readable</h3><p>Checks, framework mappings and policies are in the repository. Change them, or send an improvement back.</p></div>
    </div>
  </div>
</section>

<section class="section" aria-labelledby="faq-title">
  <div class="wrap narrow">
    <div class="section-head center">
      <p class="eyebrow">Questions</p>
      <h2 id="faq-title">Frequently asked questions</h2>
    </div>
    ${faq(questions)}
  </div>
</section>

${ctaBand({ title: "Help build the open compliance platform", text: "Star the repository to follow releases, open an issue with what your audit needs, or send a pull request. Every framework, connector and check is open for review." })}
`,
};
