import { guide } from "../lib/article.mjs";

export default guide({
  file: "cyber-resilience-act.mjs",
  path: "/cyber-resilience-act",
  title: "EU Cyber Resilience Act dates and product requirements | Open Compliance",
  socialTitle: "EU Cyber Resilience Act dates and product requirements",
  description:
    "Check which products the EU Cyber Resilience Act covers, when reporting begins and what to include in a product’s technical documentation.",
  eyebrow: "Cyber Resilience Act",
  h1: "What the Cyber Resilience Act requires of manufacturers",
  lead: "",
  updated: "2026-12-29",
  facts: [
    ["Law", "Regulation (EU) 2024/2847, in force since 10 December 2024"],
    ["11 June 2026", "Chapter IV applies to the notification of conformity assessment bodies"],
    ["11 September 2026", "Article 14 reporting duties apply"],
    ["11 December 2027", "The main product requirements apply"],
  ],
  sections: [
    {
      id: "scope",
      title: "Which products are covered?",
      html: `<p>The Cyber Resilience Act (CRA) covers hardware and software made available on the EU market whose intended or reasonably foreseeable use involves a direct or indirect connection to a device or network. Think of a connected thermostat and the software that controls it. Include remote processing the manufacturer provides or designs if the product needs it to perform a function.</p>
<p>Check Article 2 for exclusions, including certain regulated medical devices. Manufacturers assess the product. Importers and distributors have their own checks, including verifying the CE marking. National market surveillance authorities enforce the rules.</p>`,
    },
    {
      id: "duties",
      title: "From design to support",
      html: `<table><thead><tr><th>Stage</th><th>Manufacturer’s work</th></tr></thead><tbody>
<tr><td>Design</td><td>Assess risks for the intended use and foreseeable misuse. Apply Annex I safeguards such as secure defaults and protection against unauthorized access.</td></tr>
<tr><td>Release</td><td>Document tests, complete the applicable conformity assessment, draw up the EU declaration of conformity and affix the CE marking.</td></tr>
<tr><td>Support</td><td>Maintain a software bill of materials, handle vulnerability reports and provide security updates during the support period.</td></tr>
</tbody></table>
<p>For an actively exploited vulnerability or a severe incident affecting product security, notify the coordinating national incident response team and ENISA through the Single Reporting Platform. Send an early warning within 24 hours of awareness and a fuller notification within 72 hours. Article 14 sets separate final report deadlines for the two cases.</p>`,
    },
    {
      id: "prepare",
      title: "Build a file for one release",
      html: `<ol>
<li>Record the product version, intended use and support period. Check whether its core function appears in Annex III or IV before selecting the assessment route.</li>
<li>Use Annex VII to organize the technical documentation. For each risk, show the design decision and a test result. For example, show what a new user can access before setup.</li>
<li>Run a reporting exercise. Record when the team first learned of exploitation, who can submit the warning and how users will receive a fix.</li>
</ol>`,
    },
  ],
  helps: {
    title: "Prepare with Open Compliance",
    intro: `<p>The Cyber Resilience Act pack lists 116 requirements across roles and product classes.</p>`,
    points: [
      "Map applicable requirements to your release and vulnerability handling controls.",
      "See which open vulnerabilities are on the CISA list of known exploited ones, and how likely each is to be exploited.",
      "Keep test reports with the controls they support and assign follow-up work.",
    ],
  },
  questions: [
    ["Does the CRA cover open-source software?", "<p>Free and open-source software developed or supplied outside a commercial activity is excluded. Article 24 sets specific duties for open-source software stewards.</p>"],
    ["Can manufacturers assess their own products?", "<p>Often. Article 32 restricts internal assessment for important class I products. Class II and critical products generally need a notified body or an applicable certification route. Check the special provisions for open-source products.</p>"],
    ["What about products already on the market?", "<p>Article 14 reporting also covers earlier products. Other requirements generally apply to products placed on the market before 11 December 2027 only if they undergo a substantial modification from that date.</p>"],
  ],
  source: 'See <a href="https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng">Regulation (EU) 2024/2847 on EUR-Lex</a> and the <a href="https://digital-strategy.ec.europa.eu/en/policies/cra-summary">European Commission summary</a>. This guide is general information, not legal advice.',
  related: [
    ["/iso-27001", "ISO 27001", "Organize security controls and reviews."],
    ["/nis2", "NIS2", "Check which organizations have EU cybersecurity duties."],
  ],
});
