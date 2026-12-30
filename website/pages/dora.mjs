import { guide } from "../lib/article.mjs";
import { facts } from "../lib/facts.mjs";

export default guide({
  file: "dora.mjs",
  path: "/dora",
  title: "DORA compliance guide: the five pillars explained | Open Compliance",
  socialTitle: "DORA compliance: digital operational resilience, explained",
  description:
    "The EU Digital Operational Resilience Act in plain words: ICT risk management, incident reporting, resilience testing, third-party risk and the register of information.",
  eyebrow: "DORA",
  h1: "DORA compliance, explained plainly",
  lead: "The Digital Operational Resilience Act applies to banks, insurers, investment firms, payment and crypto-asset providers across the EU, and reaches the ICT providers they depend on. Here is what it asks for.",
  updated: "2026-12-29",
  facts: [
    ["Law", "Regulation (EU) 2022/2554, with delegated and implementing technical standards"],
    ["Applies from", "17 January 2025"],
    ["Who it applies to", "About 20 types of EU financial entities, and critical ICT third-party providers under EU oversight"],
    ["Pillars", "ICT risk management, incident reporting, resilience testing, third-party risk, information sharing"],
    ["Register of information", "A full register of ICT third-party arrangements, reported to supervisors"],
  ],
  sections: [
    {
      id: "pillars",
      title: "The five pillars",
      html: `<table><thead><tr><th>Pillar</th><th>Articles</th><th>What it asks</th></tr></thead><tbody>
<tr><td><strong>ICT risk management</strong></td><td>5 to 16</td><td>A documented ICT risk management framework owned by the management body: asset identification, protection, detection, response and recovery, backups, learning and communication</td></tr>
<tr><td><strong>Incident management and reporting</strong></td><td>17 to 23</td><td>Detect, classify and record ICT incidents, and report major ones to the competent authority in stages</td></tr>
<tr><td><strong>Resilience testing</strong></td><td>24 to 27</td><td>A testing programme, from vulnerability scans to scenario tests, and threat-led penetration testing (TLPT) at least every three years for significant entities</td></tr>
<tr><td><strong>ICT third-party risk</strong></td><td>28 to 44</td><td>Strategy, due diligence, mandatory contract terms, exit plans, the register of information, and EU oversight of critical providers</td></tr>
<tr><td><strong>Information sharing</strong></td><td>45</td><td>Voluntary arrangements to share threat intelligence</td></tr>
</tbody></table>`,
    },
    {
      id: "reporting",
      title: "Major incident reporting",
      html: `<p>Under the reporting standards, a financial entity sends an initial notification within 4 hours of classifying an incident as major and no later than 24 hours after becoming aware of it, an intermediate report within 72 hours of the initial notification, and a final report within one month of the intermediate report. Classification uses criteria such as clients affected, duration, geographical spread, data losses, criticality of services and economic impact.</p>`,
    },
    {
      id: "third-parties",
      title: "If you sell ICT services to financial entities",
      html: `<p>DORA reaches software and cloud vendors through their customers. Expect contracts with DORA's mandatory terms (service descriptions, locations, security, audit and access rights, incident assistance, termination and exit), requests for your incident and resilience information, and questions in due diligence. A well-run security program with evidence ready to share makes those reviews short.</p>`,
    },
  ],
  helps: {
    title: "Manage DORA with Open Compliance",
    intro: `<p>Open Compliance ships DORA as a framework pack: the Regulation and the operational delegated and implementing regulations published by December 2026.</p>`,
    points: [
      "Map DORA's ICT risk management articles to the controls you already run for ISO 27001 or NIST CSF.",
      "Record ICT incidents and see the deadlines of the initial, intermediate and final report counted from the times you enter.",
      "Keep ICT third-party providers in the vendor register with contracts, criticality and reviews.",
      "Build the register of information from those contracts, the functions they support and the subcontractors behind them. See which facts are missing and download a CSV file for each official table.",
      "Keep a business impact analysis: what happens when a process stops, how work continues and how soon it must be back.",
      "Track vulnerabilities and resilience tests and their follow-up actions.",
      "Run it self-hosted, which keeps sensitive resilience data inside your own environment.",
    ],
  },
  source: 'DORA text: <a href="https://eur-lex.europa.eu/eli/reg/2022/2554/oj">Regulation (EU) 2022/2554 on EUR-Lex</a>. This guide is general information, not legal advice.',
  related: [
    ["/nis2", "NIS2", "Cybersecurity duties for other critical sectors."],
    ["/iso-27001", "ISO 27001", "A common base for the ICT risk management framework."],
    ["/frameworks", "All frameworks", `${facts.frameworks} framework packs ready to activate.`],
  ],
});
