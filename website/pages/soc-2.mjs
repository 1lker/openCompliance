import { facts } from "../lib/facts.mjs";
import { guide } from "../lib/article.mjs";

export default guide({
  file: "soc-2.mjs",
  path: "/soc-2",
  title: "SOC 2 compliance guide and open-source SOC 2 software | Open Compliance",
  socialTitle: "SOC 2 compliance: a plain guide and open-source software",
  description:
    "What SOC 2 is, Type I vs Type II, the Trust Services Criteria, the evidence auditors ask for and how to prepare with free, open-source, self-hosted software.",
  eyebrow: "SOC 2",
  h1: "SOC 2 compliance, explained plainly",
  lead: "SOC 2 is the security report most B2B customers ask for before they buy. Here is what it covers, how the audit works, what evidence you need, and how to prepare without a subscription.",
  updated: "2026-12-25",
  facts: [
    ["Issued by", "AICPA (American Institute of Certified Public Accountants)"],
    ["Criteria", "2017 Trust Services Criteria, with points of focus revised in 2022"],
    ["Who it is for", "Service organizations that store or process customer data, most often SaaS companies"],
    ["What you get", "An attestation report from a licensed CPA firm, not a certificate"],
    ["Report types", "Type I (design at a point in time) and Type II (operation over a period)"],
    ["Typical Type II period", "3 to 12 months of observed operation"],
  ],
  sections: [
    {
      id: "what-is-soc-2",
      title: "What is SOC 2?",
      html: `<p>SOC 2 (System and Organization Controls 2) is an attestation framework from the AICPA. An independent CPA firm examines the controls a service organization uses to protect the systems it runs for customers, and writes a report with its opinion. Customers read the report to decide whether they can trust you with their data.</p>
<p>SOC 2 is not a law, and there is no SOC 2 certificate. It is a market expectation: enterprise buyers put it in security questionnaires and contracts, and a clean report shortens sales cycles.</p>`,
    },
    {
      id: "trust-services-criteria",
      title: "The five Trust Services Criteria",
      html: `<p>A SOC 2 report covers one or more of five categories. <strong>Security</strong> is required in every report; the other four are added when they matter to your customers.</p>
<table><thead><tr><th>Category</th><th>What it asks</th></tr></thead><tbody>
<tr><td><strong>Security</strong> (Common Criteria)</td><td>Is the system protected against unauthorized access, use or change?</td></tr>
<tr><td>Availability</td><td>Is the system available for operation and use as committed?</td></tr>
<tr><td>Processing integrity</td><td>Is processing complete, valid, accurate, timely and authorized?</td></tr>
<tr><td>Confidentiality</td><td>Is information designated as confidential protected as committed?</td></tr>
<tr><td>Privacy</td><td>Is personal information collected, used, kept and disclosed as committed?</td></tr>
</tbody></table>
<p>The Security category is organized as the Common Criteria, CC1 to CC9:</p>
<ul>
<li><strong>CC1</strong> Control environment: governance, ethics, roles and accountability</li>
<li><strong>CC2</strong> Communication and information</li>
<li><strong>CC3</strong> Risk assessment, including fraud risk</li>
<li><strong>CC4</strong> Monitoring activities</li>
<li><strong>CC5</strong> Control activities, including policies</li>
<li><strong>CC6</strong> Logical and physical access controls</li>
<li><strong>CC7</strong> System operations: detecting and responding to incidents</li>
<li><strong>CC8</strong> Change management</li>
<li><strong>CC9</strong> Risk mitigation, including vendors and business disruption</li>
</ul>`,
    },
    {
      id: "type-1-vs-type-2",
      title: "SOC 2 Type I vs Type II",
      html: `<p>A <strong>Type I</strong> report says whether your controls are suitably designed at a single date. It is faster to get and useful for a first deal, but it says nothing about whether the controls actually ran.</p>
<p>A <strong>Type II</strong> report says whether the controls also operated effectively over a period, usually between three and twelve months. The auditor samples evidence from across the period: access reviews that happened, changes that were approved, alerts that were handled. Most enterprise customers expect Type II, renewed every year.</p>
<p class="callout">A common path is a Type I first, then a Type II with a three to six month window, then annual Type II reports that each cover the twelve months since the last one.</p>`,
    },
    {
      id: "evidence",
      title: "Evidence auditors usually ask for",
      html: `<p>Every auditor works from their own request list, but the same themes come up in almost every SOC 2 audit:</p>
<ul>
<li>Approved security policies that employees have acknowledged</li>
<li>A risk assessment done at least yearly, with a risk register and treatment decisions</li>
<li>Multi-factor authentication for admin and production access, and single sign-on where possible</li>
<li>Onboarding and offboarding records showing access granted and removed on time</li>
<li>Periodic user access reviews for critical systems</li>
<li>Code review and approval before changes reach production</li>
<li>Vulnerability scanning and patching within defined timeframes</li>
<li>Encryption of data at rest and in transit, and backups that are tested</li>
<li>Logging, monitoring and an incident response plan that has been exercised</li>
<li>Vendor reviews for the third parties that handle your data</li>
<li>Security awareness training and background checks where lawful</li>
</ul>
<p>The hard part is rarely writing the policy. It is proving, months later, that the control ran every time. That is what automated, timestamped evidence is for.</p>`,
    },
    {
      id: "steps",
      title: "How to prepare for a SOC 2 audit",
      html: `<ol>
<li><strong>Define your scope.</strong> Which product, systems, locations and people are in the report, and which Trust Services Criteria apply.</li>
<li><strong>Run a gap assessment.</strong> Compare what you do today with the criteria and list what is missing.</li>
<li><strong>Write and approve policies.</strong> Keep them short enough that people read them, and have everyone acknowledge them.</li>
<li><strong>Implement and automate controls.</strong> Turn on MFA, branch protection, logging and backups, and connect the systems that prove it.</li>
<li><strong>Choose an auditor.</strong> Pick a CPA firm with SOC 2 experience in companies like yours, and agree on the period.</li>
<li><strong>Operate and collect evidence.</strong> Through the whole period, keep evidence current and fix failed checks as they happen.</li>
<li><strong>Go through fieldwork.</strong> Answer the auditor's requests, then review the draft report and any exceptions.</li>
</ol>`,
    },
  ],
  helps: {
    title: "Prepare for SOC 2 with Open Compliance",
    intro: `<p>Open Compliance ships all five SOC 2 categories as framework packs. Security (Common Criteria CC1 to CC9) comes first, with starter controls already mapped to it. It is free, open source and runs on your own server.</p>`,
    points: [
      "Map each control to the CC criteria it supports and see which criteria still have no control.",
      "Collect evidence automatically from AWS, Azure, Google Cloud, GitHub, GitLab, Okta, Entra ID, Google Workspace and more, on a schedule.",
      "Track access reviews, change approvals, vulnerabilities, incidents and vendors in one place.",
      `Publish policies from ${facts.policyTemplates} templates and collect acknowledgements from every employee.`,
      "Draft the system description, management assertion and bridge letter from what you have recorded.",
      "Give your auditor scoped, time-limited access and export a signed evidence package they can verify offline.",
      "Turn on Availability, Confidentiality, Processing Integrity or Privacy when your report needs it.",
    ],
    image: ["controls", "Controls mapped to SOC 2 criteria in Open Compliance"],
  },
  questions: [
    ["How long does SOC 2 take?", "<p>A Type I can be done in a few weeks once controls are in place. A Type II needs an observation period, usually three to twelve months, plus several weeks of audit work. Preparation time depends on how much already exists.</p>"],
    ["Is SOC 2 required by law?", "<p>No. SOC 2 is voluntary, but customers often require it in contracts, especially in the United States.</p>"],
    ["Can software make me SOC 2 compliant?", "<p>No tool can issue a SOC 2 report; only a licensed CPA firm can. Software helps you run the controls and keep the evidence, so the audit goes faster and finds fewer exceptions.</p>"],
    ["What is the difference between SOC 2 and ISO 27001?", '<p>SOC 2 is an attestation report on your controls, common in North America. ISO 27001 is a certifiable standard for an information security management system, common internationally. The controls overlap heavily, and many companies do both. See the <a href="/iso-27001">ISO 27001 guide</a>.</p>'],
  ],
  source: 'SOC 2 and the Trust Services Criteria are owned by the AICPA. This guide summarises them in our own words; read the <a href="https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services">AICPA\'s SOC resources</a> for the official text.',
  related: [
    ["/iso-27001", "ISO 27001", "The international standard for an information security management system."],
    ["/hipaa", "HIPAA", "Security safeguards for US health data."],
    ["/open-source-compliance-software", "Why open source", "How self-hosted compliance software compares with SaaS tools."],
  ],
});
