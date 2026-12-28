import { guide } from "../lib/article.mjs";

export default guide({
  file: "gdpr.mjs",
  path: "/gdpr",
  title: "GDPR compliance guide and open-source GDPR software | Open Compliance",
  socialTitle: "GDPR compliance: a practical guide and open-source software",
  description:
    "GDPR in practice: the principles, lawful bases, records of processing, data subject requests, 72-hour breach notification, transfers and free self-hosted GDPR software.",
  eyebrow: "GDPR",
  h1: "GDPR compliance, in practice",
  lead: "The General Data Protection Regulation applies to almost every company that handles personal data of people in the EU. This guide turns its main duties into the records and routines you actually need.",
  updated: "2026-12-25",
  facts: [
    ["Law", "Regulation (EU) 2016/679, applying since 25 May 2018"],
    ["Who it applies to", "Controllers and processors in the EU, and those outside it that offer goods or services to, or monitor, people in the EU"],
    ["Enforced by", "National supervisory authorities, coordinated by the European Data Protection Board"],
    ["Maximum fine", "€20 million or 4% of worldwide annual turnover, whichever is higher"],
    ["Breach notification", "To the supervisory authority within 72 hours where feasible"],
    ["Request deadline", "One month to answer a data subject, extendable by two months"],
  ],
  sections: [
    {
      id: "principles",
      title: "The seven principles",
      html: `<p>Article 5 sets out the principles every processing activity must meet. Most other duties exist to put them into practice.</p>
<ol>
<li><strong>Lawfulness, fairness and transparency</strong>: have a lawful basis and tell people what you do.</li>
<li><strong>Purpose limitation</strong>: collect for specified purposes and do not reuse data for unrelated ones.</li>
<li><strong>Data minimisation</strong>: only what you need.</li>
<li><strong>Accuracy</strong>: keep it correct and up to date.</li>
<li><strong>Storage limitation</strong>: delete or anonymise it when you no longer need it.</li>
<li><strong>Integrity and confidentiality</strong>: protect it with appropriate security.</li>
<li><strong>Accountability</strong>: be able to show you comply.</li>
</ol>
<p>Accountability is the one that turns GDPR into a documentation exercise: if you cannot show it, a regulator will assume you did not do it.</p>`,
    },
    {
      id: "lawful-basis",
      title: "Lawful bases for processing",
      html: `<p>Article 6 lists six lawful bases: consent, contract, legal obligation, vital interests, public task and legitimate interests. Choose the basis before you start processing, record it, and tell people about it in your privacy notice. Special categories of data, such as health data, also need a condition under Article 9.</p>`,
    },
    {
      id: "records",
      title: "Records of processing activities",
      html: `<p>Article 30 requires a record of processing activities (often called a ROPA). For each activity, a controller records the purposes, the categories of people and data, recipients, transfers outside the EU, retention periods and a description of security measures. It is the backbone of a GDPR program: data subject requests, DPIAs and breach assessments all start from it.</p>`,
    },
    {
      id: "rights",
      title: "Data subject rights",
      html: `<p>People can ask to access their data, correct it, erase it, restrict or object to processing, and receive it in a portable format (Articles 15 to 22). You must answer within one month, which can be extended by two further months for complex or numerous requests if you tell the person why within the first month.</p>
<p>The practical challenge is tracking: who asked, when the clock started, whether you verified their identity, which systems you searched and what you sent back.</p>`,
    },
    {
      id: "security-and-breaches",
      title: "Security and personal data breaches",
      html: `<p>Article 32 requires security appropriate to the risk, such as encryption, access control, resilience, backups and regular testing. Article 28 requires a contract with every processor that handles personal data for you.</p>
<p>When a breach happens, Article 33 requires notifying the supervisory authority within 72 hours of becoming aware of it, unless it is unlikely to result in a risk to people. Article 34 requires telling affected people without undue delay when the risk is high. Every breach, notified or not, must be documented.</p>`,
    },
    {
      id: "dpia-dpo-transfers",
      title: "DPIAs, DPOs and international transfers",
      html: `<ul>
<li><strong>Data protection impact assessment</strong> (Article 35): required before processing that is likely to result in a high risk, such as large-scale monitoring or new technologies on sensitive data.</li>
<li><strong>Data protection officer</strong> (Article 37): required for public authorities and for organizations whose core activities involve large-scale monitoring or large-scale special category data.</li>
<li><strong>Transfers outside the EEA</strong> (Chapter V): allowed to countries with an adequacy decision, or with safeguards such as standard contractual clauses or binding corporate rules, usually with a transfer impact assessment.</li>
</ul>`,
    },
  ],
  helps: {
    title: "Run your GDPR program with Open Compliance",
    intro: `<p>Open Compliance ships GDPR as a framework pack and has a Privacy area built for the records GDPR asks you to keep. It is self-hosted, so the personal data in your requests never leaves your servers.</p>`,
    points: [
      "Keep your record of processing activities with purposes, lawful basis, data categories, recipients and retention.",
      "Record impact assessments (DPIAs) and transfer assessments, each with its approver.",
      "Track data subject requests with their due dates so the one-month deadline is never missed.",
      "Log personal data breaches as incidents and keep the 72-hour notification decision on record.",
      "Publish a cookie banner on your website and keep a record of each consent.",
      "Review processors and other vendors, with their contracts and security reviews.",
      "Publish data protection, retention, breach response, data subject rights and transfer policies from templates.",
      "Reuse the same controls for UK GDPR, CCPA and CPRA, and KVKK.",
    ],
  },
  questions: [
    ["Does GDPR apply to companies outside the EU?", "<p>Yes, when they offer goods or services to people in the EU or monitor their behaviour there (Article 3(2)). They usually also need to appoint a representative in the EU.</p>"],
    ["Is there a GDPR certification?", "<p>GDPR allows approved certification schemes under Article 42, but few exist and none is mandatory. Most companies show compliance through their records, policies and contracts, often alongside ISO 27001 or SOC 2 for security.</p>"],
    ["Do I need a cookie banner?", "<p>Cookies and similar technologies are governed mainly by the ePrivacy Directive as implemented in each country, with GDPR setting the standard for valid consent. Non-essential cookies, such as analytics, generally need consent before they are set.</p>"],
  ],
  source: 'GDPR text: <a href="https://eur-lex.europa.eu/eli/reg/2016/679/oj">Regulation (EU) 2016/679 on EUR-Lex</a>. This guide is general information, not legal advice.',
  related: [
    ["/kvkk", "KVKK", "Türkiye's personal data protection law."],
    ["/ai-compliance", "AI compliance", "The EU AI Act and NIST AI RMF."],
    ["/iso-27001", "ISO 27001", "The security management system behind Article 32."],
  ],
});
