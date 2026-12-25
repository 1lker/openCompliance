import { guide } from "../lib/article.mjs";

export default guide({
  file: "nis2.mjs",
  path: "/nis2",
  title: "NIS2 compliance guide: Article 21 measures and reporting | Open Compliance",
  socialTitle: "NIS2 compliance: who is in scope, the ten measures and reporting",
  description:
    "NIS2 explained: essential and important entities, the ten Article 21 risk-management measures, 24 and 72-hour incident reporting, and open-source software to manage it.",
  eyebrow: "NIS2",
  h1: "NIS2 compliance, explained plainly",
  lead: "The NIS2 Directive raised the cybersecurity bar for thousands of European organizations and made management personally accountable. Here is who is in scope and what they must do.",
  updated: "2026-12-25",
  facts: [
    ["Law", "Directive (EU) 2022/2555, transposed into national law by each member state"],
    ["Transposition deadline", "17 October 2024"],
    ["Who it applies to", "Medium and large entities in 18 sectors, plus some smaller ones such as DNS and trust service providers"],
    ["Entity types", "Essential and important entities, with different supervision"],
    ["Incident reporting", "Early warning within 24 hours, notification within 72 hours, final report within one month"],
    ["Maximum fine", "At least €10 million or 2% of turnover (essential); €7 million or 1.4% (important)"],
  ],
  sections: [
    {
      id: "scope",
      title: "Who is in scope",
      html: `<p>NIS2 covers medium-sized and large organizations in sectors of high criticality (Annex I), such as energy, transport, banking, health, drinking water, digital infrastructure, ICT service management and public administration, and in other critical sectors (Annex II), such as postal services, waste management, chemicals, food, manufacturing of certain products, digital providers and research.</p>
<p>Digital infrastructure and ICT service providers matter for software companies: cloud computing, data centre and content delivery providers, managed service providers and managed security service providers are all in scope, and so are online marketplaces, search engines and social networks. For these, Implementing Regulation (EU) 2024/2690 spells out the technical measures and when an incident counts as significant.</p>`,
    },
    {
      id: "measures",
      title: "The ten risk-management measures (Article 21)",
      html: `<p>Entities must take appropriate and proportionate measures based on an all-hazards approach, including at least:</p>
<ol>
<li>Risk analysis and information system security policies</li>
<li>Incident handling</li>
<li>Business continuity, backup management, disaster recovery and crisis management</li>
<li>Supply chain security, including relationships with direct suppliers</li>
<li>Security in acquisition, development and maintenance, including vulnerability handling and disclosure</li>
<li>Policies and procedures to assess the effectiveness of the measures</li>
<li>Basic cyber hygiene practices and cybersecurity training</li>
<li>Cryptography and, where appropriate, encryption</li>
<li>Human resources security, access control and asset management</li>
<li>Multi-factor authentication and secured voice, video and text communications where appropriate</li>
</ol>`,
    },
    {
      id: "governance",
      title: "Management accountability",
      html: `<p>Article 20 requires management bodies to approve the cybersecurity risk-management measures, oversee their implementation and follow training. Members of management can be held liable for breaches of these duties under national law. In practice, that means minutes of approval, regular reporting to the board and training records.</p>`,
    },
    {
      id: "reporting",
      title: "Incident reporting (Article 23)",
      html: `<p>Significant incidents must be reported to the national CSIRT or competent authority in stages:</p>
<ul>
<li><strong>Early warning</strong> within 24 hours of becoming aware, saying whether the incident may be malicious or have cross-border impact</li>
<li><strong>Incident notification</strong> within 72 hours, with an initial assessment of severity and impact</li>
<li><strong>Final report</strong> within one month of the notification</li>
</ul>
<p>Recipients of the service may also need to be told about significant incidents and threats that affect them.</p>`,
    },
  ],
  helps: {
    title: "Manage NIS2 with Open Compliance",
    intro: `<p>Open Compliance ships NIS2 as a framework pack: the Directive's obligations on entities and the Implementing Regulation's articles and Annex sections 1 to 13 with their sub-points.</p>`,
    points: [
      "Map the Article 21 measures to controls you already run for ISO 27001, and see what is still missing.",
      "Say when you became aware of an incident and see the 24-hour and 72-hour deadlines counted, and the final report one month after the notification.",
      "Track supplier security in the vendor register.",
      "Keep management approvals, reviews and training records next to the controls they cover.",
      "Collect evidence for MFA, encryption, backups and vulnerability handling from connected systems.",
    ],
  },
  questions: [
    ["Is NIS2 the same in every EU country?", "<p>No. NIS2 is a directive, so each member state transposes it into its own law. The core duties are the same, but registration, supervision details and some thresholds differ. Check your national law and authority.</p>"],
    ["Does ISO 27001 certification mean NIS2 compliance?", '<p>Not automatically, but it covers most of the Article 21 measures. You still need NIS2-specific reporting, registration and management accountability. See the <a href="/iso-27001">ISO 27001 guide</a>.</p>'],
  ],
  source: 'NIS2 text: <a href="https://eur-lex.europa.eu/eli/dir/2022/2555/oj">Directive (EU) 2022/2555 on EUR-Lex</a>. This guide is general information, not legal advice.',
  related: [
    ["/dora", "DORA", "Digital operational resilience for the financial sector."],
    ["/iso-27001", "ISO 27001", "The management system most NIS2 programs build on."],
    ["/nist-csf", "NIST CSF 2.0", "An outcome-based framework to measure progress."],
  ],
});
