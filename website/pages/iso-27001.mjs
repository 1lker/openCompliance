import { guide } from "../lib/article.mjs";
import { facts } from "../lib/facts.mjs";

export default guide({
  file: "iso-27001.mjs",
  path: "/iso-27001",
  title: "ISO 27001:2022 guide and open-source ISMS software | Open Compliance",
  socialTitle: "ISO 27001:2022 explained, with open-source ISMS software",
  description:
    "ISO/IEC 27001:2022 in plain words: clauses 4 to 10, the 93 Annex A controls, the Statement of Applicability, certification audits, and free self-hosted ISMS software.",
  eyebrow: "ISO 27001",
  h1: "ISO 27001:2022, explained plainly",
  lead: "ISO/IEC 27001 is the international standard for running an information security management system (ISMS). This guide covers what the 2022 edition asks for, how certification works, and how to keep your ISMS running between audits.",
  updated: "2026-12-25",
  facts: [
    ["Published by", "ISO and IEC"],
    ["Current edition", "ISO/IEC 27001:2022, with Amendment 1:2024 on climate change"],
    ["Structure", "Clauses 4 to 10 (requirements) and Annex A (93 controls in 4 themes)"],
    ["What you get", "A certificate from an accredited certification body"],
    ["Certificate cycle", "3 years, with yearly surveillance audits and recertification before it expires"],
    ["Transition", "Certificates to the 2013 edition expired on 31 October 2025"],
  ],
  sections: [
    {
      id: "what-is-iso-27001",
      title: "What is ISO 27001?",
      html: `<p>ISO/IEC 27001 sets out how to build, run and keep improving an information security management system. An ISMS is not a tool: it is the set of policies, risk decisions, controls and reviews that together keep information confidential, intact and available.</p>
<p>The standard is risk-based. You decide which risks matter to your organization, choose controls to treat them, and show that management reviews the result and improves it. Certification by an accredited body is recognized worldwide and is often required in European and Asian enterprise deals and public tenders.</p>`,
    },
    {
      id: "clauses",
      title: "Clauses 4 to 10: the management system",
      html: `<p>The mandatory requirements are in clauses 4 to 10. An auditor checks every one of them.</p>
<table><thead><tr><th>Clause</th><th>What it asks for</th></tr></thead><tbody>
<tr><td><strong>4</strong> Context</td><td>Internal and external issues, interested parties and their requirements, and the scope of the ISMS</td></tr>
<tr><td><strong>5</strong> Leadership</td><td>Top management commitment, the information security policy, roles and responsibilities</td></tr>
<tr><td><strong>6</strong> Planning</td><td>Risk assessment and treatment, the Statement of Applicability, security objectives, planned changes</td></tr>
<tr><td><strong>7</strong> Support</td><td>Resources, competence, awareness, communication and documented information</td></tr>
<tr><td><strong>8</strong> Operation</td><td>Running the risk treatment plan and controlling processes and outsourced services</td></tr>
<tr><td><strong>9</strong> Performance evaluation</td><td>Monitoring and measurement, internal audit and management review</td></tr>
<tr><td><strong>10</strong> Improvement</td><td>Continual improvement, nonconformities and corrective action</td></tr>
</tbody></table>`,
    },
    {
      id: "annex-a",
      title: "Annex A: 93 controls in 4 themes",
      html: `<p>The 2022 edition regrouped the controls from 14 domains into four themes and reduced them from 114 to 93:</p>
<ul>
<li><strong>Organizational controls</strong> (5.1 to 5.37): 37 controls, from policies and roles to supplier security, incident management and business continuity</li>
<li><strong>People controls</strong> (6.1 to 6.8): 8 controls, such as screening, awareness training and remote working</li>
<li><strong>Physical controls</strong> (7.1 to 7.14): 14 controls for offices, equipment and media</li>
<li><strong>Technological controls</strong> (8.1 to 8.34): 34 controls, such as access rights, logging, backups, secure development and network security</li>
</ul>
<p>Eleven controls were new in 2022, including threat intelligence (5.7), information security for cloud services (5.23), ICT readiness for business continuity (5.30), configuration management (8.9), information deletion (8.10), data masking (8.11), data leakage prevention (8.12), monitoring activities (8.16), web filtering (8.23) and secure coding (8.28).</p>`,
    },
    {
      id: "soa",
      title: "The Statement of Applicability",
      html: `<p>The Statement of Applicability (SoA) lists every Annex A control, says whether it applies to you, why it is included or excluded, and whether it is implemented. Auditors read it first. Keep it next to your controls so it never drifts from what you actually do.</p>`,
    },
    {
      id: "certification",
      title: "How ISO 27001 certification works",
      html: `<ol>
<li><strong>Stage 1 audit.</strong> The certification body reviews your ISMS documentation, scope, risk assessment and SoA, and checks you are ready for stage 2.</li>
<li><strong>Stage 2 audit.</strong> Auditors test that the ISMS and controls work in practice, interviewing people and sampling evidence.</li>
<li><strong>Certificate.</strong> Once any major nonconformities are closed, the certificate is issued for three years.</li>
<li><strong>Surveillance audits.</strong> Shorter audits at least once a year, the first within 12 months of the certification decision, check that the ISMS keeps running.</li>
<li><strong>Recertification.</strong> A full audit in year three, before the certificate expires, starts the next cycle.</li>
</ol>
<p class="callout">Before stage 2 you need at least one internal audit and one management review on record. Plan them early.</p>`,
    },
  ],
  helps: {
    title: "Run your ISMS with Open Compliance",
    intro: `<p>Open Compliance ships ISO/IEC 27001:2022 with the sub-clauses of clauses 4 to 10 and all 93 Annex A controls as requirements, so you can see at a glance what is covered and what is not.</p>`,
    points: [
      "Record your ISMS scope and a Statement of Applicability with the reason for every inclusion and exclusion.",
      `Keep a risk register with treatment decisions, starting from a ${facts.starterRisks}-risk starter library.`,
      "Map controls once and reuse them for SOC 2, NIST CSF, NIS2 and the other frameworks you need.",
      "Plan internal audits, record management reviews and track corrective actions to closure.",
      "Collect technological control evidence (access, logging, backups, secure development) from your connected systems.",
      "Share a scoped view with your certification body's auditors for stage 1, stage 2 and surveillance audits.",
    ],
    image: ["frameworks", "Frameworks in Open Compliance with readiness for each active framework"],
  },
  questions: [
    ["How long does ISO 27001 certification take?", "<p>For a small, cloud-based company that starts from scratch, three to nine months is common: time to build the ISMS, operate it long enough to run an internal audit and management review, then the stage 1 and stage 2 audits.</p>"],
    ["Do I have to implement all 93 Annex A controls?", "<p>No. You decide which controls apply based on your risk assessment and justify every exclusion in the Statement of Applicability.</p>"],
    ["What changed between ISO 27001:2013 and 2022?", "<p>The clauses changed little. Annex A was restructured from 114 controls in 14 domains to 93 controls in 4 themes, with 11 new controls. Amendment 1:2024 added climate change as an issue to consider in clauses 4.1 and 4.2.</p>"],
    ["Is ISO 27001 the same as SOC 2?", '<p>No, but they overlap a lot. ISO 27001 certifies a management system; SOC 2 is an auditor\'s report on controls. See the <a href="/soc-2">SOC 2 guide</a>.</p>'],
  ],
  source: 'ISO/IEC 27001 is copyrighted by ISO and IEC. This guide summarises it in our own words and Open Compliance\'s pack carries identifiers, short headings and summaries written for this project, never the text of the standard. Buy the standard from <a href="https://www.iso.org/standard/27001">ISO</a> or your national standards body for the full text.',
  related: [
    ["/soc-2", "SOC 2", "The AICPA report most US customers ask for."],
    ["/nis2", "NIS2", "EU cybersecurity duties for essential and important entities."],
    ["/nist-csf", "NIST CSF 2.0", "A widely used outcome-based cybersecurity framework."],
  ],
});
