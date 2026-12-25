import { guide } from "../lib/article.mjs";
import { facts } from "../lib/facts.mjs";

export default guide({
  file: "hipaa.mjs",
  path: "/hipaa",
  title: "HIPAA Security Rule guide and open-source HIPAA software | Open Compliance",
  socialTitle: "HIPAA Security Rule compliance, explained",
  description:
    "The HIPAA Security Rule in plain words: administrative, physical and technical safeguards, required vs addressable specifications, risk analysis and self-hosted software.",
  eyebrow: "HIPAA",
  h1: "HIPAA Security Rule compliance",
  lead: "If you build software that creates, receives, stores or sends electronic protected health information for US healthcare organizations, the HIPAA Security Rule applies to you. Here is what it requires.",
  updated: "2026-12-25",
  facts: [
    ["Rule", "45 CFR Part 164, Subpart C (§§ 164.302 to 164.318)"],
    ["Enforced by", "HHS Office for Civil Rights (OCR)"],
    ["Who it applies to", "Covered entities (health plans, clearinghouses, most providers) and their business associates"],
    ["Protects", "Electronic protected health information (ePHI)"],
    ["Certification", "None official; compliance is shown through your risk analysis, policies and evidence"],
    ["Documentation", "Kept for 6 years from creation or last effective date"],
  ],
  sections: [
    {
      id: "who",
      title: "Who must comply",
      html: `<p>Covered entities must comply directly. So must <strong>business associates</strong>: vendors that handle ePHI on a covered entity's behalf, such as a SaaS platform, cloud host or billing service. A business associate agreement (BAA) sets out each side's duties, and business associates need BAAs with their own subcontractors that touch ePHI.</p>`,
    },
    {
      id: "safeguards",
      title: "The three kinds of safeguards",
      html: `<table><thead><tr><th>Safeguard</th><th>Section</th><th>Examples</th></tr></thead><tbody>
<tr><td><strong>Administrative</strong></td><td>§ 164.308</td><td>Risk analysis and risk management, a security official, workforce training and sanctions, access management, incident procedures, contingency planning, evaluations, BAAs</td></tr>
<tr><td><strong>Physical</strong></td><td>§ 164.310</td><td>Facility access, workstation use and security, device and media controls</td></tr>
<tr><td><strong>Technical</strong></td><td>§ 164.312</td><td>Unique user IDs, emergency access, automatic logoff, encryption, audit controls, integrity, authentication, transmission security</td></tr>
</tbody></table>
<p>Two more sections cover organizational requirements such as BAAs (§ 164.314) and policies, procedures and documentation (§ 164.316).</p>`,
    },
    {
      id: "required-vs-addressable",
      title: "Required vs addressable specifications",
      html: `<p>Each standard has implementation specifications marked <strong>required</strong> or <strong>addressable</strong>. Addressable does not mean optional: you must assess whether it is reasonable and appropriate for you, implement it if so, and if not, document why and implement an equivalent alternative where reasonable. Encryption of ePHI at rest is addressable, but in practice auditors and OCR expect a very good reason not to do it.</p>`,
    },
    {
      id: "risk-analysis",
      title: "Start with the risk analysis",
      html: `<p>The risk analysis (§ 164.308(a)(1)(ii)(A)) is the most cited gap in OCR enforcement. It should identify where ePHI lives and moves, the threats and vulnerabilities to it, current controls, likelihood and impact, and the resulting risk levels. Risk management then documents what you do about each risk. Repeat it regularly and whenever your systems change.</p>
<p class="callout">HHS proposed an update to the Security Rule in January 2025 that would make more specifications required. Check its status on hhs.gov before planning; Open Compliance's pack follows the rule as currently codified.</p>`,
    },
  ],
  helps: {
    title: "Manage the Security Rule with Open Compliance",
    intro: `<p>Open Compliance ships the HIPAA Security Rule as a framework pack: the general rules, standards and all required and addressable implementation specifications, with the official regulatory text in each requirement.</p>`,
    points: [
      "See each implementation specification with whether it is required or addressable, and record your decision for addressable ones.",
      "Answer each safeguard and rate each threat in a HIPAA risk assessment, then send the risks to the risk register for treatment.",
      "Track business associates as vendors, with their BAAs and security reviews.",
      "Collect technical safeguard evidence, such as MFA, encryption and logging, from your cloud and identity providers.",
      "Keep policies, training records and incidents with a full activity log, under retention periods you set.",
      "Self-host it so ePHI-adjacent records stay inside your own environment.",
    ],
  },
  questions: [
    ["Is there a HIPAA certification?", "<p>No. HHS does not certify or endorse HIPAA compliance programs. Some companies get a third-party assessment or a SOC 2 report that maps to HIPAA to show customers their controls.</p>"],
    ["Does the Security Rule cover paper records?", "<p>No. The Security Rule covers electronic PHI. The Privacy Rule covers PHI in every form.</p>"],
  ],
  source: 'Regulatory text: <a href="https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C">45 CFR Part 164, Subpart C on eCFR</a>. This guide is general information, not legal advice.',
  related: [
    ["/soc-2", "SOC 2", "Often paired with HIPAA for health tech vendors."],
    ["/nist-csf", "NIST CSF 2.0", "HHS maps the Security Rule to NIST guidance."],
    ["/frameworks", "All frameworks", `${facts.frameworks} framework packs ready to activate.`],
  ],
});
