import { guide } from "../lib/article.mjs";

export default guide({
  file: "cmmc.mjs",
  path: "/cmmc",
  title: "CMMC 2.0 levels, assessment routes and evidence | Open Compliance",
  socialTitle: "CMMC 2.0 levels, assessment routes and evidence",
  description:
    "Find the CMMC level in a defense contract, distinguish FCI from CUI and prepare evidence for a self-assessment or an independent review.",
  eyebrow: "CMMC 2.0",
  h1: "Which CMMC level does your contract require?",
  lead: "",
  updated: "2026-12-29",
  facts: [
    ["Program", "Cybersecurity Maturity Model Certification (CMMC)"],
    ["Who it covers", "US defense contractors and subcontractors handling protected contract information"],
    ["First document", "The solicitation or subcontract clause specifying the required CMMC status"],
  ],
  sections: [
    {
      id: "scope",
      title: "Follow the contract data",
      html: `<p>Start with a file your team receives for the work. A nonpublic delivery schedule could be Federal Contract Information (FCI). A technical drawing may be Controlled Unclassified Information (CUI) if federal rules require safeguards. A confidential label alone does not settle the question. Confirm the category with the contracting party.</p>
<p>Trace where the file travels, including email, shared drives and subcontractors. Identify which systems store, process or transmit it and which systems protect them.</p>`,
    },
    {
      id: "levels",
      title: "The three assessment levels",
      html: `<p>The <a href="https://dodcio.defense.gov/CMMC/About/">official rollout notice</a> says the rollout is paused in Phase 1, which began on 10 November 2025 and asks for self-assessments at Levels 1 and 2. Phase 2, planned for 10 November 2026, was suspended in July 2026. Check the solicitation before booking an assessment. The full model in 32 CFR Part 170 defines these routes.</p>
<table><thead><tr><th>Level</th><th>Requirements and assessor</th></tr></thead><tbody>
<tr><td>1</td><td>Protect FCI with 15 safeguards in FAR 52.204-21, including access restrictions. Assess your own systems annually.</td></tr>
<tr><td>2</td><td>Protect CUI with 110 requirements from NIST SP 800-171 Revision 2, including audit logging. Every three years, assess internally or use an authorized third-party assessment organization (C3PAO), as specified.</td></tr>
<tr><td>3</td><td>For higher-risk CUI, add 24 enhanced requirements from NIST SP 800-172. After final Level 2 certification for the same scope, government assessors at DCMA DIBCAC assess every three years.</td></tr>
</tbody></table>`,
    },
    {
      id: "prepare",
      title: "Rehearse a Level 2 assessment",
      html: `<ol>
<li>Compare your network diagram and asset inventory with the boundary and external connections in the system security plan.</li>
<li>Pick a recent access change. Match the approval to the account permissions and a dated log entry. Ask the administrator to demonstrate how access is removed.</li>
<li>Record any discrepancies, assign fixes and repeat the demonstration. Keep the evidence with the requirement it supports.</li>
</ol>`,
    },
  ],
  helps: {
    title: "Prepare with Open Compliance",
    intro: `<p>The CMMC 2.0 pack contains 149 requirements across all three levels. Choose the level in your contract, and only its requirements count.</p>`,
    points: [
      "Map access controls to the relevant CMMC requirements.",
      "Record the control owner and track fixes for missing evidence.",
    ],
  },
  questions: [
    ["Can a subcontractor need CMMC?", "<p>Yes. Check the terms passed down by the prime contractor and the information your systems will handle.</p>"],
    ["Does Level 2 always require a C3PAO?", "<p>No. A Level 2 self-assessment is a separate route. Look for the required assessment type in the solicitation.</p>"],
    ["Do I need to affirm CMMC status every year?", "<p>Yes. An affirming official submits an affirmation in the Supplier Performance Risk System (SPRS) after assessment and annually, even on a three-year cycle.</p>"],
  ],
  source: 'See the <a href="https://dodcio.defense.gov/CMMC/">CMMC program</a>, <a href="https://www.ecfr.gov/current/title-32/part-170">32 CFR Part 170</a> and the <a href="https://dodcio.defense.gov/Portals/0/Documents/CMMC/AssessmentGuideL2v2.pdf">Level 2 assessment guide</a>. This guide is general information, not legal advice.',
  related: [
    ["/nist-csf", "NIST CSF 2.0", "Compare current and target security outcomes."],
    ["/iso-27001", "ISO 27001", "Organize security controls and reviews."],
  ],
});
