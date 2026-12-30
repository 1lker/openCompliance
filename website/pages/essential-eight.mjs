import { guide } from "../lib/article.mjs";

export default guide({
  file: "essential-eight.mjs",
  path: "/essential-eight",
  title: "Essential Eight maturity levels and assessment guide | Open Compliance",
  socialTitle: "Essential Eight maturity levels and assessment guide",
  description:
    "Choose a target maturity level for Australia’s Essential Eight, check all eight strategies and gather evidence that shows how your systems behave.",
  eyebrow: "Essential Eight",
  h1: "How to assess the Essential Eight",
  lead: "",
  updated: "2026-12-29",
  facts: [
    ["Publisher", "Australian Signals Directorate (ASD)"],
    ["Scope", "Internet-connected IT networks"],
    ["Maturity", "Four levels from Zero to Three"],
    ["Assessment", "Internal review or an independent assessment, depending on your obligations"],
  ],
  sections: [
    {
      id: "target",
      title: "Choose a target maturity level",
      html: `<p>ASD recommends eight strategies to help organisations prevent common attacks and recover if one succeeds. Check your government, regulatory or contract obligations for a required level. Otherwise, choose a target based on the threats you face and the impact of losing access to your systems or data.</p>
<p>Level Zero indicates gaps in the baseline. Level One addresses widely used attack methods. Levels Two and Three address increasingly capable and targeted attackers. Aim for the same level across all eight strategies before moving up.</p>`,
    },
    {
      id: "strategies",
      title: "Eight strategies and evidence",
      html: `<p>Use the requirements for your target level to decide what to test. These examples give an assessor a starting point.</p>
<table><thead><tr><th>Strategy</th><th>Evidence to examine</th></tr></thead><tbody>
<tr><td>Application control</td><td>A log showing that an unapproved program was blocked.</td></tr>
<tr><td>Patch applications</td><td>Installed browser versions compared with release dates.</td></tr>
<tr><td>Restrict Microsoft Office macros</td><td>A demonstration that a macro from the internet cannot run.</td></tr>
<tr><td>Harden user applications</td><td>Browser settings on a workstation showing the restrictions in effect.</td></tr>
<tr><td>Restrict administrative privileges</td><td>A list of privileged accounts matched to current approvals.</td></tr>
<tr><td>Patch operating systems</td><td>A scan showing which servers still lack fixes.</td></tr>
<tr><td>Use multi-factor authentication</td><td>Sign-in records showing when a second factor was required.</td></tr>
<tr><td>Make regular backups</td><td>A restore exercise showing which files and settings were recovered.</td></tr>
</tbody></table>`,
    },
    {
      id: "prepare",
      title: "Plan the assessment",
      html: `<ol>
<li>Define the systems, users and services under review. Choose samples that cover different device types and user roles.</li>
<li>Compare policy with behaviour. For example, trace a backup job to a specific recovery point and ask the team to restore a file from it.</li>
<li>Record results for each strategy. Document exceptions and test any alternative protections. Give each gap an owner and a date for retesting.</li>
</ol>`,
    },
  ],
  helps: {
    title: "Prepare with Open Compliance",
    intro: `<p>The Essential Eight pack groups 126 requirements across maturity levels One to Three. Choose the level you work towards, and only its requirements count.</p>`,
    points: [
      "Map each strategy’s requirements to the controls your team operates.",
      "Keep restore records with the backup control and assign follow-up tasks for failed recovery tests.",
    ],
  },
  questions: [
    ["How do I calculate overall maturity?", "<p>Use the lowest level achieved across the eight strategies. If seven reach Two and backups reach One, overall maturity is One.</p>"],
    ["Does ASD issue an Essential Eight certificate?", "<p>ASD publishes the model and assessment guidance. Check with the organisation requesting assurance about who must assess you and what report it accepts.</p>"],
    ["Can we use a compensating control?", "<p>Yes, if you demonstrate equivalent protection. Document the risk and show the assessor how the alternative works. Accepting the risk alone does not provide that protection.</p>"],
  ],
  source: 'See ASD’s <a href="https://www.cyber.gov.au/resources-business-and-government/essential-cybersecurity/essential-eight">Essential Eight overview</a>, <a href="https://www.cyber.gov.au/publication/essential-eight-maturity-model">maturity model</a>, <a href="https://www.cyber.gov.au/publication/essential-eight-maturity-model-faq">FAQ</a> and <a href="https://www.cyber.gov.au/publication/essential-eight-assessment-process-guide">assessment process guide</a>. This guide is general information, not legal advice.',
  related: [
    ["/cyber-essentials", "Cyber Essentials", "Review the five controls in the UK scheme."],
    ["/nist-csf", "NIST CSF 2.0", "Compare current and target security outcomes."],
  ],
});
