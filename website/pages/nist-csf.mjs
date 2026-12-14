import { guide } from "../lib/article.mjs";

export default guide({
  file: "nist-csf.mjs",
  path: "/nist-csf",
  title: "NIST CSF 2.0 guide: the six functions explained | Open Compliance",
  socialTitle: "NIST Cybersecurity Framework 2.0, explained",
  description:
    "NIST CSF 2.0 in plain words: Govern, Identify, Protect, Detect, Respond and Recover, profiles and tiers, and free open-source software to track your outcomes.",
  eyebrow: "NIST CSF 2.0",
  h1: "NIST Cybersecurity Framework 2.0",
  lead: "The NIST CSF is the most widely used way to describe and improve a cybersecurity program. Version 2.0 added governance and made the framework fit organizations of every size and sector.",
  updated: "2026-12-14",
  facts: [
    ["Published by", "US National Institute of Standards and Technology (NIST CSWP 29)"],
    ["Released", "26 February 2024"],
    ["Structure", "6 Functions, 22 Categories, 106 Subcategories"],
    ["Who it is for", "Any organization, in any sector or country"],
    ["Mandatory?", "Voluntary, though often required by customers, insurers and some regulators"],
  ],
  sections: [
    {
      id: "functions",
      title: "The six functions",
      html: `<ul>
<li><strong>Govern (GV)</strong>: the organization's cybersecurity strategy, expectations, policy, roles and supply chain risk management. New in 2.0.</li>
<li><strong>Identify (ID)</strong>: understand assets, risks and improvement opportunities.</li>
<li><strong>Protect (PR)</strong>: safeguards such as identity and access management, awareness, data security and platform security.</li>
<li><strong>Detect (DE)</strong>: find and analyse possible attacks and compromises.</li>
<li><strong>Respond (RS)</strong>: act on detected incidents.</li>
<li><strong>Recover (RC)</strong>: restore assets and operations affected by an incident.</li>
</ul>`,
    },
    {
      id: "profiles-and-tiers",
      title: "Profiles and tiers",
      html: `<p>A <strong>current profile</strong> describes the outcomes you achieve today, and a <strong>target profile</strong> the ones you aim for. The gap between them is your plan. <strong>Tiers</strong> (Partial, Risk Informed, Repeatable, Adaptive) describe how rigorous your risk governance and management practices are. NIST publishes quick-start guides, implementation examples and informative references that map the subcategories to other standards such as ISO 27001 and SP 800-53.</p>`,
    },
  ],
  helps: {
    title: "Track NIST CSF 2.0 with Open Compliance",
    intro: `<p>Open Compliance ships NIST CSF 2.0 with all 6 functions, 22 categories and 106 subcategories, including NIST's own outcome statements.</p>`,
    points: [
      "Map each subcategory to the controls that achieve it and see which outcomes have no control yet.",
      "Reuse the same controls for ISO 27001, SOC 2, NIS2 and SP 800-53.",
      "Back Protect and Detect outcomes with evidence collected from your cloud, identity and endpoint tools.",
      "Use the risk register and vendor register for the Govern function's risk and supply chain outcomes.",
    ],
  },
  source: 'Source: <a href="https://www.nist.gov/cyberframework">NIST Cybersecurity Framework</a>. Republished courtesy of the National Institute of Standards and Technology.',
  related: [
    ["/iso-27001", "ISO 27001", "A certifiable management system that maps closely to CSF."],
    ["/ai-compliance", "AI compliance", "NIST AI RMF and the EU AI Act."],
    ["/hipaa", "HIPAA", "US health data security safeguards."],
  ],
});
