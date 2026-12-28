import { guide } from "../lib/article.mjs";
import { facts } from "../lib/facts.mjs";

export default guide({
  file: "ai-compliance.mjs",
  path: "/ai-compliance",
  title: "AI compliance: EU AI Act and NIST AI RMF, open source | Open Compliance",
  socialTitle: "AI compliance: the EU AI Act and NIST AI RMF, explained",
  description:
    "AI compliance in plain words: EU AI Act risk classes, roles and application dates, the NIST AI RMF functions, ISO/IEC 42001, and free open-source software to manage them.",
  eyebrow: "AI compliance",
  h1: "AI compliance: the EU AI Act and NIST AI RMF",
  lead: "If you build or use AI systems, AI compliance is quickly becoming part of every security review. Here is how the EU AI Act classifies systems, when each duty applies, and how the NIST AI RMF and ISO/IEC 42001 fit in.",
  updated: "2026-12-25",
  facts: [
    ["EU AI Act", "Regulation (EU) 2024/1689, amended by Regulation (EU) 2026/1744"],
    ["Approach", "Duties depend on the risk class and on your role (provider, deployer, importer, distributor)"],
    ["Already in force", "Prohibited practices and AI literacy (since 2 February 2025), general-purpose AI model duties (since 2 August 2025), transparency duties (since 2 August 2026)"],
    ["High-risk systems", "From 2 December 2027 (Annex III use cases) and 2 August 2028 (products under Annex I)"],
    ["Maximum fine", "€35 million or 7% of worldwide annual turnover for prohibited practices"],
    ["Voluntary frameworks", "NIST AI RMF 1.0 (US) and ISO/IEC 42001:2023 (certifiable)"],
  ],
  sections: [
    {
      id: "risk-classes",
      title: "The EU AI Act's four risk classes",
      html: `<table><thead><tr><th>Class</th><th>What it means</th><th>Examples</th></tr></thead><tbody>
<tr><td><strong>Prohibited</strong></td><td>Banned outright (Article 5)</td><td>Social scoring, manipulative techniques that cause harm, untargeted scraping of facial images, emotion recognition at work or school with narrow exceptions</td></tr>
<tr><td><strong>High-risk</strong></td><td>Allowed with strict duties: risk management, data governance, technical documentation, logging, human oversight, accuracy and robustness, conformity assessment and registration</td><td>AI in hiring, credit scoring, education, critical infrastructure, and safety components of regulated products</td></tr>
<tr><td><strong>Transparency</strong></td><td>People must be told they are dealing with AI, and synthetic content must be marked (Article 50)</td><td>Chatbots, generated images, audio and video, deep fakes</td></tr>
<tr><td><strong>Minimal</strong></td><td>No new duties beyond AI literacy</td><td>Spam filters, recommendation features, most internal tools</td></tr>
</tbody></table>
<p>General-purpose AI models, such as large language models, have their own duties under Chapter V: technical documentation, information for downstream providers, a copyright policy and a training content summary, plus extra duties for models with systemic risk.</p>`,
    },
    {
      id: "roles",
      title: "Provider or deployer?",
      html: `<p>Most duties fall on the <strong>provider</strong>: whoever develops an AI system or has it developed and places it on the market under their own name. A <strong>deployer</strong> is an organization that uses an AI system in its work. Deployers of high-risk systems must use them according to the instructions, assign human oversight, monitor them, keep logs and, in some cases, carry out a fundamental rights impact assessment.</p>
<p>A SaaS company that adds an AI feature built on a third-party model is usually a provider of that feature and a deployer of any AI tools it uses internally.</p>`,
    },
    {
      id: "timeline",
      title: "When each duty applies",
      html: `<ul>
<li><strong>2 February 2025</strong>: prohibited practices and the AI literacy duty (Article 4).</li>
<li><strong>2 August 2025</strong>: general-purpose AI model duties, governance and penalties.</li>
<li><strong>2 August 2026</strong>: transparency duties under Article 50.</li>
<li><strong>2 December 2026</strong>: two new prohibitions added by the 2026 amendment, on non-consensual sexually explicit deep fakes and child sexual abuse material; generative systems already on the market must mark their output.</li>
<li><strong>2 December 2027</strong>: duties for high-risk systems in the Annex III use cases.</li>
<li><strong>2 August 2028</strong>: duties for high-risk systems that are products or safety components under Annex I.</li>
</ul>
<p class="callout">Regulation (EU) 2026/1744 moved the high-risk dates back: Annex III use cases from 2 August 2026, and products under Annex I from 2 August 2027. Each requirement in Open Compliance's EU AI Act pack carries the date it applies from, so you can see what is due now and what comes later.</p>`,
    },
    {
      id: "nist-ai-rmf",
      title: "NIST AI Risk Management Framework",
      html: `<p>The NIST AI RMF (AI 100-1, January 2023) is a voluntary framework for managing AI risks across the lifecycle. It has four functions:</p>
<ul>
<li><strong>Govern</strong>: policies, accountability, culture and processes for AI risk</li>
<li><strong>Map</strong>: understand the context, intended use and potential impacts of each system</li>
<li><strong>Measure</strong>: assess, test and track risks such as bias, robustness and privacy</li>
<li><strong>Manage</strong>: prioritize and act on risks, and respond to incidents</li>
</ul>
<p>Together they hold 19 categories and 72 subcategories. NIST also published a Generative AI Profile (NIST AI 600-1) that applies the framework to generative systems. US customers increasingly ask about it in security questionnaires.</p>`,
    },
    {
      id: "iso-42001",
      title: "ISO/IEC 42001",
      html: `<p>ISO/IEC 42001:2023 is the first certifiable management system standard for AI. It follows the same clause structure as ISO 27001, so an organization with an ISMS can extend it into an AI management system. Open Compliance ships an ISO/IEC 42001 pack with identifiers and short summaries in our own words, so you can reuse your ISO 27001 controls. The standard's text is copyrighted; buy it from ISO or your national standards body.</p>`,
    },
  ],
  helps: {
    title: "Manage AI compliance with Open Compliance",
    intro: `<p>Open Compliance ships the EU AI Act (as amended in 2026) and the NIST AI RMF as framework packs, alongside your security and privacy frameworks, so AI risk is part of the same program instead of a separate spreadsheet.</p>`,
    points: [
      "See every EU AI Act requirement with the role it applies to, its risk class and the date it applies from.",
      "List the AI systems you build or use, each with an owner.",
      "Map NIST AI RMF outcomes to the controls you already run for ISO 27001 or SOC 2.",
      "Record AI risks such as bias, data leakage and misuse in the risk register with owners and treatment.",
      "Review AI vendors and model providers in the vendor register.",
      "Publish an acceptable use policy that covers AI tools and track who has acknowledged it.",
      "Connect AI assistants to your program through its MCP server. An assistant reads what its member may see, and changes records only on a connection that member allowed to make changes.",
    ],
  },
  questions: [
    ["Does the EU AI Act apply to companies outside the EU?", "<p>Yes, when they place AI systems on the EU market or when the output of their system is used in the EU.</p>"],
    ["Do I need to do anything if my AI features are minimal risk?", "<p>Make sure staff who build and use AI have enough AI literacy (Article 4), meet the transparency duties if your system talks to people or generates content, and keep an inventory so you notice if a new use case becomes high-risk.</p>"],
    ["Is NIST AI RMF mandatory?", "<p>No. It is voluntary, but it is widely used as a reference by US customers, government buyers and auditors.</p>"],
  ],
  source: 'EU AI Act: <a href="https://eur-lex.europa.eu/eli/reg/2024/1689/oj">Regulation (EU) 2024/1689 on EUR-Lex</a>. NIST AI RMF: <a href="https://www.nist.gov/itl/ai-risk-management-framework">nist.gov</a>. This guide is general information, not legal advice.',
  related: [
    ["/gdpr", "GDPR", "Personal data in training and inference."],
    ["/iso-27001", "ISO 27001", "The management system ISO/IEC 42001 builds on."],
    ["/frameworks", "All frameworks", `${facts.frameworks} framework packs ready to activate.`],
  ],
});
