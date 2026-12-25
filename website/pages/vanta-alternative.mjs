import { alternative } from "../lib/alternative.mjs";
import { facts } from "../lib/facts.mjs";

export default alternative({
  file: "vanta-alternative.mjs",
  slug: "vanta-alternative",
  vendor: "Vanta",
  checked: "2026-12-25",
  title: "Open-source Vanta alternative: free, self-hosted | Open Compliance",
  description:
    "Looking for a Vanta alternative? Open Compliance is free, open-source and self-hosted compliance automation for SOC 2, ISO 27001, GDPR, HIPAA and the EU AI Act.",
  vendorFacts: {
    price: "Not published. Vanta quotes each plan through its sales team.",
    frameworks: "One on Essentials; above that it depends on the plan",
    source: "Vanta's pricing page lists Essentials, Plus, Professional and Enterprise plans without prices and offers personalised pricing.",
  },
  strengths: [
    "You want a fully managed service and have no one to run a server.",
    "You need a very large catalogue of ready-made integrations, or a vendor-run auditor network.",
    "You want a vendor support team and a contract with service levels.",
  ],
  questions: [
    ["Is Open Compliance a free Vanta alternative?", "<p>Yes. Open Compliance is open source under the Apache 2.0 licence, with no paid edition and no per-seat pricing. You pay only for the server you run it on.</p>"],
    ["Can I get SOC 2 with Open Compliance instead of Vanta?", "<p>Open Compliance helps you prepare for the audit the same way: controls, automated evidence, policies, risks and auditor access. The SOC 2 report itself always comes from a licensed CPA firm, whichever tool you use.</p>"],
    ["Does Open Compliance connect to the same tools?", `<p>It has ${facts.connectors} read-only connectors, including AWS, Azure, Google Cloud, GitHub, Okta, Entra ID, Google Workspace, Jamf, Intune, CrowdStrike and Snyk. Check the connector list for the systems you use before you switch.</p>`],
  ],
});
