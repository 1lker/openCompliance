import { alternative } from "../lib/alternative.mjs";
import { facts } from "../lib/facts.mjs";

export default alternative({
  file: "drata-alternative.mjs",
  slug: "drata-alternative",
  vendor: "Drata",
  importer: true,
  checked: "2026-12-25",
  title: "Open-source Drata alternative: free, self-hosted | Open Compliance",
  description:
    `Looking for a Drata alternative? Open Compliance is free, open-source and self-hosted compliance automation with ${facts.frameworks} frameworks, ${facts.connectors} connectors and no per-seat pricing.`,
  vendorFacts: {
    price: "Not published. Plans are sold through Drata's sales team.",
    frameworks: "Its Foundation plan lists one pre-mapped framework; more on higher plans",
    seats: "Its Foundation plan lists up to 50 employees",
    source: "Drata's pricing page lists Foundation, Advanced and Enterprise plans without prices.",
  },
  strengths: [
    "You want a fully managed service and have no one to run a server.",
    "You need a very large catalogue of ready-made integrations or a vendor-run auditor network.",
    "You want a vendor support team and a contract with service levels.",
  ],
  questions: [
    ["Is Open Compliance a free Drata alternative?", "<p>Yes. It is open source under Apache 2.0, with every framework and feature included and no limit on employees or seats.</p>"],
    ["How many frameworks does Open Compliance include?", `<p>${facts.frameworks} framework packs, including SOC 2, ISO 27001, GDPR, HIPAA, NIS2, DORA, the EU AI Act, NIST CSF 2.0 and KVKK. You can activate as many as apply to you and import your own.</p>`],
    ["Can I move my program from Drata?", "<p>Yes. Open Compliance imports a read-only snapshot taken through Drata's API: controls, evidence files, policies written in Drata and framework mappings. Drata's test results are kept as history and never become passing checks. Take the snapshot before your subscription ends.</p>"],
  ],
});
