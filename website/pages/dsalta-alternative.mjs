import { alternative } from "../lib/alternative.mjs";

export default alternative({
  file: "dsalta-alternative.mjs",
  slug: "dsalta-alternative",
  vendor: "DSALTA",
  checked: "2026-12-14",
  title: "Open-source DSALTA alternative: free, self-hosted | Open Compliance",
  description:
    "Looking for a DSALTA alternative? Open Compliance is free, open-source and self-hosted compliance automation for SOC 2, ISO 27001, GDPR, HIPAA and the EU AI Act.",
  vendorFacts: {
    price: "Not published. Buyers contact DSALTA for a quote.",
    frameworks: "Depends on the plan you buy",
    source: "DSALTA does not list plan prices publicly; review sites note buyers must contact the vendor.",
  },
  strengths: [
    "You want a fully managed service and have no one to run a server.",
    "You want built-in AI features hosted by the vendor.",
    "You want a vendor support team and a contract with service levels.",
  ],
  questions: [
    ["Is Open Compliance a free DSALTA alternative?", "<p>Yes. It is open source under Apache 2.0, with no paid edition and no per-seat pricing.</p>"],
    ["Does Open Compliance work with AI assistants?", "<p>Yes, without sending your data to a vendor. It ships a read-only MCP server, so an AI assistant you choose can answer questions about your controls, evidence and risks.</p>"],
    ["Does it include a risk library?", "<p>Yes. A starter library of 58 common risks is included, each kept as a draft until you assess it for your company.</p>"],
  ],
});
