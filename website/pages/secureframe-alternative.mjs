import { alternative } from "../lib/alternative.mjs";

export default alternative({
  file: "secureframe-alternative.mjs",
  slug: "secureframe-alternative",
  vendor: "Secureframe",
  checked: "2026-12-25",
  title: "Open-source Secureframe alternative: free, self-hosted | Open Compliance",
  description:
    "Looking for a Secureframe alternative? Open Compliance is free, open-source and self-hosted compliance automation for SOC 2, ISO 27001, GDPR, HIPAA and more.",
  vendorFacts: {
    price: "Fundamentals starts at $7,500 a year; other packages are quoted.",
    frameworks: "One each on Fundamentals and Complete",
    source: "From Secureframe's pricing page: Fundamentals \"starting at $7,500/year\", Complete and Defense by quote.",
  },
  strengths: [
    "You want a fully managed service and have no one to run a server.",
    "You want compliance experts from the vendor to guide your program.",
    "You want a vendor support team and a contract with service levels.",
  ],
  questions: [
    ["Is Open Compliance a free Secureframe alternative?", "<p>Yes. It is open source under Apache 2.0, with no paid edition, no per-seat pricing and every framework included.</p>"],
    ["Who runs Open Compliance?", "<p>You do, on your own server or cloud account. One-step installs for Google Cloud, AWS and Oracle Cloud set up HTTPS and nightly backups, and upgrades are a single command.</p>"],
    ["Is there a Trust Center like Secureframe's?", "<p>Yes. Open Compliance includes a public Trust Center page for your customers, which you can serve on your own domain.</p>"],
  ],
});
