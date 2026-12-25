// The framework packs Open Compliance ships (apps/api/framework-packs), as the website lists them.
// `page` names the website page that explains the framework, when there is one.
// `requirements` counts the mappable requirements in the pack (sections excluded).
// `since` names the release that first ships a pack merged after the last release; the site lists
// it only once that release is out, so it never offers a pack the install commands do not install.
// A pack that changes on main between releases keeps the count of the last release until the next one.
import { released, releasedAfter } from "./release.mjs";

const all = [
  { name: "SOC 2", detail: "All five Trust Services Categories, 2017 criteria", region: "Global", requirements: 61, page: "/soc-2" },
  { name: "ISO/IEC 27001", detail: "2022 edition, clauses 4 to 10 and all 93 Annex A controls", region: "Global", requirements: releasedAfter("0.3.1") ? 118 : 100, page: "/iso-27001" },
  { name: "GDPR", detail: "Regulation (EU) 2016/679", region: "EU", requirements: 43, page: "/gdpr" },
  { name: "HIPAA Security Rule", detail: "45 CFR Part 164, Subpart C", region: "US", requirements: 74, page: "/hipaa" },
  { name: "EU AI Act", detail: "Regulation (EU) 2024/1689 as amended in 2026", region: "EU", requirements: 178, page: "/ai-compliance" },
  { name: "NIST AI RMF", detail: "AI 100-1, version 1.0", region: "US", requirements: 72, page: "/ai-compliance" },
  { name: "NIS2", detail: "Directive (EU) 2022/2555 and Implementing Regulation 2024/2690", region: "EU", requirements: 258, page: "/nis2" },
  { name: "DORA", detail: "Regulation (EU) 2022/2554 and its technical standards", region: "EU", requirements: 174, page: "/dora" },
  { name: "NIST CSF 2.0", detail: "6 Functions, 22 Categories, 106 Subcategories", region: "US", requirements: 106, page: "/nist-csf" },
  { name: "KVKK", detail: "Law No. 6698 and its binding regulations", region: "Türkiye", requirements: releasedAfter("0.3.1") ? 65 : 61, page: "/kvkk" },
  { name: "NIST SP 800-53 Rev. 5", detail: "Release 5.2.0 with SP 800-53B baselines", region: "US", requirements: 1014 },
  { name: "NIST SP 800-171 Rev. 3", detail: "Protecting controlled unclassified information", region: "US", requirements: 97 },
  { name: "CMMC 2.0", detail: "Levels 1, 2 and 3", region: "US", requirements: 149, page: "/cmmc" },
  { name: "FedRAMP", detail: "20x Key Security Indicators and 2026 Consolidated Rules", region: "US", requirements: 289 },
  { name: "Cyber Resilience Act", detail: "Regulation (EU) 2024/2847", region: "EU", requirements: 116, page: "/cyber-resilience-act" },
  { name: "UK GDPR", detail: "As amended to 30 September 2026", region: "UK", requirements: 60 },
  { name: "Cyber Essentials", detail: "v3.3 with Cyber Essentials Plus tests", region: "UK", requirements: 40, page: "/cyber-essentials" },
  { name: "CCPA and CPRA", detail: "Statute and CPPA regulations in force from 2026", region: "US", requirements: 67 },
  { name: "NYDFS Part 500", detail: "23 NYCRR 500 with the Second Amendment", region: "US", requirements: 75 },
  { name: "FTC Safeguards Rule", detail: "16 CFR Part 314 with breach notification", region: "US", requirements: 43 },
  { name: "Essential Eight", detail: "ASD maturity levels 1 to 3", region: "Australia", requirements: 126, page: "/essential-eight" },
  { name: "BİG Rehberi", detail: "Türkiye's Information and Communication Security Guide 1.1", region: "Türkiye", requirements: 661 },
  { name: "PCI DSS", detail: "Version 4.0.1", region: "Global", requirements: 279 },
  { name: "ISO/IEC 27701", detail: "2025 edition, privacy information management", region: "Global", requirements: 85 },
  { name: "ISO 22301", detail: "2019 edition with Amendment 1:2024, business continuity", region: "Global", requirements: 36 , since: "0.1.4" },
  { name: "ISO/IEC 42001", detail: "2023 edition, AI management system", region: "Global", requirements: 45 },
  { name: "PIPEDA", detail: "Canada's federal privacy law, as of March 2025", region: "Canada", requirements: 29 },
  { name: "HDS", detail: "Version 2.0, French health data hosting", region: "France", requirements: 31 },
  { name: "FERPA", detail: "US student record privacy", region: "US", requirements: 21 },
  { name: "21 CFR Part 11", detail: "FDA electronic records and signatures", region: "US", requirements: 26 },
];

export const frameworks = all.filter((f) => !f.since || released(f.since));
