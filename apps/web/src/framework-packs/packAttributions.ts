/** What a shipped pack is adapted from, the edition it follows and the licence it is used under, in short. */
export type PackAttribution = { source: string; edition: string; licence: string };

/**
 * The short attribution of each shipped pack, keyed by framework identifier. The pack's own licence and source
 * notes stay the full text, shown behind the line's link.
 */
export const packAttributions: Record<string, PackAttribution> = {
  "aicpa-soc2-security": { source: "the AICPA Trust Services Criteria", edition: "2017", licence: "© AICPA" },
  "aicpa-soc2-availability": { source: "the AICPA Trust Services Criteria", edition: "2017", licence: "© AICPA" },
  "aicpa-soc2-confidentiality": { source: "the AICPA Trust Services Criteria", edition: "2017", licence: "© AICPA" },
  "aicpa-soc2-processing-integrity": { source: "the AICPA Trust Services Criteria", edition: "2017", licence: "© AICPA" },
  "aicpa-soc2-privacy": { source: "the AICPA Trust Services Criteria", edition: "2017", licence: "© AICPA" },
  "iso-iec-27001": { source: "ISO/IEC 27001", edition: "2022", licence: "© ISO and IEC" },
  "eu-gdpr": { source: "Regulation (EU) 2016/679", edition: "2016", licence: "EU legislation" },
  "tr-kvkk": { source: "Law No. 6698 and its implementing rules", edition: "as amended in 2024", licence: "Turkish legislation, free to reuse under Law No. 5846" },
  "tr-big-rehberi": { source: "the guide of the Cybersecurity Presidency of Türkiye", edition: "version 1.1, 1 March 2026", licence: "CC BY 4.0" },
  "au-essential-eight": { source: "the Essential Eight baselines of ASD", edition: "November 2023 model, ISM v2026.09.4", licence: "CC BY 4.0, © Commonwealth of Australia" },
  "eu-nis2": { source: "Directive (EU) 2022/2555 and Implementing Regulation (EU) 2024/2690", edition: "27.12.2022 and 18.10.2024", licence: "© European Union, reuse under Decision 2011/833/EU" },
  "eu-dora": { source: "Regulation (EU) 2022/2554 and its Level 2 technical standards", edition: "as published by December 2026", licence: "© European Union, reuse under Decision 2011/833/EU" },
  "eu-ai-act": { source: "Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744", edition: "consolidated text of 27 July 2026", licence: "© European Union, reuse under Decision 2011/833/EU, consolidated texts CC BY 4.0" },
  "eu-cra": { source: "Regulation (EU) 2024/2847", edition: "as amended by Article 104 of Regulation (EU) 2025/327", licence: "© European Union, reuse under Decision 2011/833/EU, consolidated texts CC BY 4.0" },
  "uk-gdpr": { source: "the UK GDPR and section 164A of the Data Protection Act 2018", edition: "as amended to 30 September 2026", licence: "Open Government Licence v3.0, base text © European Union" },
  "uk-cyber-essentials": { source: "the NCSC Cyber Essentials requirements and Plus test specification", edition: "v3.3 (April 2026) and v3.2 (April 2025)", licence: "Open Government Licence v3.0, UK Crown copyright, not endorsed by the NCSC" },
  "nist-csf": { source: "the NIST Cybersecurity Framework (CSF) 2.0 (NIST CSWP 29)", edition: "February 26, 2024", licence: "U.S. Government public domain (17 U.S.C. § 105), courtesy of NIST" },
  "nist-sp-800-53": { source: "NIST SP 800-53 Rev. 5 and SP 800-53B control baselines", edition: "Release 5.2.0 (August 27, 2025; OSCAL v1.6.0)", licence: "U.S. Government public domain (17 U.S.C. § 105), OSCAL CC0 1.0, courtesy of NIST" },
  "nist-sp-800-171": { source: "NIST SP 800-171", edition: "Revision 3 (May 2024)", licence: "U.S. Government public domain (17 U.S.C. § 105), courtesy of NIST" },
  "cmmc": { source: "32 CFR Part 170, 48 CFR 52.204-21 and incorporated NIST publications", edition: "Final Rule (effective December 16, 2024; eCFR December 3, 2026)", licence: "U.S. Government public domain (17 U.S.C. § 105, 1 CFR § 2.6), courtesy of NIST, not endorsed by DoD or NIST" },
  "fedramp": { source: "the GSA FedRAMP Consolidated Rules for 2026", edition: "CR26 v33 (December 3, 2026)", licence: "U.S. Government public domain (17 U.S.C. § 105), not endorsed by GSA or FedRAMP" },
  "nist-ai-rmf": { source: "the NIST AI Risk Management Framework (NIST AI 100-1)", edition: "1.0 (January 2023)", licence: "U.S. Government public domain (17 U.S.C. § 105), OSCAL CC0 1.0, courtesy of NIST" },
  "hipaa-security-rule": { source: "45 CFR Part 164, Subpart C (eCFR)", edition: "as amended through November 24, 2020 (eCFR December 3, 2026)", licence: "U.S. federal regulation, public domain (17 U.S.C. § 105, 1 CFR § 2.6)" },
  "ccpa-cpra": { source: "Cal. Civ. Code §§ 1798.100–1798.199.100 and 11 CCR §§ 7000–7304 (official CPPA PDFs)", edition: "effective January 1, 2026", licence: "California statute and CPPA regulations, public domain edicts of government" },
  "nydfs-500": { source: "23 NYCRR Part 500 (NYDFS compiled regulation PDF)", edition: "Second Amendment (adopted November 1, 2023; October 2026 PDF)", licence: "New York State regulation, public domain edict of government" },
  "ca-pipeda": { source: "Part 1 and Schedule 1 of PIPEDA (S.C. 2000, c. 5) and the Breach of Security Safeguards Regulations", edition: "amended March 4, 2025", licence: "Government of Canada legislation summarized in this project's own words" },
  "ftc-safeguards": { source: "16 CFR Part 314 (eCFR)", edition: "as amended by 86 FR 70272 and 88 FR 77499 (eCFR December 3, 2026)", licence: "U.S. federal regulation, public domain (17 U.S.C. § 105, 1 CFR § 2.6)" },
  "pci-dss": { source: "the PCI Data Security Standard", edition: "4.0.1", licence: "© PCI Security Standards Council" },
};
