/** What a shipped pack is adapted from, the edition it follows and the licence it is used under, in short. */
export type PackAttribution = { source: string; edition: string; licence: string };

/**
 * The short attribution of each shipped pack, keyed by framework identifier. The pack's own licence and source
 * notes stay the full text, shown behind the line's link.
 */
export const packAttributions: Record<string, PackAttribution> = {
  "aicpa-soc2-security": { source: "the AICPA Trust Services Criteria", edition: "2017", licence: "© AICPA, identifiers and our own titles only" },
  "iso-iec-27001": { source: "ISO/IEC 27001", edition: "2022", licence: "© ISO and IEC, identifiers and our own titles only" },
  "eu-gdpr": { source: "Regulation (EU) 2016/679", edition: "2016", licence: "EU legislation, article numbers and our own titles only" },
  "tr-kvkk": { source: "Law No. 6698 and its implementing rules", edition: "as amended in 2024", licence: "Turkish legislation, free to reuse under Law No. 5846" },
  "tr-big-rehberi": { source: "the guide of the Cybersecurity Presidency of Türkiye", edition: "version 1.1, 1 March 2026", licence: "CC BY 4.0" },
  "au-essential-eight": { source: "the Essential Eight baselines of ASD", edition: "November 2023 model, ISM v2026.09.4", licence: "CC BY 4.0, © Commonwealth of Australia" },
  "eu-nis2": { source: "Directive (EU) 2022/2555 and Implementing Regulation (EU) 2024/2690", edition: "27.12.2022 and 18.10.2024", licence: "© European Union, reuse under Decision 2011/833/EU" },
  "eu-dora": { source: "Regulation (EU) 2022/2554 and its Level 2 technical standards", edition: "as published by December 2026", licence: "© European Union, reuse under Decision 2011/833/EU" },
  "eu-ai-act": { source: "Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744", edition: "consolidated text of 27 July 2026", licence: "© European Union, reuse under Decision 2011/833/EU, consolidated texts CC BY 4.0" },
  "eu-cra": { source: "Regulation (EU) 2024/2847", edition: "as amended by Article 104 of Regulation (EU) 2025/327", licence: "© European Union, reuse under Decision 2011/833/EU, consolidated texts CC BY 4.0" },
  "uk-gdpr": { source: "the UK GDPR and section 164A of the Data Protection Act 2018", edition: "as amended to 30 September 2026", licence: "Open Government Licence v3.0, base text © European Union" },
  "uk-cyber-essentials": { source: "the NCSC Cyber Essentials requirements and Plus test specification", edition: "v3.3 (April 2026) and v3.2 (April 2025)", licence: "Open Government Licence v3.0, UK Crown copyright, not endorsed by the NCSC" },
};
