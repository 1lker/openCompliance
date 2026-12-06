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
};
