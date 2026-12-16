import { translate } from "../i18n/controlsFrameworks";
/** What a shipped pack is adapted from, the edition it follows and the licence it is used under, in short. */
export type PackAttribution = { source: string; edition: string; licence: string };

/**
 * The short attribution of each shipped pack, keyed by framework identifier. The pack's own licence and source
 * notes stay the full text, shown behind the line's link.
 */
export const packAttributions: Record<string, PackAttribution> = {
  "aicpa-soc2-security": { get source() { return translate("theAICPATrustServicesCriteria"); }, edition: "2017", get licence() { return translate("aicpa"); } },
  "aicpa-soc2-availability": { get source() { return translate("theAICPATrustServicesCriteria"); }, edition: "2017", get licence() { return translate("aicpa"); } },
  "aicpa-soc2-confidentiality": { get source() { return translate("theAICPATrustServicesCriteria"); }, edition: "2017", get licence() { return translate("aicpa"); } },
  "aicpa-soc2-processing-integrity": { get source() { return translate("theAICPATrustServicesCriteria"); }, edition: "2017", get licence() { return translate("aicpa"); } },
  "aicpa-soc2-privacy": { get source() { return translate("theAICPATrustServicesCriteria"); }, edition: "2017", get licence() { return translate("aicpa"); } },
  "iso-iec-27001": { get source() { return translate("isoIEC27001"); }, edition: "2022", get licence() { return translate("isoAndIEC"); } },
  "eu-gdpr": { get source() { return translate("regulationEU2016679"); }, edition: "2016", get licence() { return translate("euLegislation"); } },
  "tr-kvkk": { get source() { return translate("lawNo6698AndItsImplementingRules"); }, get edition() { return translate("asAmendedIn2024"); }, get licence() { return translate("turkishLegislationFreeToReuseUnderLawNo"); } },
  "tr-big-rehberi": { get source() { return translate("theGuideOfTheCybersecurityPresidencyOfT"); }, get edition() { return translate("version111March2026"); }, get licence() { return translate("ccBY40"); } },
  "au-essential-eight": { get source() { return translate("theEssentialEightBaselinesOfASD"); }, get edition() { return translate("november2023ModelISMV2026094"); }, get licence() { return translate("ccBY40CommonwealthOfAustralia"); } },
  "eu-nis2": { get source() { return translate("directiveEU20222555AndImplementingRegulationEU"); }, get edition() { return translate("label27122022And18102024"); }, get licence() { return translate("europeanUnionReuseUnderDecision2011833EU"); } },
  "eu-dora": { get source() { return translate("regulationEU20222554AndItsLevel2"); }, get edition() { return translate("asPublishedByDecember2026"); }, get licence() { return translate("europeanUnionReuseUnderDecision2011833EU"); } },
  "eu-ai-act": { get source() { return translate("regulationEU20241689AsAmendedByRegulation"); }, get edition() { return translate("consolidatedTextOf27July2026"); }, get licence() { return translate("europeanUnionReuseUnderDecision2011833EUText"); } },
  "eu-cra": { get source() { return translate("regulationEU20242847"); }, get edition() { return translate("asAmendedByArticle104OfRegulationEU"); }, get licence() { return translate("europeanUnionReuseUnderDecision2011833EUText"); } },
  "uk-gdpr": { get source() { return translate("theUKGDPRAndSection164AOfThe"); }, get edition() { return translate("asAmendedTo30September2026"); }, get licence() { return translate("openGovernmentLicenceV30BaseTextEuropean"); } },
  "uk-cyber-essentials": { get source() { return translate("theNCSCCyberEssentialsRequirementsAndPlusTest"); }, get edition() { return translate("v33April2026AndV32April"); }, get licence() { return translate("openGovernmentLicenceV30UKCrownCopyright"); } },
  "nist-csf": { get source() { return translate("theNISTCybersecurityFrameworkCSF20NIST"); }, get edition() { return translate("february262024"); }, get licence() { return translate("uSGovernmentPublicDomain17US"); } },
  "nist-sp-800-53": { get source() { return translate("nistSP80053Rev5AndSP"); }, get edition() { return translate("release520August272025OSCAL"); }, get licence() { return translate("uSGovernmentPublicDomain17USText"); } },
  "nist-sp-800-171": { get source() { return translate("nistSP800171"); }, get edition() { return translate("revision3May2024"); }, get licence() { return translate("uSGovernmentPublicDomain17US"); } },
  "cmmc": { get source() { return translate("label32CFRPart17048CFR52204"); }, get edition() { return translate("finalRuleEffectiveDecember162024ECFRDecember"); }, get licence() { return translate("uSGovernmentPublicDomain17USTextAlt"); } },
  "fedramp": { get source() { return translate("theGSAFedRAMPConsolidatedRulesFor2026"); }, get edition() { return translate("cr26V33December32026"); }, get licence() { return translate("uSGovernmentPublicDomain17USTextAltAlt"); } },
  "nist-ai-rmf": { get source() { return translate("theNISTAIRiskManagementFrameworkNISTAI"); }, get edition() { return translate("label10January2023"); }, get licence() { return translate("uSGovernmentPublicDomain17USText"); } },
  "hipaa-security-rule": { get source() { return translate("label45CFRPart164SubpartCECFR"); }, get edition() { return translate("asAmendedThroughNovember242020ECFRDecember"); }, get licence() { return translate("uSFederalRegulationPublicDomain17U"); } },
  "ccpa-cpra": { get source() { return translate("calCivCode17981001798199100"); }, get edition() { return translate("effectiveJanuary12026"); }, get licence() { return translate("californiaStatuteAndCPPARegulationsPublicDomainEdicts"); } },
  "nydfs-500": { get source() { return translate("label23NYCRRPart500NYDFSCompiledRegulationPDF"); }, get edition() { return translate("secondAmendmentAdoptedNovember12023October2026"); }, get licence() { return translate("newYorkStateRegulationPublicDomainEdictOf"); } },
  "ca-pipeda": { get source() { return translate("part1AndSchedule1OfPIPEDAS"); }, get edition() { return translate("amendedMarch42025"); }, get licence() { return translate("governmentOfCanadaLegislationSummarizedInThisProject"); } },
  "ftc-safeguards": { get source() { return translate("label16CFRPart314ECFR"); }, get edition() { return translate("asAmendedBy86FR70272And88"); }, get licence() { return translate("uSFederalRegulationPublicDomain17U"); } },
  "pci-dss": { get source() { return translate("thePCIDataSecurityStandard"); }, edition: "4.0.1", get licence() { return translate("pciSecurityStandardsCouncil"); } },
};
