import type { components } from "../../generated/schema";

type ConnectorProvider = components["schemas"]["ConnectorProvider"];

/**
 * Where a decision and its rule come from: the owner, the page the files are offered on, the page that sets
 * the rules, a one-line summary of the rule, and the day the rule was read. Copied from the logos and brand
 * rules research (audit pass of 4 Dec 2026); a value the research did not find says so in its own words.
 */
type Provenance = {
  owner: string;
  sourceUrl: string;
  guidelinesUrl: string;
  rule: string;
  checkedOn: string;
};

/** A framework's mark is always our own text tile: no framework owner grants its mark to a tool like this one. */
export type FrameworkMark = Provenance & { decision: "monogram"; text: string };

/** What a connector reads, which is the glyph of its tile: source code, a directory of accounts, a cloud, a chat workspace or mail domains. */
export type ConnectorTile = "code" | "directory" | "cloud" | "chat" | "mail";

/**
 * A connector shows the owner's file (`file`, listed in `markAssets`) or our own tile (`tile`), and always has
 * the tile's glyph (`tile`) so withdrawing a file is one word. `researchDecision` is the research's own word for
 * the owner's rules, which stays `name-only` where no file may be shown.
 */
export type ConnectorMark = Provenance & {
  decision: "file" | "tile";
  tile: ConnectorTile;
  researchId: string;
  researchDecision: "use-official-mark" | "use-monochrome-mark" | "name-only";
};

export type MarkKind = "framework" | "connector";

/** The framework or connector a heading, a title or a panel is about, by the id its manifest decision is under. */
export type MarkRef = { kind: MarkKind; id: string };

/**
 * One file in `./assets`. `theme` is the appearance it is drawn in: an owner that offers a black and a white
 * version gets one entry for each, and `any` is a file that reads on both. `width` and `height` are the file's own
 * view box, so the image has its place before the file arrives and the name beside it does not move.
 */
export type MarkAsset = Provenance & {
  file: string;
  kind: MarkKind;
  id: string;
  theme: "light" | "dark" | "any";
  width: number;
  height: number;
};

export const frameworkMarks: Record<string, FrameworkMark> = {
  "aicpa-soc2-security": {
    decision: "monogram",
    text: "SOC 2",
    owner: "American Institute of Certified Public Accountants (AICPA, part of AICPA & CIMA)",
    sourceUrl: "https://aicpa-cima.com/resources/download/soc-for-service-organizations-logo-guidelines-for-service-organization",
    guidelinesUrl: "gated: two guideline PDFs on the same page need a free AICPA & CIMA account",
    rule: "The SOC logos are licensed to report holders and CPAs only, under AICPA registration and guidelines.",
    checkedOn: "2026-12-04",
  },
  "iso-iec-27001": {
    decision: "monogram",
    text: "ISO 27001",
    owner: "International Organization for Standardization (ISO), jointly with the International Electrotechnical Commission (IEC) for ISO/IEC standards",
    sourceUrl: "not_offered: ISO publishes no logo files for third parties; certified organisations get a mark from their certification body",
    guidelinesUrl: "https://www.iso.org/iso-name-and-logo.html (mirror: https://committee.iso.org/iso-name-and-logo.html)",
    rule: "ISO's logo and short name are restricted to ISO, its members and technical committees; certified organisations use their certification body's mark.",
    checkedOn: "2026-12-04",
  },
  "iso-iec-27701": {
    decision: "monogram",
    text: "ISO 27701",
    owner: "International Organization for Standardization (ISO), jointly with the International Electrotechnical Commission (IEC) for ISO/IEC standards",
    sourceUrl: "not_offered: ISO publishes no logo files for third parties; certified organisations get a mark from their certification body",
    guidelinesUrl: "https://www.iso.org/iso-name-and-logo.html (mirror: https://committee.iso.org/iso-name-and-logo.html)",
    rule: "ISO's logo and short name are restricted to ISO, its members and technical committees; certified organisations use their certification body's mark.",
    checkedOn: "2026-12-04",
  },
  "iso-iec-42001": {
    decision: "monogram",
    text: "ISO 42001",
    owner: "International Organization for Standardization (ISO), jointly with the International Electrotechnical Commission (IEC) for ISO/IEC standards",
    sourceUrl: "not_offered: ISO publishes no logo files for third parties; certified organisations get a mark from their certification body",
    guidelinesUrl: "https://www.iso.org/iso-name-and-logo.html (mirror: https://committee.iso.org/iso-name-and-logo.html)",
    rule: "ISO's logo and short name are restricted to ISO, its members and technical committees; certified organisations use their certification body's mark.",
    checkedOn: "2026-12-04",
  },
  "iso-iec-27017": {
    decision: "monogram",
    text: "ISO 27017",
    owner: "International Organization for Standardization (ISO), jointly with the International Electrotechnical Commission (IEC) for ISO/IEC standards",
    sourceUrl: "not_offered: ISO publishes no logo files for third parties; certified organisations get a mark from their certification body",
    guidelinesUrl: "https://www.iso.org/iso-name-and-logo.html (mirror: https://committee.iso.org/iso-name-and-logo.html)",
    rule: "ISO's logo and short name are restricted to ISO, its members and technical committees; certified organisations use their certification body's mark.",
    checkedOn: "2026-12-04",
  },
  "iso-iec-27018": {
    decision: "monogram",
    text: "ISO 27018",
    owner: "International Organization for Standardization (ISO), jointly with the International Electrotechnical Commission (IEC) for ISO/IEC standards",
    sourceUrl: "not_offered: ISO publishes no logo files for third parties; certified organisations get a mark from their certification body",
    guidelinesUrl: "https://www.iso.org/iso-name-and-logo.html (mirror: https://committee.iso.org/iso-name-and-logo.html)",
    rule: "ISO's logo and short name are restricted to ISO, its members and technical committees; certified organisations use their certification body's mark.",
    checkedOn: "2026-12-04",
  },
  "eu-gdpr": {
    decision: "monogram",
    text: "GDPR",
    owner: "European Union (the European emblem; no framework-specific logo found)",
    sourceUrl: "https://european-union.europa.eu/principles-countries-history/symbols/european-flag_en",
    guidelinesUrl: "https://european-union.europa.eu/legal-notice_en",
    rule: "There is no regulation logo; putting the EU emblem next to a compliance tool's progress could read as EU approval, so our own text tile is shown.",
    checkedOn: "2026-12-04",
  },
  "eu-nis2": {
    decision: "monogram",
    text: "NIS2",
    owner: "European Union (the European emblem; no framework-specific logo found)",
    sourceUrl: "https://european-union.europa.eu/principles-countries-history/symbols/european-flag_en",
    guidelinesUrl: "https://european-union.europa.eu/legal-notice_en",
    rule: "There is no regulation logo; putting the EU emblem next to a compliance tool's progress could read as EU approval, so our own text tile is shown.",
    checkedOn: "2026-12-04",
  },
  "eu-dora": {
    decision: "monogram",
    text: "DORA",
    owner: "European Union (the European emblem; no framework-specific logo found)",
    sourceUrl: "https://european-union.europa.eu/principles-countries-history/symbols/european-flag_en",
    guidelinesUrl: "https://european-union.europa.eu/legal-notice_en",
    rule: "There is no regulation logo; putting the EU emblem next to a compliance tool's progress could read as EU approval, so our own text tile is shown.",
    checkedOn: "2026-12-04",
  },
  "eu-ai-act": {
    decision: "monogram",
    text: "AI Act",
    owner: "European Union (the European emblem; no framework-specific logo found)",
    sourceUrl: "https://european-union.europa.eu/principles-countries-history/symbols/european-flag_en",
    guidelinesUrl: "https://european-union.europa.eu/legal-notice_en",
    rule: "There is no regulation logo; putting the EU emblem next to a compliance tool's progress could read as EU approval, so our own text tile is shown.",
    checkedOn: "2026-12-04",
  },
  "eu-cra": {
    decision: "monogram",
    text: "CRA",
    owner: "European Union (the European emblem; no framework-specific logo found)",
    sourceUrl: "https://european-union.europa.eu/principles-countries-history/symbols/european-flag_en",
    guidelinesUrl: "https://european-union.europa.eu/legal-notice_en",
    rule: "There is no regulation logo; putting the EU emblem next to a compliance tool's progress could read as EU approval, so our own text tile is shown.",
    checkedOn: "2026-12-04",
  },
  "nist-csf": {
    decision: "monogram",
    text: "NIST CSF",
    owner: "National Institute of Standards and Technology (NIST), U.S. Department of Commerce",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "No published grant to use the NIST logo; a U.S. agency mark beside a product could imply endorsement.",
    checkedOn: "2026-12-04",
  },
  "nist-sp-800-53": {
    decision: "monogram",
    text: "NIST 800-53",
    owner: "National Institute of Standards and Technology (NIST), U.S. Department of Commerce",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "No published grant to use the NIST logo; a U.S. agency mark beside a product could imply endorsement.",
    checkedOn: "2026-12-04",
  },
  "cis-controls": {
    decision: "monogram",
    text: "CIS Controls",
    owner: "Center for Internet Security, Inc. (CIS)",
    sourceUrl: "not_found (logo files are not offered publicly)",
    guidelinesUrl: "https://www.cisecurity.org/cis-logos-and-trademark-use-policy",
    rule: "CIS requires written authorisation for commercial use of its marks and logos.",
    checkedOn: "2026-12-04",
  },
  "csa-ccm": {
    decision: "monogram",
    text: "CSA CCM",
    owner: "Cloud Security Alliance (CSA)",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "No published logo grant; STAR badges belong to Registry listings.",
    checkedOn: "2026-12-04",
  },
  "pci-dss": {
    decision: "monogram",
    text: "PCI DSS",
    owner: "PCI Security Standards Council, LLC (PCI SSC)",
    sourceUrl: "https://www.pcisecuritystandards.org/brand-style-guide/",
    guidelinesUrl: "https://www.pcisecuritystandards.org/wp-content/uploads/2024/06/PCI_SSC_Public_Brand_Style_Guide.pdf",
    rule: "Logo use appears to need a PCI SSC licence agreement; no grant to name the standard with its logo.",
    checkedOn: "2026-12-04",
  },
  "hipaa-security-rule": {
    decision: "monogram",
    text: "HIPAA",
    owner: "U.S. Department of Health and Human Services (HHS)",
    sourceUrl: "not_found",
    guidelinesUrl: "https://www.hhs.gov/web/policies-and-standards/web-policies/logo-seal-and-symbol-policies/index.html",
    rule: "HIPAA has no logo; the HHS emblem is a federal agency mark that needs authorisation (lead) and would imply endorsement.",
    checkedOn: "2026-12-04",
  },
  "uk-gdpr": {
    decision: "monogram",
    text: "UK GDPR",
    owner: "UK Government (Crown copyright); the regulator is the Information Commission",
    sourceUrl: "not_found",
    guidelinesUrl: "https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/",
    rule: "There is no regulation logo; the Open Government Licence that covers the law's text leaves out logos and trade marks, so our own text tile is shown.",
    checkedOn: "2026-12-05",
  },
  "uk-cyber-essentials": {
    decision: "monogram",
    text: "Cyber Essentials",
    owner: "UK National Cyber Security Centre (Crown copyright), delivered by IASME as Cyber Essentials Delivery Partner",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "No grant for third-party use of the scheme mark found; the badge rules could not be read (NCSC page silent, IASME page 403).",
    checkedOn: "2026-12-04",
  },
  "enx-tisax": {
    decision: "monogram",
    text: "TISAX",
    owner: "ENX Association",
    sourceUrl: "not_found",
    guidelinesUrl: "https://www.enx.com/tisaxgtcen.pdf",
    rule: "TISAX is a registered ENX trademark (lead) and its labels are assessment results for participants; no grant for third-party logo use found.",
    checkedOn: "2026-12-04",
  },
  "tr-kvkk": {
    decision: "monogram",
    text: "KVKK",
    owner: "Kişisel Verileri Koruma Kurumu (Turkish Personal Data Protection Authority)",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "No logo rules found; a public authority's emblem beside a product could imply endorsement.",
    checkedOn: "2026-12-04",
  },
  "tr-big-rehberi": {
    decision: "monogram",
    text: "BİG",
    owner: "Presidency of the Republic of Türkiye, Cybersecurity Presidency (Siber Güvenlik Başkanlığı), which publishes the guide",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "No logo rules found; a state emblem beside a product could imply endorsement.",
    checkedOn: "2026-12-06",
  },
  "au-essential-eight": {
    decision: "monogram",
    text: "E8",
    owner: "Australian Signals Directorate (ASD), through the Australian Cyber Security Centre",
    sourceUrl: "not_found",
    guidelinesUrl: "https://www.cyber.gov.au/about-us/copyright (the site refused the automated read on 5 Dec 2026; the licence is stated in the ASD repository https://github.com/AustralianCyberSecurityCentre/ism-oscal)",
    rule: "ASD material is under Creative Commons Attribution 4.0 International, which excludes the Commonwealth Coat of Arms and the ASD logo; no logo file is offered for third-party use, so our own text tile is shown.",
    checkedOn: "2026-12-06",
  },
};

export const connectorMarks: Record<ConnectorProvider, ConnectorMark> = {
  github: {
    decision: "file",
    tile: "code",
    researchId: "github",
    researchDecision: "use-monochrome-mark",
    owner: "GitHub, Inc. (a Microsoft subsidiary)",
    sourceUrl: "https://brand.github.com/foundations/logo",
    guidelinesUrl: "https://brand.github.com/foundations/logo",
    rule: "GitHub's logo page lists showing that a project integrates with GitHub as a permitted use; show the Invertocat or wordmark only in black or white, smaller than our own name; anything else needs written permission.",
    checkedOn: "2026-12-04",
  },
  google_workspace: {
    decision: "tile",
    tile: "directory",
    researchId: "google-workspace",
    researchDecision: "name-only",
    owner: "Google LLC",
    sourceUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    guidelinesUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    rule: "Google allows its logo to refer to Google but not for marketing or business use, and product icons need Partner Marketing Hub approval.",
    checkedOn: "2026-12-04",
  },
  google_cloud: {
    decision: "tile",
    tile: "cloud",
    researchId: "google-cloud",
    researchDecision: "name-only",
    owner: "Google LLC",
    sourceUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    guidelinesUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    rule: "Google allows its logo to refer to Google but not for marketing or business use, and product icons need Partner Marketing Hub approval.",
    checkedOn: "2026-12-04",
  },
  slack: {
    decision: "tile",
    tile: "chat",
    researchId: "slack",
    researchDecision: "name-only",
    owner: "Slack Technologies, LLC (a Salesforce company)",
    sourceUrl: "https://slack.com/media-kit",
    guidelinesUrl: "https://slack.com/terms-of-service/slack-brand",
    rule: "Slack logo use needs a specific written licence.",
    checkedOn: "2026-12-04",
  },
  email_domain: {
    decision: "tile",
    tile: "mail",
    researchId: "email-domain",
    researchDecision: "name-only",
    owner: "none (no external brand)",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "The connector checks the customer's own email domain; there is no third-party brand to show.",
    checkedOn: "2026-12-04",
  },
  azure: {
    decision: "tile",
    tile: "cloud",
    researchId: "azure",
    researchDecision: "name-only",
    owner: "Microsoft Corporation",
    sourceUrl: "not_found (no downloadable logo files on the guidelines page)",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general",
    rule: "Microsoft logos and product icons (Azure, Microsoft 365, Entra, Intune, Defender, Azure DevOps) need an express licence.",
    checkedOn: "2026-12-04",
  },
  aws: {
    decision: "tile",
    tile: "cloud",
    researchId: "aws",
    researchDecision: "name-only",
    owner: "Amazon Technologies, Inc. / Amazon Web Services, Inc. (Amazon.com, Inc. group)",
    sourceUrl: "https://aws.amazon.com/co-marketing/",
    guidelinesUrl: "https://aws.amazon.com/trademark-guidelines/",
    rule: "AWS licenses its logos only to customers (Powered by AWS) and partners; a third-party tool may name AWS in plain text only.",
    checkedOn: "2026-12-04",
  },
  entra: {
    decision: "tile",
    tile: "directory",
    researchId: "microsoft-entra-id",
    researchDecision: "name-only",
    owner: "Microsoft Corporation",
    sourceUrl: "not_found (no downloadable logo files on the guidelines page)",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general",
    rule: "Microsoft logos and product icons (Azure, Microsoft 365, Entra, Intune, Defender, Azure DevOps) need an express licence.",
    checkedOn: "2026-12-04",
  },
  okta: {
    decision: "tile",
    tile: "directory",
    researchId: "okta",
    researchDecision: "name-only",
    owner: "Okta, Inc.",
    sourceUrl: "https://www.okta.com/newsroom/",
    guidelinesUrl: "https://www.okta.com/terms-of-use-for-okta-content/",
    rule: "Okta's terms restrict use to unaltered assets and give no clear grant for integration logos.",
    checkedOn: "2026-12-04",
  },
  rippling: {
    decision: "tile",
    tile: "directory",
    researchId: "rippling",
    researchDecision: "name-only",
    owner: "People Center, Inc. (Rippling)",
    sourceUrl: "https://www.rippling.com/en-GB/company/press",
    guidelinesUrl: "not_found",
    rule: "The press page offers logo files for media but states no rule for who may use them, so the name is shown in plain text.",
    checkedOn: "2026-12-04",
  },
};

const github = connectorMarks.github;

/** The files in `./assets`, one entry each. `marks.spec.ts` fails on a file without an entry or an entry without a file. */
export const markAssets: MarkAsset[] = [
  {
    file: "github-invertocat-black.svg",
    kind: "connector",
    id: "github",
    theme: "light",
    width: 98,
    height: 96,
    owner: github.owner,
    sourceUrl: github.sourceUrl,
    guidelinesUrl: github.guidelinesUrl,
    rule: github.rule,
    checkedOn: "2026-12-05",
  },
  {
    file: "github-invertocat-white.svg",
    kind: "connector",
    id: "github",
    theme: "dark",
    width: 98,
    height: 96,
    owner: github.owner,
    sourceUrl: github.sourceUrl,
    guidelinesUrl: github.guidelinesUrl,
    rule: github.rule,
    checkedOn: "2026-12-05",
  },
];
