import type { components } from "../../generated/schema";

type ConnectorProvider = components["schemas"]["ConnectorProvider"];

/**
 * Where a decision comes from: the owner, the page its files are offered on, the owner's page on how it is
 * shown, one plain line saying what is shown and why, and the day the owner's pages were read. A value an owner
 * does not publish says so in its own words.
 */
type Provenance = {
  owner: string;
  sourceUrl: string;
  guidelinesUrl: string;
  rule: string;
  checkedOn: string;
};

/**
 * A framework shows its owner's logo (`file`, listed in `markAssets`) where the owner publishes one, and our
 * own text tile (`monogram`) where it does not. `text` is always the tile's text, so withdrawing a file is one
 * word.
 */
export type FrameworkMark = Provenance & { decision: "file" | "monogram"; text: string };

/** What a connector reads, which is the glyph of its tile: source code, a directory of accounts, a cloud, a chat workspace or mail domains. */
export type ConnectorTile = "code" | "directory" | "cloud" | "chat" | "mail";

/**
 * A connector shows the owner's logo (`file`, listed in `markAssets`) or our own tile (`tile`) where the owner
 * offers no file, and always has the tile's glyph (`tile`) so withdrawing a file is one word. `researchDecision`
 * is `use-official-mark` where the owner's own file ships and `name-only` where the tile is shown.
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
 * One file in `./assets`, as the owner published it. `theme` is the appearance it is drawn in: an owner that offers
 * a light and a dark version gets one entry for each, and `any` is a file that reads on both. `width` and `height`
 * are the file's own view box (an SVG's) or pixel size (a PNG's), so the image has its place before the file
 * arrives and the name beside it does not move.
 */
export type MarkAsset = Provenance & {
  file: string;
  kind: MarkKind;
  id: string;
  theme: "light" | "dark" | "any";
  width: number;
  height: number;
};

/** ISO publishes no logo file; its media kit hands the logo to its press team on request. */
const isoNoFile = {
  owner: "International Organization for Standardization (ISO), jointly with the International Electrotechnical Commission (IEC) for ISO/IEC standards",
  sourceUrl: "not_offered: https://www.iso.org/media-kit.html gives the logo on request only",
  guidelinesUrl: "https://www.iso.org/iso-name-and-logo.html (mirror: https://committee.iso.org/iso-name-and-logo.html)",
  rule: "ISO offers no logo file for download, so the text tile is shown.",
  checkedOn: "2026-12-06",
} as const;

/** An EU regulation has no logo of its own. */
const euNoLogo = {
  owner: "European Union",
  sourceUrl: "https://european-union.europa.eu/principles-countries-history/symbols/european-flag_en",
  guidelinesUrl: "https://european-union.europa.eu/legal-notice_en",
  rule: "The regulation has no logo of its own, so the text tile is shown.",
  checkedOn: "2026-12-06",
} as const;

/** The tile of a framework no pack on this release covers; its owner's pages have not been read for a logo. */
const noPackYet = "No pack ships for this framework yet, so the text tile is shown until one does.";

export const frameworkMarks: Record<string, FrameworkMark> = {
  "aicpa-soc2-security": {
    decision: "monogram",
    text: "SOC 2",
    owner: "American Institute of Certified Public Accountants (AICPA, part of AICPA & CIMA)",
    sourceUrl: "https://aicpa-cima.com/resources/download/soc-for-service-organizations-logo-guidelines-for-service-organization",
    guidelinesUrl: "https://aicpa-cima.com/resources/download/soc-for-service-organizations-logo-guidelines-for-service-organization",
    rule: "AICPA & CIMA hands out its SOC logo files only after signing in to an account, so there is no public file and the text tile is shown.",
    checkedOn: "2026-12-06",
  },
  "iso-iec-27001": { ...isoNoFile, decision: "monogram", text: "ISO 27001" },
  "iso-iec-27701": { ...isoNoFile, decision: "monogram", text: "ISO 27701" },
  "iso-iec-42001": { ...isoNoFile, decision: "monogram", text: "ISO 42001" },
  "iso-iec-27017": { ...isoNoFile, decision: "monogram", text: "ISO 27017" },
  "iso-iec-27018": { ...isoNoFile, decision: "monogram", text: "ISO 27018" },
  "eu-gdpr": { ...euNoLogo, decision: "monogram", text: "GDPR" },
  "eu-nis2": { ...euNoLogo, decision: "monogram", text: "NIS2" },
  "eu-dora": { ...euNoLogo, decision: "monogram", text: "DORA" },
  "eu-ai-act": { ...euNoLogo, decision: "monogram", text: "AI Act" },
  "eu-cra": { ...euNoLogo, decision: "monogram", text: "CRA" },
  "nist-csf": {
    decision: "monogram",
    text: "NIST CSF",
    owner: "National Institute of Standards and Technology (NIST), U.S. Department of Commerce",
    sourceUrl: "not_checked",
    guidelinesUrl: "not_checked",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "nist-sp-800-53": {
    decision: "monogram",
    text: "NIST 800-53",
    owner: "National Institute of Standards and Technology (NIST), U.S. Department of Commerce",
    sourceUrl: "not_checked",
    guidelinesUrl: "not_checked",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "cis-controls": {
    decision: "monogram",
    text: "CIS Controls",
    owner: "Center for Internet Security, Inc. (CIS)",
    sourceUrl: "not_checked",
    guidelinesUrl: "https://www.cisecurity.org/cis-logos-and-trademark-use-policy",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "csa-ccm": {
    decision: "monogram",
    text: "CSA CCM",
    owner: "Cloud Security Alliance (CSA)",
    sourceUrl: "not_checked",
    guidelinesUrl: "not_checked",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "pci-dss": {
    decision: "monogram",
    text: "PCI DSS",
    owner: "PCI Security Standards Council, LLC (PCI SSC)",
    sourceUrl: "https://www.pcisecuritystandards.org/brand-style-guide/",
    guidelinesUrl: "https://www.pcisecuritystandards.org/wp-content/uploads/2024/06/PCI_SSC_Public_Brand_Style_Guide.pdf",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "hipaa-security-rule": {
    decision: "monogram",
    text: "HIPAA",
    owner: "U.S. Department of Health and Human Services (HHS)",
    sourceUrl: "not_checked",
    guidelinesUrl: "https://www.hhs.gov/web/policies-and-standards/web-policies/logo-seal-and-symbol-policies/index.html",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "uk-cyber-essentials": {
    decision: "monogram",
    text: "Cyber Essentials",
    owner: "UK National Cyber Security Centre (Crown copyright), delivered by IASME as Cyber Essentials Delivery Partner",
    sourceUrl: "not_checked",
    guidelinesUrl: "not_checked",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "enx-tisax": {
    decision: "monogram",
    text: "TISAX",
    owner: "ENX Association",
    sourceUrl: "not_checked",
    guidelinesUrl: "https://www.enx.com/tisaxgtcen.pdf",
    rule: noPackYet,
    checkedOn: "2026-12-06",
  },
  "tr-kvkk": {
    decision: "file",
    text: "KVKK",
    owner: "Kişisel Verileri Koruma Kurumu (Turkish Personal Data Protection Authority)",
    sourceUrl: "https://www.kvkk.gov.tr/",
    guidelinesUrl: "not_found",
    rule: "The authority's own logo as its website draws it, one colour file that reads on both.",
    checkedOn: "2026-12-06",
  },
  "tr-big-rehberi": {
    decision: "file",
    text: "BİG",
    owner: "Presidency of the Republic of Türkiye, Cybersecurity Presidency (Siber Güvenlik Başkanlığı), which publishes the guide",
    sourceUrl: "https://siberguvenlik.gov.tr/kurumsal-kimlik",
    guidelinesUrl: "https://cdn.siberguvenlik.gov.tr/public/kurumsal_kimlik.pdf",
    rule: "The Cybersecurity Presidency's logo as its corporate identity page offers it: in colour on light, in white on dark.",
    checkedOn: "2026-12-06",
  },
  "au-essential-eight": {
    decision: "monogram",
    text: "E8",
    owner: "Australian Signals Directorate (ASD), through the Australian Cyber Security Centre",
    sourceUrl: "not_offered: https://www.cyber.gov.au/copyright lists no logo file",
    guidelinesUrl: "https://www.cyber.gov.au/copyright",
    rule: "ASD offers no logo file for the Essential Eight, so the text tile is shown.",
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
    rule: "GitHub's Invertocat as GitHub offers it: black on light, white on dark.",
    checkedOn: "2026-12-06",
  },
  google_workspace: {
    decision: "file",
    tile: "directory",
    researchId: "google-workspace",
    researchDecision: "use-official-mark",
    owner: "Google LLC",
    sourceUrl: "https://knowledge.workspace.google.com/admin/getting-started/brand-your-internal-communications-with-google-workspace",
    guidelinesUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    rule: "The Google Workspace logo as Google offers it: the colour logo on light, the reverse logo on dark.",
    checkedOn: "2026-12-06",
  },
  google_cloud: {
    decision: "file",
    tile: "cloud",
    researchId: "google-cloud",
    researchDecision: "use-official-mark",
    owner: "Google LLC",
    sourceUrl: "https://www.googlecloudpresscorner.com/digital-assets",
    guidelinesUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    rule: "The Google Cloud logo as its press page offers it: the colour logo on light, the reverse logo on dark.",
    checkedOn: "2026-12-06",
  },
  slack: {
    decision: "file",
    tile: "chat",
    researchId: "slack",
    researchDecision: "use-official-mark",
    owner: "Slack Technologies, LLC (a Salesforce company)",
    sourceUrl: "https://slack.com/media-kit",
    guidelinesUrl: "https://slack.com/terms-of-service/slack-brand",
    rule: "The Slack logo as its media kit page draws it, one colour file that reads on both.",
    checkedOn: "2026-12-06",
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
    checkedOn: "2026-12-06",
  },
  azure: {
    decision: "tile",
    tile: "cloud",
    researchId: "azure",
    researchDecision: "name-only",
    owner: "Microsoft Corporation",
    sourceUrl: "not_offered: Microsoft's Azure icon set (https://learn.microsoft.com/en-us/azure/architecture/icons/) holds service icons, not an Azure logo",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general",
    rule: "Microsoft offers no Azure logo file, so the tile is shown.",
    checkedOn: "2026-12-06",
  },
  aws: {
    decision: "file",
    tile: "cloud",
    researchId: "aws",
    researchDecision: "use-official-mark",
    owner: "Amazon Technologies, Inc. / Amazon Web Services, Inc. (Amazon.com, Inc. group)",
    sourceUrl: "https://aws.amazon.com/architecture/icons/",
    guidelinesUrl: "https://aws.amazon.com/trademark-guidelines/",
    rule: "The AWS logo from AWS's architecture icon set: the light version on light, the dark version on dark.",
    checkedOn: "2026-12-06",
  },
  entra: {
    decision: "file",
    tile: "directory",
    researchId: "microsoft-entra-id",
    researchDecision: "use-official-mark",
    owner: "Microsoft Corporation",
    sourceUrl: "https://learn.microsoft.com/en-us/entra/architecture/architecture-icons",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general",
    rule: "The Microsoft Entra ID icon from Microsoft's Entra architecture icon set, one colour file that reads on both.",
    checkedOn: "2026-12-06",
  },
  okta: {
    decision: "file",
    tile: "directory",
    researchId: "okta",
    researchDecision: "use-official-mark",
    owner: "Okta, Inc.",
    sourceUrl: "https://www.okta.com/newsroom/",
    guidelinesUrl: "https://www.okta.com/terms-of-use-for-okta-content/",
    rule: "The Okta logo from its newsroom logo files: black on light, white on dark.",
    checkedOn: "2026-12-06",
  },
  rippling: {
    decision: "file",
    tile: "directory",
    researchId: "rippling",
    researchDecision: "use-official-mark",
    owner: "People Center, Inc. (Rippling)",
    sourceUrl: "https://www.rippling.com/en-GB/company/press",
    guidelinesUrl: "not_found",
    rule: "The Rippling logo from its press page: black on light, white on dark.",
    checkedOn: "2026-12-06",
  },
};

/** One `markAssets` entry: the file as its owner published it, with the owner's pages and the day they were read taken from the decision it belongs to. */
function assetOf(kind: MarkKind, id: string, decision: Provenance, file: string, theme: MarkAsset["theme"], width: number, height: number): MarkAsset {
  const { owner, sourceUrl, guidelinesUrl, rule, checkedOn } = decision;
  return { file, kind, id, theme, width, height, owner, sourceUrl, guidelinesUrl, rule, checkedOn };
}

/** The files in `./assets`, one entry each. `marks.spec.ts` fails on a file without an entry or an entry without a file. */
export const markAssets: MarkAsset[] = [
  assetOf("connector", "github", connectorMarks.github, "github-invertocat-black.svg", "light", 98, 96),
  assetOf("connector", "github", connectorMarks.github, "github-invertocat-white.svg", "dark", 98, 96),
  assetOf("connector", "google_workspace", connectorMarks.google_workspace, "google-workspace-light.svg", "light", 382, 48),
  assetOf("connector", "google_workspace", connectorMarks.google_workspace, "google-workspace-dark.png", "dark", 6100, 766),
  assetOf("connector", "google_cloud", connectorMarks.google_cloud, "google-cloud-light.svg", "light", 1110, 192),
  assetOf("connector", "google_cloud", connectorMarks.google_cloud, "google-cloud-dark.svg", "dark", 1110, 192),
  assetOf("connector", "slack", connectorMarks.slack, "slack.svg", "any", 54, 54),
  assetOf("connector", "aws", connectorMarks.aws, "aws-light.svg", "light", 40, 40),
  assetOf("connector", "aws", connectorMarks.aws, "aws-dark.svg", "dark", 40, 40),
  assetOf("connector", "entra", connectorMarks.entra, "entra.svg", "any", 18, 18),
  assetOf("connector", "okta", connectorMarks.okta, "okta-light.png", "light", 2828, 1260),
  assetOf("connector", "okta", connectorMarks.okta, "okta-dark.png", "dark", 2829, 1260),
  assetOf("connector", "rippling", connectorMarks.rippling, "rippling-light.svg", "light", 800, 114),
  assetOf("connector", "rippling", connectorMarks.rippling, "rippling-dark.svg", "dark", 800, 114),
  assetOf("framework", "tr-kvkk", frameworkMarks["tr-kvkk"]!, "kvkk.png", "any", 876, 240),
  assetOf("framework", "tr-big-rehberi", frameworkMarks["tr-big-rehberi"]!, "tr-big-rehberi-light.svg", "light", 1662.27, 402.95),
  assetOf("framework", "tr-big-rehberi", frameworkMarks["tr-big-rehberi"]!, "tr-big-rehberi-dark.svg", "dark", 1662.27, 402.95),
];
