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
 * is `use-official-mark` or `use-monochrome-mark` where the owner's own file ships, and `name-only` where the
 * tile is shown.
 */
export type ConnectorMark = Provenance & {
  decision: "file" | "tile";
  tile: ConnectorTile;
  researchId: string;
  researchDecision: "use-official-mark" | "use-monochrome-mark" | "name-only";
};

/**
 * A catalog vendor shows its owner's logo (`file`, listed in `markAssets`) where one ships. A catalog vendor
 * without an entry here, and every custom vendor, shows its name alone with no placeholder.
 */
export type VendorMark = Provenance & { decision: "file" };

/**
 * An external scanner whose scan reports Open Compliance imports outside the live connector set shows its
 * owner's logo (`file`, listed in `markAssets`).
 */
export type ScannerMark = Provenance & { decision: "file" };

export type MarkKind = "framework" | "connector" | "vendor" | "scanner";

/** The framework, connector, catalog vendor or external scanner a heading, a title or a panel is about, by the id its manifest decision is under. */
export type MarkRef = { kind: MarkKind; id: string };

/**
 * One file in `./assets`: the owner's logo or symbol, taken from its official file. `theme` is the appearance it is
 * drawn in: an owner that offers a light and a dark version gets one entry for each, and `any` is a file that reads on
 * both. `width` and `height` are the file's own view box (an SVG's) or pixel size (a PNG's), so the image has its place
 * before the file arrives and the name beside it does not move.
 */
export type MarkAsset = Provenance & {
  file: string;
  kind: MarkKind;
  id: string;
  theme: "light" | "dark" | "any";
  width: number;
  height: number;
};

/** ISO's own logo from iso.org, shared across the ISO/IEC standards. */
const isoLogo = {
  owner: "International Organization for Standardization (ISO), jointly with the International Electrotechnical Commission (IEC) for ISO/IEC standards",
  sourceUrl: "https://committee.iso.org/iso-name-and-logo.html",
  guidelinesUrl: "https://www.iso.org/iso-name-and-logo.html (mirror: https://committee.iso.org/iso-name-and-logo.html)",
  rule: "ISO's own logo from iso.org, one colour file that reads on both light and dark.",
  checkedOn: "2026-12-06",
} as const;

/** The official European Union emblem, shared across EU regulations. */
const euLogo = {
  owner: "European Union",
  sourceUrl: "https://european-union.europa.eu/principles-countries-history/symbols/european-flag_en",
  guidelinesUrl: "https://european-union.europa.eu/legal-notice_en",
  rule: "The official European Union emblem from european-union.europa.eu, one colour file that reads on both light and dark.",
  checkedOn: "2026-12-06",
} as const;

/** The official U.S. Department of Commerce seal (NIST's parent department; NIST publishes no square symbol of its own), shared across the NIST frameworks. */
const nistLogo = {
  owner: "National Institute of Standards and Technology (NIST), U.S. Department of Commerce",
  sourceUrl: "https://github.com/CommerceGov/CommerceGov.github.io",
  guidelinesUrl: "https://www.nist.gov/disclaimer",
  rule: "The official U.S. Department of Commerce seal from the department's CommerceGov repository (NIST publishes no square symbol of its own), one colour file that reads on both light and dark.",
  checkedOn: "2026-12-08",
} as const;

/**
 * The tile of a framework no pack on this release covers. Each entry keeps the owner pages and `checkedOn` date
 * from the 2026-12-04 audit and was not re-read for a logo file on 2026-12-06.
 */
const noPackYet = "No pack ships for this framework yet, so the text tile is shown until one does.";

export const frameworkMarks: Record<string, FrameworkMark> = {
  "aicpa-soc2-security": {
    decision: "file",
    text: "SOC 2",
    owner: "American Institute of Certified Public Accountants (AICPA, part of AICPA & CIMA)",
    sourceUrl: "https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2",
    guidelinesUrl: "https://www.aicpa-cima.com/resources/download/soc-for-service-organizations-logo-guidelines-for-service-organization",
    rule: "The AICPA SOC 2 logo from AICPA & CIMA's public SOC page, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-06",
  },
  "iso-iec-27001": { ...isoLogo, decision: "file", text: "ISO 27001" },
  "iso-iec-27701": { ...isoLogo, decision: "file", text: "ISO 27701" },
  "iso-iec-42001": { ...isoLogo, decision: "file", text: "ISO 42001" },
  "iso-iec-27017": { ...isoLogo, decision: "file", text: "ISO 27017" },
  "iso-iec-27018": { ...isoLogo, decision: "file", text: "ISO 27018" },
  "eu-gdpr": { ...euLogo, decision: "file", text: "GDPR" },
  "eu-nis2": { ...euLogo, decision: "file", text: "NIS2" },
  "eu-dora": { ...euLogo, decision: "file", text: "DORA" },
  "eu-ai-act": { ...euLogo, decision: "file", text: "AI Act" },
  "eu-cra": { ...euLogo, decision: "file", text: "CRA" },
  "nist-csf": { ...nistLogo, decision: "file", text: "NIST CSF" },
  "nist-sp-800-53": { ...nistLogo, decision: "file", text: "NIST 800-53" },
  "nist-sp-800-171": { ...nistLogo, decision: "file", text: "NIST 800-171" },
  "nist-ai-rmf": { ...nistLogo, decision: "file", text: "NIST AI RMF" },
  "cmmc": {
    decision: "file",
    text: "CMMC",
    owner: "U.S. Department of Defense (DoD), Office of the Chief Information Officer",
    sourceUrl: "https://github.com/deptofdefense/code.mil.page",
    guidelinesUrl: "https://www.defense.gov/Brand-Guide/",
    rule: "The official U.S. Department of Defense seal from DoD's code.mil repository (DoD publishes no standalone CMMC logo), one colour file that reads on both light and dark.",
    checkedOn: "2026-12-07",
  },
  "fedramp": {
    decision: "file",
    text: "FedRAMP",
    owner: "U.S. General Services Administration (GSA), Federal Risk and Authorization Management Program (FedRAMP)",
    sourceUrl: "https://www.fedramp.gov/2026/",
    guidelinesUrl: "https://www.gsa.gov/reference/gsa-logo-policy",
    rule: "FedRAMP's own FR symbol from fedramp.gov/2026: black on light, white on dark.",
    checkedOn: "2026-12-07",
  },
  "cis-controls": {
    decision: "monogram",
    text: "CIS Controls",
    owner: "Center for Internet Security, Inc. (CIS)",
    sourceUrl: "not_found (logo files are not offered publicly)",
    guidelinesUrl: "https://www.cisecurity.org/cis-logos-and-trademark-use-policy",
    rule: noPackYet,
    checkedOn: "2026-12-04",
  },
  "csa-ccm": {
    decision: "monogram",
    text: "CSA CCM",
    owner: "Cloud Security Alliance (CSA)",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: noPackYet,
    checkedOn: "2026-12-04",
  },
  "pci-dss": {
    decision: "monogram",
    text: "PCI DSS",
    owner: "PCI Security Standards Council, LLC (PCI SSC)",
    sourceUrl: "https://www.pcisecuritystandards.org/brand-style-guide/",
    guidelinesUrl: "https://www.pcisecuritystandards.org/wp-content/uploads/2024/06/PCI_SSC_Public_Brand_Style_Guide.pdf",
    rule: noPackYet,
    checkedOn: "2026-12-04",
  },
  "hipaa-security-rule": {
    decision: "file",
    text: "HIPAA",
    owner: "U.S. Department of Health and Human Services (HHS)",
    sourceUrl: "https://design.cms.gov/components/logos/hhs-logo/",
    guidelinesUrl: "https://www.hhs.gov/web/policies-and-standards/web-policies/logo-seal-and-symbol-policies/index.html",
    rule: "The U.S. Department of Health and Human Services eagle symbol from the CMS Design System: HHS blue on light, white on dark.",
    checkedOn: "2026-12-07",
  },
  "ccpa-cpra": {
    decision: "file",
    text: "CCPA",
    owner: "California Privacy Protection Agency (CPPA), State of California",
    sourceUrl: "https://cppa.ca.gov/",
    guidelinesUrl: "https://www.ca.gov/legal/conditions-of-use/",
    rule: "The CPPA's own golden California padlock emblem, cut from its website's logo file on cppa.ca.gov, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-07",
  },
  "nydfs-500": {
    decision: "file",
    text: "NYDFS",
    owner: "New York State Department of Financial Services (NYDFS), State of New York",
    sourceUrl: "https://designsystem.ny.gov/components/unavheader/",
    guidelinesUrl: "https://www.dfs.ny.gov/disclaimer",
    rule: "The official New York State outline symbol, cut from the New York State Design System brand mark (shared with dfs.ny.gov): blue on light, white on dark.",
    checkedOn: "2026-12-08",
  },
  "ftc-safeguards": {
    decision: "file",
    text: "FTC",
    owner: "Federal Trade Commission (FTC)",
    sourceUrl: "https://reportfraud.ftc.gov/",
    guidelinesUrl: "https://www.ftc.gov/about-ftc/history/our-seal",
    rule: "The official Federal Trade Commission seal, cut from the agency's vector logo file on reportfraud.ftc.gov, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-07",
  },
  "uk-gdpr": {
    decision: "file",
    text: "UK GDPR",
    owner: "UK Government (Crown copyright); the regulator is the Information Commission",
    sourceUrl: "https://www.gov.uk/",
    guidelinesUrl: "https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/",
    rule: "The UK Government Tudor Crown mark from gov.uk, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-06",
  },
  "uk-cyber-essentials": {
    decision: "file",
    text: "Cyber Essentials",
    owner: "UK National Cyber Security Centre (Crown copyright), delivered by IASME as Cyber Essentials Delivery Partner",
    sourceUrl: "https://www.ncsc.gov.uk/cyberessentials/overview",
    guidelinesUrl: "https://www.ncsc.gov.uk/cyberessentials/overview",
    rule: "The NCSC Cyber Essentials symbol from ncsc.gov.uk, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-06",
  },
  "enx-tisax": {
    decision: "monogram",
    text: "TISAX",
    owner: "ENX Association",
    sourceUrl: "not_found",
    guidelinesUrl: "https://www.enx.com/tisaxgtcen.pdf",
    rule: noPackYet,
    checkedOn: "2026-12-04",
  },
  "tr-kvkk": {
    decision: "file",
    text: "KVKK",
    owner: "Kişisel Verileri Koruma Kurumu (Turkish Personal Data Protection Authority)",
    sourceUrl: "https://www.kvkk.gov.tr/",
    guidelinesUrl: "not_found",
    rule: "The authority's own emblem mark, cut from its website's logo file, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-06",
  },
  "tr-big-rehberi": {
    decision: "file",
    text: "BİG",
    owner: "Presidency of the Republic of Türkiye, Cybersecurity Presidency (Siber Güvenlik Başkanlığı), which publishes the guide",
    sourceUrl: "https://siberguvenlik.gov.tr/kurumsal-kimlik",
    guidelinesUrl: "https://cdn.siberguvenlik.gov.tr/public/kurumsal_kimlik.pdf",
    rule: "The Cybersecurity Presidency's own emblem mark, cut from its corporate identity logo files: in colour on light, in white on dark.",
    checkedOn: "2026-12-06",
  },
  "au-essential-eight": {
    decision: "file",
    text: "E8",
    owner: "Australian Signals Directorate (ASD), through the Australian Cyber Security Centre",
    sourceUrl: "https://www.cyber.gov.au/",
    guidelinesUrl: "https://www.cyber.gov.au/copyright",
    rule: "The Australian Government coat of arms crest, ASD's own mark cut from its logo files on cyber.gov.au: black on light, white on dark.",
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
    sourceUrl: "https://www.gstatic.com/images/branding/productlogos/googleg/v6/192px.svg",
    guidelinesUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    rule: "Google's own \"G\" mark, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-06",
  },
  google_cloud: {
    decision: "file",
    tile: "cloud",
    researchId: "google-cloud",
    researchDecision: "use-official-mark",
    owner: "Google LLC",
    sourceUrl: "https://www.gstatic.com/pantheon/images/welcome/supercloud.svg",
    guidelinesUrl: "https://partnermarketinghub.withgoogle.com/brands/google/branding-guidelines/how-to-show-googles-brand/",
    rule: "Google Cloud's own multicolour cloud symbol, one colour file that reads on both light and dark.",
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
    decision: "file",
    tile: "cloud",
    researchId: "azure",
    researchDecision: "use-official-mark",
    owner: "Microsoft Corporation",
    sourceUrl: "https://learn.microsoft.com/en-us/azure/architecture/icons/",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general",
    rule: "Microsoft's own Azure product icon from its Azure architecture icon set, one colour file that reads on both light and dark.",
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
    rule: "AWS's own mark: the light Architecture Icon on light, and AWS's official dark-mode brand logo from aws.amazon.com (white wordmark and orange smile on a transparent background) on dark.",
    checkedOn: "2026-12-11",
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
    rule: "Okta's own aura symbol: black on light, white on dark.",
    checkedOn: "2026-12-06",
  },
  rippling: {
    decision: "file",
    tile: "directory",
    researchId: "rippling",
    researchDecision: "use-official-mark",
    owner: "People Center, Inc. (Rippling)",
    sourceUrl: "https://www.rippling.com/en-GB/company/newsroom",
    guidelinesUrl: "not_found",
    rule: "Rippling's own three-stroke symbol, cut from its press logo file: black on light, white on dark.",
    checkedOn: "2026-12-08",
  },
  jumpcloud: {
    decision: "file",
    tile: "directory",
    researchId: "jumpcloud",
    researchDecision: "use-official-mark",
    owner: "JumpCloud, Inc.",
    sourceUrl: "https://jumpcloud.com/press",
    guidelinesUrl: "https://jumpcloud.com/legal/trademarks",
    rule: "JumpCloud's own cloud-and-people symbol from jumpcloud.com's official light and dark icon manifests: Ocean Blue on light, Sea Green on dark.",
    checkedOn: "2026-12-07",
  },
  supabase: {
    decision: "file",
    tile: "cloud",
    researchId: "supabase",
    researchDecision: "use-official-mark",
    owner: "Supabase, Inc.",
    sourceUrl: "https://supabase.com/brand-assets/supabase-icon-green-transparent.svg",
    guidelinesUrl: "https://supabase.com/brand",
    rule: "Supabase's own green icon from supabase.com/brand, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-07",
  },
  vercel: {
    decision: "file",
    tile: "cloud",
    researchId: "vercel",
    researchDecision: "use-official-mark",
    owner: "Vercel Inc.",
    sourceUrl: "https://vercel.com/geist/brands",
    guidelinesUrl: "https://vercel.com/geist/brands",
    rule: "Vercel's own triangle symbol from its Geist brands page: black on light, white on dark.",
    checkedOn: "2026-12-07",
  },
  cloudflare: {
    decision: "file",
    tile: "cloud",
    researchId: "cloudflare",
    researchDecision: "use-official-mark",
    owner: "Cloudflare, Inc.",
    sourceUrl: "https://www.cloudflare.com/press/press-kit/",
    guidelinesUrl: "https://www.cloudflare.com/brand/logo/",
    rule: "Cloudflare's own cloud symbol from cloudflare.com/logo.svg (documented on cloudflare.com/brand/logo/ and cloudflare.com/press/press-kit/), one colour file that reads on both light and dark.",
    checkedOn: "2026-12-08",
  },
  netlify: {
    decision: "file",
    tile: "cloud",
    researchId: "netlify",
    researchDecision: "use-official-mark",
    owner: "Netlify, Inc.",
    sourceUrl: "https://www.netlify.com/about/#brand-assets",
    guidelinesUrl: "https://www.netlify.com/about/#brand-assets",
    rule: "Netlify's own monogram logo from netlify.com/about/#brand-assets (netlify-logo-monogram.zip): dark ink on light, white on dark.",
    checkedOn: "2026-12-07",
  },
  heroku: {
    decision: "file",
    tile: "cloud",
    researchId: "heroku",
    researchDecision: "use-official-mark",
    owner: "Salesforce, Inc. (Heroku)",
    sourceUrl: "https://devcenter.heroku.com/articles/heroku-brand-guidelines",
    guidelinesUrl: "https://devcenter.heroku.com/articles/heroku-brand-guidelines",
    rule: "Heroku's own logo mark from its official logo kit (heroku-logos.zip): purple on light, light purple on dark.",
    checkedOn: "2026-12-07",
  },
  render: {
    decision: "file",
    tile: "cloud",
    researchId: "render",
    researchDecision: "use-official-mark",
    owner: "Render Services, Inc.",
    sourceUrl: "https://render.com/newsroom",
    guidelinesUrl: "https://render.com/newsroom (_Render-Logo-Guidelines.pdf in Render Brand Kit ZIP; Terms IP ownership: https://render.com/terms)",
    rule: "Render's own logomark from its Brand Kit on render.com/newsroom (_Render-Logo-Guidelines.pdf, updated 12.11.2023): black on light, white on dark, WCAG AA/AAA contrast on an uncluttered background with icon-width clear space (the 400×400 tight crop relies on oc-mark-slot padding and spacing for clear space).",
    checkedOn: "2026-12-08",
  },
  digitalocean: {
    decision: "file",
    tile: "cloud",
    researchId: "digitalocean",
    researchDecision: "use-official-mark",
    owner: "DigitalOcean, LLC",
    sourceUrl: "https://www.digitalocean.com/press/brand",
    guidelinesUrl: "https://www.digitalocean.com/legal/trademark-usage-guidelines",
    rule: "DigitalOcean's own icon mark from DO Logo Assets.zip on digitalocean.com/press/brand: black (#000000) on light, white (#FFFFFF) on dark.",
    checkedOn: "2026-12-08",
  },
  mongodb_atlas: {
    decision: "file",
    tile: "cloud",
    researchId: "mongodb-atlas",
    researchDecision: "use-official-mark",
    owner: "MongoDB, Inc.",
    sourceUrl: "https://www.mongodb.com/company/newsroom/brand-resources",
    guidelinesUrl: "https://www.mongodb.com/legal/trademark-usage-guidelines",
    rule: "MongoDB's own leaf logo mark from its Brand Resources page: Forest Green on light, Spring Green on dark.",
    checkedOn: "2026-12-07",
  },
  intune: {
    decision: "file",
    tile: "directory",
    researchId: "microsoft-intune",
    researchDecision: "use-official-mark",
    owner: "Microsoft Corporation",
    sourceUrl: "https://learn.microsoft.com/en-us/azure/architecture/icons/",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks",
    rule: "Microsoft's own Intune service icon from its Azure architecture icon set, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-08",
  },
  jamf_pro: {
    decision: "file",
    tile: "directory",
    researchId: "jamf-pro",
    researchDecision: "use-official-mark",
    owner: "Jamf Software, LLC",
    sourceUrl: "https://www.jamf.com/about/media-kit/",
    guidelinesUrl: "https://www.jamf.com/brand/",
    rule: "Jamf's own blue icon symbol from its media kit, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-07",
  },
  kandji: {
    decision: "file",
    tile: "directory",
    researchId: "kandji",
    researchDecision: "use-official-mark",
    owner: "Iru, Inc. (formerly Kandji, Inc.)",
    sourceUrl: "https://www.iru.com/",
    guidelinesUrl: "https://www.iru.com/legal/terms-of-service",
    rule: "Iru's official vector Aurelia emblem from iru.com (iru-logomark.svg): dark ink (#0C0C29) on light, white (#FFFFFF) on dark.",
    checkedOn: "2026-12-11",
  },
  azure_devops: {
    decision: "file",
    tile: "code",
    researchId: "azure-devops",
    researchDecision: "use-official-mark",
    owner: "Microsoft Corporation",
    sourceUrl: "https://learn.microsoft.com/en-us/azure/architecture/icons/",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks",
    rule: "Microsoft's own Azure DevOps service icon from its Azure architecture icon set (V25), one colour file that reads on both light and dark.",
    checkedOn: "2026-12-08",
  },
  bitbucket: {
    decision: "file",
    tile: "code",
    researchId: "bitbucket",
    researchDecision: "use-official-mark",
    owner: "Atlassian Pty Ltd",
    sourceUrl: "https://atlassian.design/foundations/logos",
    guidelinesUrl: "https://atlassian.design/foundations/logos",
    rule: "Atlassian's official standalone Bitbucket_icon.svg from Atlassian Design System (bitbucket_app.zip on atlassian.design/foundations/logos), one colour file that reads on both light and dark.",
    checkedOn: "2026-12-08",
  },
  gitlab: {
    decision: "file",
    tile: "code",
    researchId: "gitlab",
    researchDecision: "use-official-mark",
    owner: "GitLab Inc.",
    sourceUrl: "https://about.gitlab.com/press/press-kit/",
    guidelinesUrl: "https://design.gitlab.com/brand-logo/core-logo/",
    rule: "GitLab's full-colour Tanuki logomark (tight-framed SVG from about.gitlab.com matching press-kit gitlab-logo-500-rgb.svg), one colour file that reads on both light and dark.",
    checkedOn: "2026-12-08",
  },
  crowdstrike_falcon: {
    decision: "file",
    tile: "directory",
    researchId: "crowdstrike-falcon",
    researchDecision: "use-official-mark",
    owner: "CrowdStrike, Inc.",
    sourceUrl: "https://www.crowdstrike.com/",
    guidelinesUrl: "https://www.crowdstrike.com/en-us/legal/website-terms-of-use/",
    rule: "CrowdStrike's own Falcon emblem from crowdstrike.com (CS_Logo_Falcon.svg): black on light, white on dark.",
    checkedOn: "2026-12-08",
  },
  microsoft_defender_endpoint: {
    decision: "file",
    tile: "directory",
    researchId: "microsoft-defender-endpoint",
    researchDecision: "use-official-mark",
    owner: "Microsoft Corporation",
    sourceUrl: "https://www.microsoft.com/en-us/security/business/microsoft-defender",
    guidelinesUrl: "https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general",
    rule: "Microsoft's own Defender shield icon from microsoft.com/en-us/security/business/microsoft-defender, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-08",
  },
  datadog: {
    decision: "file",
    tile: "cloud",
    researchId: "datadog",
    researchDecision: "use-official-mark",
    owner: "Datadog, Inc.",
    sourceUrl: "https://www.datadoghq.com/about/press/",
    guidelinesUrl: "https://www.datadoghq.com/about/press/",
    rule: "Datadog's own Bits icon SVG from Datadog's official press kit (Logo_Assets.zip): purple RGB icon on light, solid white icon on dark.",
    checkedOn: "2026-12-08",
  },
  knowbe4: {
    decision: "file",
    tile: "directory",
    researchId: "knowbe4",
    researchDecision: "use-official-mark",
    owner: "KnowBe4, Inc.",
    sourceUrl: "https://www.knowbe4.com/",
    guidelinesUrl: "https://www.knowbe4.com/legal/website-terms-of-use",
    rule: "KnowBe4's own orange circular-arrow emblem, cut from its official website logo file on knowbe4.com, one colour file that reads on both light and dark.",
    checkedOn: "2026-12-09",
  },
  onepassword: {
    decision: "file",
    tile: "directory",
    researchId: "1password",
    researchDecision: "use-official-mark",
    owner: "AgileBits Inc. (d/b/a 1Password)",
    sourceUrl: "https://1password.com/press",
    guidelinesUrl: "https://1password.com/press",
    rule: "1Password's own keyhole symbol from 1password.com's official light and dark icon files: #303136 on light, #FFFEFB on dark.",
    checkedOn: "2026-12-08",
  },
  pagerduty: {
    decision: "file",
    tile: "cloud",
    researchId: "pagerduty",
    researchDecision: "use-official-mark",
    owner: "PagerDuty, Inc.",
    sourceUrl: "https://docs.pagerduty.com/icon.svg",
    guidelinesUrl: "https://www.pagerduty.com/terms-of-service/",
    rule: "PagerDuty's official square icon from docs.pagerduty.com/icon.svg (#04ac38 green mark with white P), one colour file that reads on both light and dark.",
    checkedOn: "2026-12-09",
  },
  bamboohr: {
    decision: "file",
    tile: "directory",
    researchId: "bamboohr",
    researchDecision: "use-official-mark",
    owner: "Bamboo HR LLC",
    sourceUrl: "https://documentation.bamboohr.com/",
    guidelinesUrl: "not_found",
    rule: "BambooHR's own green leaf-and-b icon from documentation.bamboohr.com, one colour file with transparent corners that reads on both light and dark.",
    checkedOn: "2026-12-08",
  },
  deel: {
    decision: "file",
    tile: "directory",
    researchId: "deel",
    researchDecision: "use-official-mark",
    owner: "Deel Inc.",
    sourceUrl: "https://www.deel.com/",
    guidelinesUrl: "not_found",
    rule: "Deel's own d. symbol cut from its official light and dark SVG logos on deel.com: dark ink (#1B1B1B) on light, white (#FFFFFF) on dark.",
    checkedOn: "2026-12-08",
  },
  jira: {
    decision: "file",
    tile: "code",
    researchId: "jira",
    researchDecision: "use-official-mark",
    owner: "Atlassian Pty Ltd",
    sourceUrl: "https://atlassian.design/foundations/logos",
    guidelinesUrl: "https://atlassian.design/foundations/logos",
    rule: "Atlassian's official standalone Jira_icon.svg from Atlassian Design System (jira_app.zip on atlassian.design/foundations/logos), one colour file that reads on both light and dark.",
    checkedOn: "2026-12-09",
  },
  linear: {
    decision: "file",
    tile: "code",
    researchId: "linear",
    researchDecision: "use-official-mark",
    owner: "Linear Orbit, Inc.",
    sourceUrl: "https://linear.app/brand",
    guidelinesUrl: "https://linear.app/brand",
    rule: "Linear's official standalone logomark from linear.app/brand (Linear-Brand-Assets.zip): dark ink (#222326) on light, white (#FFFFFF) on dark.",
    checkedOn: "2026-12-09",
  },
  snyk: {
    decision: "file",
    tile: "code",
    researchId: "snyk",
    researchDecision: "use-official-mark",
    owner: "Snyk Limited",
    sourceUrl: "https://app.snyk.io/login",
    guidelinesUrl: "https://snyk.io/policies/terms-of-service/",
    rule: "Snyk's official Patch shield emblem from app.snyk.io's icon asset, one full-colour file with white outline and transparent corners that reads on both light and dark.",
    checkedOn: "2026-12-09",
  },
  people_joins: {
    decision: "tile",
    tile: "directory",
    researchId: "people-joins",
    researchDecision: "name-only",
    owner: "none (no external brand)",
    sourceUrl: "not_found",
    guidelinesUrl: "not_found",
    rule: "People joins combines the workspace's own HR roster with operator-uploaded screening and training exports; there is no third-party brand to show.",
    checkedOn: "2026-12-10",
  },
};

/**
 * Starter-catalog vendors that ship an owner's square symbol outside the connector set. Connector-backed catalog
 * vendors reuse their entry in `connectorMarks`.
 */
export const vendorMarks: Record<string, VendorMark> = {
  posthog: {
    decision: "file",
    owner: "PostHog, Inc.",
    sourceUrl: "https://brand.posthog.com/logo",
    guidelinesUrl: "https://brand.posthog.com/logo#using-the-logo",
    rule: "PostHog's square logomark from brand.posthog.com: full-colour on light, solid white on dark.",
    checkedOn: "2026-12-08",
  },
  sentry: {
    decision: "file",
    owner: "Functional Software, Inc. (Sentry)",
    sourceUrl: "https://sentry.io/branding/",
    guidelinesUrl: "https://live.standards.site/sentry",
    rule: "Sentry's glyph from sentry.io/branding/ with transparent background: dark (#181225) on light, white (#ffffff) on dark.",
    checkedOn: "2026-12-08",
  },
  resend: {
    decision: "file",
    owner: "Plus Five Five, Inc. (Resend)",
    sourceUrl: "https://resend.com/brand",
    guidelinesUrl: "https://resend.com/brand",
    rule: "Resend's square icon from resend.com/brand: black on light, white on dark.",
    checkedOn: "2026-12-08",
  },
};

/**
 * External scanners whose reports Open Compliance imports outside the live connector set.
 */
export const scannerMarks: Record<string, ScannerMark> = {
  prowler: {
    decision: "file",
    owner: "Prowler Cloud, Inc. (prowler-cloud/prowler)",
    sourceUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/ui/components/icons/prowler/ProwlerIcons.tsx",
    guidelinesUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/LICENSE (Apache-2.0 section 6 reserves trademarks; official light #0C0A09 and dark #FFFFFF colours from ui/public/logos/prowler-cloud-{light,dark}.svg)",
    rule: "Prowler's own ProwlerShort monogram from prowler-cloud/prowler 5.54.0 ProwlerIcons.tsx: dark ink (#0C0A09) on light, white (#FFFFFF) on dark.",
    checkedOn: "2026-12-08",
  },
};

/** One `markAssets` entry: the file as its owner published it, with the owner's pages and the day they were read taken from the decision it belongs to. */
function assetOf(
  kind: MarkKind,
  id: string,
  decision: Provenance,
  file: string,
  theme: MarkAsset["theme"],
  width: number,
  height: number,
  sourceUrl = decision.sourceUrl,
): MarkAsset {
  const { owner, guidelinesUrl, rule, checkedOn } = decision;
  return { file, kind, id, theme, width, height, owner, sourceUrl, guidelinesUrl, rule, checkedOn };
}

/** The files in `./assets`, one entry per mark file. Standards from the same owner (ISO, EU, NIST) may share one file. `marks.spec.ts` fails on a file without an entry or an entry without a file. */
export const markAssets: MarkAsset[] = [
  assetOf("connector", "github", connectorMarks.github, "github-invertocat-black.svg", "light", 98, 96),
  assetOf("connector", "github", connectorMarks.github, "github-invertocat-white.svg", "dark", 98, 96),
  assetOf("connector", "google_workspace", connectorMarks.google_workspace, "google-workspace.svg", "any", 192, 192),
  assetOf("connector", "google_cloud", connectorMarks.google_cloud, "google-cloud.svg", "any", 97.75, 78.62),
  assetOf("connector", "slack", connectorMarks.slack, "slack.svg", "any", 54, 54),
  assetOf("connector", "azure", connectorMarks.azure, "azure.svg", "any", 18, 18),
  assetOf("connector", "aws", connectorMarks.aws, "aws-light.svg", "light", 40, 40),
  assetOf("connector", "aws", connectorMarks.aws, "aws-dark.svg", "dark", 477.88, 295.8, "https://aws.amazon.com/"),
  assetOf("connector", "entra", connectorMarks.entra, "entra.svg", "any", 18, 18),
  assetOf("connector", "okta", connectorMarks.okta, "okta-light.svg", "light", 674, 674, "https://developer.okta.com/"),
  assetOf("connector", "okta", connectorMarks.okta, "okta-dark.svg", "dark", 33.01, 33.01, "https://www.okta.com/newsroom/"),
  assetOf("connector", "rippling", connectorMarks.rippling, "rippling-light.svg", "light", 150.72, 114),
  assetOf("connector", "rippling", connectorMarks.rippling, "rippling-dark.svg", "dark", 150.72, 114),
  assetOf("connector", "jumpcloud", connectorMarks.jumpcloud, "jumpcloud-light.png", "light", 192, 192, "https://jumpcloud.com/wp-content/themes/jumpcloud/assets/images/favicons/android-icon-192x192-light.png"),
  assetOf("connector", "jumpcloud", connectorMarks.jumpcloud, "jumpcloud-dark.png", "dark", 192, 192, "https://jumpcloud.com/wp-content/themes/jumpcloud/assets/images/favicons/android-icon-192x192-dark.png"),
  assetOf("connector", "supabase", connectorMarks.supabase, "supabase.svg", "any", 109, 113),
  assetOf("connector", "vercel", connectorMarks.vercel, "vercel-light.svg", "light", 115, 100, "https://vercel.com/geist/brands/assets/vercel-symbol-black.svg"),
  assetOf("connector", "vercel", connectorMarks.vercel, "vercel-dark.svg", "dark", 115, 100, "https://vercel.com/geist/brands/assets/vercel-symbol-white.svg"),
  assetOf("connector", "cloudflare", connectorMarks.cloudflare, "cloudflare.svg", "any", 341, 156, "https://www.cloudflare.com/logo.svg"),
  assetOf("connector", "netlify", connectorMarks.netlify, "netlify-light.svg", "light", 365, 361),
  assetOf("connector", "netlify", connectorMarks.netlify, "netlify-dark.svg", "dark", 365, 361),
  assetOf("connector", "heroku", connectorMarks.heroku, "heroku-light.svg", "light", 113.3, 125.89),
  assetOf("connector", "heroku", connectorMarks.heroku, "heroku-dark.svg", "dark", 113.3, 125.89),
  assetOf("connector", "render", connectorMarks.render, "render-light.svg", "light", 400, 400),
  assetOf("connector", "render", connectorMarks.render, "render-dark.svg", "dark", 400, 400),
  assetOf("connector", "digitalocean", connectorMarks.digitalocean, "digitalocean-light.svg", "light", 72.8, 72.8),
  assetOf("connector", "digitalocean", connectorMarks.digitalocean, "digitalocean-dark.svg", "dark", 72.8, 72.8),
  assetOf("connector", "mongodb_atlas", connectorMarks.mongodb_atlas, "mongodb-atlas-light.svg", "light", 51.56, 111.39),
  assetOf("connector", "mongodb_atlas", connectorMarks.mongodb_atlas, "mongodb-atlas-dark.svg", "dark", 51.56, 111.39),
  assetOf("connector", "intune", connectorMarks.intune, "intune.svg", "any", 18, 18),
  assetOf("connector", "jamf_pro", connectorMarks.jamf_pro, "jamf-pro.svg", "any", 43, 42),
  assetOf("connector", "kandji", connectorMarks.kandji, "kandji-light.svg", "light", 37, 40, "https://www.iru.com/hubfs/raw_assets/public/iru-canvas/hp3-chrome/assets/iru-logomark.svg"),
  assetOf("connector", "kandji", connectorMarks.kandji, "kandji-dark.svg", "dark", 37, 40, "https://www.iru.com/hubfs/assets/favicons/favicon.svg?v=2"),
  assetOf("connector", "azure_devops", connectorMarks.azure_devops, "azure-devops.svg", "any", 18, 18),
  assetOf("connector", "bitbucket", connectorMarks.bitbucket, "bitbucket.svg", "any", 48, 48),
  assetOf("connector", "gitlab", connectorMarks.gitlab, "gitlab.svg", "any", 32, 32, "https://about.gitlab.com/"),
  assetOf("connector", "crowdstrike_falcon", connectorMarks.crowdstrike_falcon, "crowdstrike-falcon-light.svg", "light", 31, 24, "https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/images/graphics-and-illustrations/marketplace/CS_Logo_Falcon.svg"),
  assetOf("connector", "crowdstrike_falcon", connectorMarks.crowdstrike_falcon, "crowdstrike-falcon-dark.svg", "dark", 31, 24, "https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/images/graphics-and-illustrations/marketplace/CS_Logo_Falcon.svg"),
  assetOf("connector", "microsoft_defender_endpoint", connectorMarks.microsoft_defender_endpoint, "microsoft-defender.svg", "any", 24, 24, "https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/3568520-SCI-Microsoft-Defender"),
  assetOf("connector", "datadog", connectorMarks.datadog, "datadog-light.svg", "light", 800.55, 856.85, "https://corp.dd-static.net/zip/Logo_Assets.zip"),
  assetOf("connector", "datadog", connectorMarks.datadog, "datadog-dark.svg", "dark", 800.5, 907.77, "https://corp.dd-static.net/zip/Logo_Assets.zip"),
  assetOf("connector", "knowbe4", connectorMarks.knowbe4, "knowbe4.svg", "any", 62.86, 60.49, "https://www.knowbe4.com/hubfs/knowbe4-logo-blk-orange-cropped-rgb_fixed.svg"),
  assetOf("connector", "onepassword", connectorMarks.onepassword, "onepassword-light.svg", "light", 32, 32, "https://1password.com/favicon/icon-v2.svg"),
  assetOf("connector", "onepassword", connectorMarks.onepassword, "onepassword-dark.svg", "dark", 32, 32, "https://1password.com/favicon/icon-v2-light.svg"),
  assetOf("connector", "pagerduty", connectorMarks.pagerduty, "pagerduty.svg", "any", 450, 450),
  assetOf("connector", "bamboohr", connectorMarks.bamboohr, "bamboohr.png", "any", 252, 252, "https://files.readme.io/35262e9-bamboohricon.png"),
  assetOf("connector", "deel", connectorMarks.deel, "deel-light.svg", "light", 28.92, 26.42, "https://website-media.deel.com/logo_revamp_164ddaed0c.svg"),
  assetOf("connector", "deel", connectorMarks.deel, "deel-dark.svg", "dark", 28.92, 26.42, "https://website-media.deel.com/logo_revamp_white_3237bd2303.svg"),
  assetOf("connector", "jira", connectorMarks.jira, "jira.svg", "any", 48, 48),
  assetOf("connector", "linear", connectorMarks.linear, "linear-light.svg", "light", 100, 100),
  assetOf("connector", "linear", connectorMarks.linear, "linear-dark.svg", "dark", 100, 100),
  assetOf("connector", "snyk", connectorMarks.snyk, "snyk.png", "any", 192, 192, "https://res.cloudinary.com/snyk/image/upload/v1468845142/favicon/android-chrome.png"),
  assetOf("framework", "aicpa-soc2-security", frameworkMarks["aicpa-soc2-security"]!, "aicpa-soc2.png", "any", 140, 140),
  assetOf("framework", "iso-iec-27001", frameworkMarks["iso-iec-27001"]!, "iso.png", "any", 152, 152),
  assetOf("framework", "iso-iec-27701", frameworkMarks["iso-iec-27701"]!, "iso.png", "any", 152, 152),
  assetOf("framework", "iso-iec-42001", frameworkMarks["iso-iec-42001"]!, "iso.png", "any", 152, 152),
  assetOf("framework", "iso-iec-27017", frameworkMarks["iso-iec-27017"]!, "iso.png", "any", 152, 152),
  assetOf("framework", "iso-iec-27018", frameworkMarks["iso-iec-27018"]!, "iso.png", "any", 152, 152),
  assetOf("framework", "eu-gdpr", frameworkMarks["eu-gdpr"]!, "eu-emblem.svg", "any", 294.94, 200.41),
  assetOf("framework", "eu-nis2", frameworkMarks["eu-nis2"]!, "eu-emblem.svg", "any", 294.94, 200.41),
  assetOf("framework", "eu-dora", frameworkMarks["eu-dora"]!, "eu-emblem.svg", "any", 294.94, 200.41),
  assetOf("framework", "eu-ai-act", frameworkMarks["eu-ai-act"]!, "eu-emblem.svg", "any", 294.94, 200.41),
  assetOf("framework", "eu-cra", frameworkMarks["eu-cra"]!, "eu-emblem.svg", "any", 294.94, 200.41),
  assetOf("framework", "tr-kvkk", frameworkMarks["tr-kvkk"]!, "kvkk.png", "any", 285, 216),
  assetOf("framework", "tr-big-rehberi", frameworkMarks["tr-big-rehberi"]!, "tr-big-rehberi-light.svg", "light", 370.72, 370.71),
  assetOf("framework", "tr-big-rehberi", frameworkMarks["tr-big-rehberi"]!, "tr-big-rehberi-dark.svg", "dark", 373.51, 371.55),
  assetOf("framework", "au-essential-eight", frameworkMarks["au-essential-eight"]!, "asd-light.png", "light", 284, 208, "https://www.cyber.gov.au/irap"),
  assetOf("framework", "au-essential-eight", frameworkMarks["au-essential-eight"]!, "asd-dark.svg", "dark", 69.24, 51.79, "https://www.cyber.gov.au/"),
  assetOf("framework", "uk-gdpr", frameworkMarks["uk-gdpr"]!, "uk-gdpr.svg", "any", 32, 32),
  assetOf("framework", "uk-cyber-essentials", frameworkMarks["uk-cyber-essentials"]!, "uk-cyber-essentials.svg", "any", 88, 68),
  assetOf("framework", "nist-csf", frameworkMarks["nist-csf"]!, "doc-seal.png", "any", 300, 300),
  assetOf("framework", "nist-sp-800-53", frameworkMarks["nist-sp-800-53"]!, "doc-seal.png", "any", 300, 300),
  assetOf("framework", "nist-sp-800-171", frameworkMarks["nist-sp-800-171"]!, "doc-seal.png", "any", 300, 300),
  assetOf("framework", "nist-ai-rmf", frameworkMarks["nist-ai-rmf"]!, "doc-seal.png", "any", 300, 300),
  assetOf("framework", "cmmc", frameworkMarks["cmmc"]!, "dod-seal.png", "any", 200, 200),
  assetOf("framework", "fedramp", frameworkMarks["fedramp"]!, "fedramp-light.png", "light", 2048, 1499),
  assetOf("framework", "fedramp", frameworkMarks["fedramp"]!, "fedramp-dark.png", "dark", 2048, 1499),
  assetOf("framework", "hipaa-security-rule", frameworkMarks["hipaa-security-rule"]!, "hhs-light.svg", "light", 252, 252),
  assetOf("framework", "hipaa-security-rule", frameworkMarks["hipaa-security-rule"]!, "hhs-dark.svg", "dark", 252, 252),
  assetOf("framework", "ccpa-cpra", frameworkMarks["ccpa-cpra"]!, "cppa.png", "any", 116, 181),
  assetOf("framework", "nydfs-500", frameworkMarks["nydfs-500"]!, "nys-light.svg", "light", 69.28, 55.01, "https://designsystem.ny.gov/components/unavheader/"),
  assetOf("framework", "nydfs-500", frameworkMarks["nydfs-500"]!, "nys-dark.svg", "dark", 69.28, 55.01, "https://designsystem.ny.gov/components/unavfooter/"),
  assetOf("framework", "ftc-safeguards", frameworkMarks["ftc-safeguards"]!, "ftc.svg", "any", 104, 104),
  assetOf("vendor", "posthog", vendorMarks.posthog!, "posthog-light.svg", "light", 65, 65, "https://brand.posthog.com/logo/posthog-logomark-square.svg"),
  assetOf("vendor", "posthog", vendorMarks.posthog!, "posthog-dark.svg", "dark", 65, 65, "https://brand.posthog.com/logo/posthog-logomark-square-white.svg"),
  assetOf("vendor", "sentry", vendorMarks.sentry!, "sentry-light.svg", "light", 30.682, 27),
  assetOf("vendor", "sentry", vendorMarks.sentry!, "sentry-dark.svg", "dark", 30.682, 27),
  assetOf("vendor", "resend", vendorMarks.resend!, "resend-light.svg", "light", 1800, 1800, "https://cdn.resend.com/brand/resend-icon-black.svg"),
  assetOf("vendor", "resend", vendorMarks.resend!, "resend-dark.svg", "dark", 1800, 1800, "https://cdn.resend.com/brand/resend-icon-white.svg"),
  assetOf("scanner", "prowler", scannerMarks.prowler!, "prowler-light.svg", "light", 432.08, 396.77),
  assetOf("scanner", "prowler", scannerMarks.prowler!, "prowler-dark.svg", "dark", 432.08, 396.77),
];
