import { i18n } from "../i18n";
import { translate } from "./labels";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { vendorMarks, type MarkRef } from "../ui/marks/manifest";
import {
  listVendors,
  type CatalogVendor,
  type Vendor,
  type VendorCategory,
  type VendorQuery,
} from "./transport";

/** The category names the catalog's 14 category tokens stand for. */
export const categoryLabels: Record<VendorCategory, string> = {
  get "ai-providers"() { return translate("aiProviders"); },
  get "analytics-and-product"() { return translate("analyticsAndProduct"); },
  get "cloud-infrastructure"() { return translate("cloudInfrastructure"); },
  get "communication-and-email-delivery"() { return translate("communicationAndEmailDelivery"); },
  get "crm-support-and-marketing"() { return translate("crmSupportAndMarketing"); },
  get "data-and-databases"() { return translate("dataAndDatabases"); },
  get "developer-and-code"() { return translate("developerAndCode"); },
  get "e-signature-and-documents"() { return translate("eSignatureAndDocuments"); },
  get "identity-and-access"() { return translate("identityAndAccess"); },
  get "monitoring-and-incident"() { return translate("monitoringAndIncident"); },
  get "payments-and-finance"() { return translate("paymentsAndFinance"); },
  get "people-hr-and-recruiting"() { return translate("peopleHRAndRecruiting"); },
  get "productivity-and-collaboration"() { return translate("productivityAndCollaboration"); },
  get "security-and-endpoint"() { return translate("securityAndEndpoint"); },
};

/** How an operator obtains a stated certification, in the words the catalog's own access values name. */
export const certificationAccessLabels = {
  get public() { return translate("public"); },
  get "trust-portal"() { return translate("trustPortal"); },
  get "on-request"() { return translate("onRequest"); },
  get gated() { return translate("signInOrNDARequired"); },
} as const;

/** The connector whose mark a catalog vendor shares, by catalog ID. */
const connectorMarkIds: Readonly<Record<string, string>> = {
  github: "github",
  slack: "slack",
  "google-workspace": "google_workspace",
  "google-cloud": "google_cloud",
  "microsoft-azure": "azure",
  "amazon-web-services": "aws",
  "microsoft-entra-id": "entra",
  okta: "okta",
  clerk: "clerk",
  doppler: "doppler",
  rippling: "rippling",
  jumpcloud: "jumpcloud",
  supabase: "supabase",
  vercel: "vercel",
  cloudflare: "cloudflare",
  netlify: "netlify",
  render: "render",
  digitalocean: "digitalocean",
  "mongodb-atlas": "mongodb_atlas",
  "microsoft-intune": "intune",
  jamf: "jamf_pro",
  kandji: "kandji",
  "azure-devops": "azure_devops",
  bitbucket: "bitbucket",
  gitlab: "gitlab",
  crowdstrike: "crowdstrike_falcon",
  "microsoft-defender-for-endpoint": "microsoft_defender_endpoint",
  datadog: "datadog",
  knowbe4: "knowbe4",
  "1password": "onepassword",
  pagerduty: "pagerduty",
  bamboohr: "bamboohr",
  deel: "deel",
  atlassian: "jira",
  linear: "linear",
  snyk: "snyk",
  sophos: "sophos_central",
  snowflake: "snowflake",
  tenable: "tenable_vm",
  qualys: "qualys_vmdr",
};

/**
 * The mark for a catalog vendor ID, or `null` when the manifest carries no logo for it. Checks connector-backed
 * catalog vendors first, then standalone vendor marks. A vendor with no mark shows no placeholder.
 */
export function vendorMark(catalogVendorId: string | null | undefined): MarkRef | null {
  if (!catalogVendorId) return null;
  const id = catalogVendorId.trim().toLowerCase();
  if (!id) return null;
  if (Object.hasOwn(connectorMarkIds, id)) return { kind: "connector", id: connectorMarkIds[id]! };
  if (Object.hasOwn(vendorMarks, id)) return { kind: "vendor", id };
  return null;
}

export function catalogMark(vendor: Pick<CatalogVendor, "id">): MarkRef | null {
  return vendorMark(vendor.id);
}

/** A lowercase token as a sentence: `employee-personal-data` reads `Employee personal data`. */
export function sentenceFromToken(token: string): string {
  const words = token.replace(/-/g, " ");
  return translate(token, { defaultValue: words.charAt(0).toUpperCase() + words.slice(1) });
}

/** The name of a country by its two-letter code; a code the runtime does not know stays as the code. */
export function countryName(code: string): string {
  try {
    return new Intl.DisplayNames([i18n.language], { type: "region" }).of(code) ?? code;
  } catch {
    return code;
  }
}

/** The register's limits as the server keeps them: a text up to `TEXT_MAX` characters, a title up to `TITLE_MAX`. */
export { TEXT_MAX, TITLE_MAX } from "../shared/limits";

/** The characters in a text, as the server counts them. */
export const characterCount = codePointLength;

/**
 * An https link the register and the catalog's entries take, as the server checks it: written out as `https://` and
 * a host, no credentials, no whitespace or control character, and at most `TEXT_MAX` characters. `new URL` alone also
 * takes `https:host`, `https:/path`, `https:\path`, `https:///host` and `https://@host`, which a browser shows as a
 * path on the page the link is on.
 */
export function isHttpsLink(href: string): boolean {
  if (characterCount(href) > TEXT_MAX || /[\s\p{Cc}]/u.test(href)) return false;
  const authority = /^https:\/\/([^/\\?#]*)/i.exec(href)?.[1];
  if (!authority || authority.includes("@")) return false;
  try {
    const url = new URL(href);
    return url.protocol === "https:" && url.hostname !== "" && url.username === "" && url.password === "";
  } catch {
    return false;
  }
}

/** A catalog link the form may take, or empty. */
function linkOrEmpty(href: string | null): string {
  return href && isHttpsLink(href) ? href : "";
}

/** Whether two valid https links name the same page after normalizing scheme, host and trailing slashes. */
function sameHttpsLink(a: string, b: string): boolean {
  if (!a || !b) return false;
  if (a === b) return true;
  try {
    const first = new URL(a);
    const second = new URL(b);
    return first.origin === second.origin
      && first.pathname.replace(/\/+$/, "") === second.pathname.replace(/\/+$/, "")
      && first.search === second.search
      && first.hash === second.hash;
  } catch {
    return false;
  }
}

/** The display country of one catalog legal entity, or empty when none is stated. */
export function entityCountryName(entity: CatalogVendor["legalEntities"][number] | undefined): string {
  const code = entity?.country?.trim().toUpperCase() ?? "";
  return code ? countryName(code) : "";
}

/**
 * What picking a vendor puts in the form: its name, its service, the chosen legal entity (defaulting to the first)
 * and that entity's country, its website, trust page, security page (when distinct from the trust page) and
 * subprocessor list links. When the chosen entity names no country, the country stays empty for the operator.
 * The agreement link is not filled: a link counts as the vendor's agreement only once the operator has typed or
 * confirmed it, so the form offers the catalog's link (`catalogAgreementLink`) instead.
 */
export function catalogFill(vendor: CatalogVendor, entityIndex = 0) {
  const entity = vendor.legalEntities[entityIndex] ?? vendor.legalEntities[0];
  const trustPageUrl = linkOrEmpty(vendor.trustPageUrl);
  const securityPageUrl = linkOrEmpty(vendor.securityPageUrl);
  return {
    name: vendor.name,
    service: vendor.service,
    country: entityCountryName(entity),
    legalEntity: entity?.name ?? "",
    website: linkOrEmpty(vendor.website),
    trustPageUrl,
    securityPageUrl: sameHttpsLink(trustPageUrl, securityPageUrl) ? "" : securityPageUrl,
    subprocessorsUrl: linkOrEmpty(vendor.subprocessorsUrl),
  };
}

/** The agreement link the catalog publishes for a vendor when the form may take it, or empty. It is offered, never filled. */
export function catalogAgreementLink(vendor: CatalogVendor): string {
  return linkOrEmpty(vendor.dpaUrl);
}

/**
 * The names of the companies catalog vendors belong to that are not catalog vendors themselves, by the `parent` ID
 * the catalog gives them.
 */
const parentCompanyNames: Readonly<Record<string, string>> = {
  activecampaign: "ActiveCampaign",
  adobe: "Adobe",
  cisco: "Cisco",
  contentsquare: "Contentsquare",
  docker: "Docker",
  employ: "Employ",
  ericsson: "Ericsson",
  "first-advantage": "First Advantage",
  ibm: "IBM",
  intuit: "Intuit",
  ltg: "LTG",
  microsoft: "Microsoft",
  "one-identity": "One Identity",
  paychex: "Paychex",
};

/** The name of the company a catalog vendor belongs to, or `null` when it names none the catalog knows. */
export function parentName(parent: string | null, vendors: readonly CatalogVendor[]): string | null {
  if (!parent) return null;
  return vendors.find((entry) => entry.id === parent)?.name ?? parentCompanyNames[parent] ?? null;
}

/**
 * The vendors of the catalog that match a search: names that start with it first, then names that contain it, then
 * vendors whose service or category does. Each group is in alphabetical order.
 */
export function searchCatalog(vendors: readonly CatalogVendor[], query: string): CatalogVendor[] {
  const text = query.trim().toLowerCase();
  const sorted = [...vendors].sort((a, b) => a.name.localeCompare(b.name));
  if (text === "") return sorted;
  const starts = sorted.filter((vendor) => vendor.name.toLowerCase().startsWith(text));
  const contains = sorted.filter((vendor) => !starts.includes(vendor) && vendor.name.toLowerCase().includes(text));
  const describes = sorted.filter((vendor) => !starts.includes(vendor) && !contains.includes(vendor)
    && (vendor.service.toLowerCase().includes(text) || (categoryLabels[vendor.category] ?? "").toLowerCase().includes(text)));
  return [...starts, ...contains, ...describes];
}

function sameName(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

function sameCatalogId(a: string | null | undefined, b: string): boolean {
  return typeof a === "string" && a.trim().toLowerCase() === b.trim().toLowerCase();
}

async function scanVendors(
  query: VendorQuery,
  match: (vendor: Vendor) => boolean,
  signal: AbortSignal,
): Promise<Vendor | null> {
  const seen = new Set<string>();
  let before: string | null = null;
  for (;;) {
    const page = await listVendors(query, before, signal);
    const found = page.vendors.find(match);
    if (found) return found;
    if (!page.nextBefore) return null;
    // A cursor the register gave before would read the same pages again: the answer cannot be trusted.
    if (seen.has(page.nextBefore)) throw new Error("The register repeated a page cursor.");
    seen.add(page.nextBefore);
    before = page.nextBefore;
  }
}

/** The register's vendor other than `exceptId` that is still on the register and already linked to this catalog entry, or `null`. */
export async function findLinkedVendor(catalogVendorId: string, exceptId: string, signal: AbortSignal): Promise<Vendor | null> {
  return scanVendors(
    { view: "all", search: "", catalogVendorId },
    (entry) => entry.id !== exceptId && entry.status !== "ended" && sameCatalogId(entry.catalogVendorId, catalogVendorId),
    signal,
  );
}

/**
 * The register's vendor that matches this catalog entry and is still on the register, or `null`. Checks the stored
 * catalog ID first so a vendor renamed in the register is still recognised, then falls back to exact-name matching for
 * records created without one. An ended vendor does not count, and the operator may add the vendor again.
 */
export async function findRegisteredVendor(
  vendor: Pick<CatalogVendor, "id" | "name">,
  signal: AbortSignal,
): Promise<Vendor | null> {
  const byCatalogId = await scanVendors(
    { view: "all", search: "", catalogVendorId: vendor.id },
    (entry) => entry.status !== "ended" && sameCatalogId(entry.catalogVendorId, vendor.id),
    signal,
  );
  if (byCatalogId) return byCatalogId;
  return scanVendors(
    { view: "all", search: vendor.name },
    (entry) => entry.status !== "ended" && entry.catalogVendorId === null && sameName(entry.name, vendor.name),
    signal,
  );
}
