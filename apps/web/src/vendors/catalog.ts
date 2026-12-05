import type { MarkRef } from "../ui/marks/manifest";
import {
  listVendors,
  type CatalogVendor,
  type Vendor,
  type VendorCategory,
} from "./transport";

/** The category names the catalog's 14 category tokens stand for. */
export const categoryLabels: Record<VendorCategory, string> = {
  "ai-providers": "AI providers",
  "analytics-and-product": "Analytics and product",
  "cloud-infrastructure": "Cloud infrastructure",
  "communication-and-email-delivery": "Communication and email delivery",
  "crm-support-and-marketing": "CRM, support and marketing",
  "data-and-databases": "Data and databases",
  "developer-and-code": "Developer and code",
  "e-signature-and-documents": "E-signature and documents",
  "identity-and-access": "Identity and access",
  "monitoring-and-incident": "Monitoring and incident",
  "payments-and-finance": "Payments and finance",
  "people-hr-and-recruiting": "People, HR and recruiting",
  "productivity-and-collaboration": "Productivity and collaboration",
  "security-and-endpoint": "Security and endpoint",
};

/** How an operator obtains a stated certification, in the words the catalog's own access values name. */
export const certificationAccessLabels = {
  public: "Public",
  "trust-portal": "Trust portal",
  "on-request": "On request",
  gated: "Gated",
} as const;

/** The connector whose mark a catalog vendor shares, by catalog ID. A vendor with no connector has no mark. */
const connectorMarkIds: Readonly<Record<string, string>> = {
  github: "github",
  slack: "slack",
  "google-workspace": "google_workspace",
  "google-cloud": "google_cloud",
  "microsoft-azure": "azure",
  "amazon-web-services": "aws",
  "microsoft-entra-id": "entra",
  okta: "okta",
};

export function catalogMark(vendor: CatalogVendor): MarkRef | null {
  const id = connectorMarkIds[vendor.id];
  return id ? { kind: "connector", id } : null;
}

/** A lowercase token as a sentence: `employee-personal-data` reads `Employee personal data`. */
export function sentenceFromToken(token: string): string {
  const words = token.replace(/-/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** The name of a country by its two-letter code; a code the runtime does not know stays as the code. */
export function countryName(code: string): string {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code) ?? code;
  } catch {
    return code;
  }
}

/** The countries the vendor's legal entities state, each once, in the order the catalog lists them. */
export function entityCountries(vendor: CatalogVendor): string[] {
  const codes: string[] = [];
  for (const entity of vendor.legalEntities) {
    if (entity.country && !codes.includes(entity.country)) codes.push(entity.country);
  }
  return codes;
}

/**
 * What picking a vendor puts in the form: its name, its service and, only when every legal entity it lists
 * is in one country, that country. A vendor with entities in several countries leaves the country empty
 * for the operator, because the catalog does not pick one for them.
 */
export function catalogFill(vendor: CatalogVendor): { name: string; service: string; country: string } {
  const [only, ...more] = entityCountries(vendor);
  return {
    name: vendor.name,
    service: vendor.service,
    country: only !== undefined && more.length === 0 ? countryName(only) : "",
  };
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
    && (vendor.service.toLowerCase().includes(text) || categoryLabels[vendor.category].toLowerCase().includes(text)));
  return [...starts, ...contains, ...describes];
}

function sameName(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

/**
 * The register's vendor of this name that is still on the register, or `null`. The register keeps no catalog
 * ID, so a vendor is the same when its name is; an ended vendor does not count, and the operator may add the
 * vendor again.
 */
export async function findRegisteredVendor(name: string, signal: AbortSignal): Promise<Vendor | null> {
  let before: string | null = null;
  for (;;) {
    const page = await listVendors({ view: "all", search: name }, before, signal);
    const found = page.vendors.find((vendor) => vendor.status !== "ended" && sameName(vendor.name, name));
    if (found) return found;
    if (!page.nextBefore) return null;
    before = page.nextBefore;
  }
}
