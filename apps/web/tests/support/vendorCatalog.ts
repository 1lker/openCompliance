import type { components } from "../../src/generated/schema";

export type CatalogVendor = components["schemas"]["CatalogVendor"];
export type CatalogCertification = components["schemas"]["CatalogCertification"];
export type CatalogLegalEntity = components["schemas"]["CatalogLegalEntity"];

/** One starter catalog vendor: only what a test names differs from a vendor that lists no entity, link or certification. */
export function catalogVendor(vendor: Partial<CatalogVendor> & Pick<CatalogVendor, "id" | "name">): CatalogVendor {
  return {
    category: "productivity-and-collaboration",
    certifications: [],
    dpaUrl: null,
    hosting: null,
    lastChecked: "2026-12-04",
    legalEntities: [],
    parent: null,
    privacyPolicyUrl: null,
    securityContact: null,
    securityPageUrl: null,
    service: "A service a test describes",
    statusPageUrl: null,
    subprocessorsUrl: null,
    trustPageUrl: null,
    typicalDataAccess: [],
    website: `https://${vendor.id}.example`,
    ...vendor,
  };
}

/** A legal entity as the catalog lists it, read from a public page. */
export function legalEntity(
  name: string,
  country: string | null,
  overrides: Partial<Omit<CatalogLegalEntity, "name" | "country">> = {},
): CatalogLegalEntity {
  return { name, country, role: null, sourceUrl: `https://legal.example/${encodeURIComponent(name)}`, dateRead: "2026-12-04", ...overrides };
}

/** A certification the vendor states on a public page; the catalog never holds one that was checked independently. */
export function statedCertification(
  type: string,
  sourceUrl: string,
  dateRead: string,
  overrides: Partial<Omit<CatalogCertification, "type" | "sourceUrl" | "dateRead">> = {},
): CatalogCertification {
  return { type, scope: null, periodOrExpiry: null, access: "public", basis: "stated_by_vendor", sourceUrl, dateRead, ...overrides };
}

/** The body of `GET /api/vendors/catalog`. */
export function catalogResponse<Access>(access: Access, vendors: CatalogVendor[]) {
  return { access, formatVersion: 1, note: "A starter list of common vendors, stated by the vendors and not verified.", vendors };
}
