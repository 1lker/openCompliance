import type { PackKey } from "../framework-packs/transport";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import type { IsmsGapKind } from "./transport";

export const ISO27001_PACK_KEY: PackKey = {
  origin: "shipped",
  framework: "iso-iec-27001",
  edition: "2022",
};

export const ISO27001_DESCRIPTION =
  "ISO/IEC 27001:2022 Statement of Applicability, risk treatment, clauses 4–10 and gaps.";

export const ISO27001_SECTIONS = [
  "overview",
  "soa",
  "risks",
  "clauses",
  "traceability",
  "gaps",
] as const;

export type Iso27001Section = (typeof ISO27001_SECTIONS)[number];

export const ANNEX_A_DOMAINS = ["A.5", "A.6", "A.7", "A.8"] as const;
export type AnnexADomain = (typeof ANNEX_A_DOMAINS)[number];

const GAP_KINDS: ReadonlySet<string> = new Set<IsmsGapKind>([
  "annex_a_unlinked",
  "annex_a_evidence_not_defined",
  "annex_a_evidence_missing_or_stale",
  "annex_a_check_failed",
  "required_policy_not_in_force",
  "risk_no_treatment",
  "risk_accepted_unapproved",
  "treatment_item_overdue",
]);

const POSITIVE_ID = /^[1-9][0-9]*$/;
const SAFE_ENGAGEMENT_ID = /^[a-z0-9_-]{1,64}$/;

export interface Iso27001Route {
  section: Iso27001Section;
  version: string | null;
  snapshot: string | null;
  domain: AnnexADomain | null;
  gapKind: IsmsGapKind | null;
  engagementId: string | null;
}

export function parseIso27001Route(search: string): Iso27001Route {
  const params = new URLSearchParams(search);
  const rawSection = params.get("section");
  const section: Iso27001Section = ISO27001_SECTIONS.includes(rawSection as Iso27001Section)
    ? (rawSection as Iso27001Section)
    : "overview";

  const rawVersion = params.get("version");
  const version = rawVersion && POSITIVE_ID.test(rawVersion) ? rawVersion : null;

  const rawSnapshot = params.get("snapshot");
  const snapshot = rawSnapshot && POSITIVE_ID.test(rawSnapshot) ? rawSnapshot : null;

  const rawDomain = params.get("domain");
  const domain: AnnexADomain | null = ANNEX_A_DOMAINS.includes(rawDomain as AnnexADomain)
    ? (rawDomain as AnnexADomain)
    : null;

  const rawGapKind = params.get("gapKind");
  const gapKind: IsmsGapKind | null = rawGapKind && GAP_KINDS.has(rawGapKind)
    ? (rawGapKind as IsmsGapKind)
    : null;

  const rawEngagementId = params.get("engagementId");
  const engagementId = rawEngagementId && SAFE_ENGAGEMENT_ID.test(rawEngagementId) ? rawEngagementId : null;

  return { section, version, snapshot, domain, gapKind, engagementId };
}

export function buildIso27001Search(route: Partial<Iso27001Route>): string {
  const params = new URLSearchParams({ view: "iso27001-isms" });
  if (route.section && route.section !== "overview") params.set("section", route.section);
  if (route.version) params.set("version", route.version);
  if (route.snapshot) params.set("snapshot", route.snapshot);
  if (route.domain) params.set("domain", route.domain);
  if (route.gapKind) params.set("gapKind", route.gapKind);
  if (route.engagementId) params.set("engagementId", route.engagementId);
  return `?${params}`;
}

export function iso27001Href(route: Partial<Iso27001Route> = {}): string {
  const search = buildIso27001Search(route);
  return search === "?view=iso27001-isms" ? workspaceHref("iso27001-isms") : hrefForViewSearch(search);
}
