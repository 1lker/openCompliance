import { packKey, type PackKey } from "../framework-packs/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { isAnnexACode } from "../risk-register/transport";
import { workspaceHref } from "../routes/paths";
import { isOneOf, isValidId } from "../shared/decoders";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import type { IsmsGapKind } from "./transport";

export type Iso27001NavigateOptions = boolean | Pick<NavigateSearchOptions, "replace" | "unwindPeek">;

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

const GAP_KINDS: ReadonlySet<IsmsGapKind> = new Set([
  "annex_a_unlinked",
  "annex_a_evidence_not_defined",
  "annex_a_evidence_missing_or_stale",
  "annex_a_check_failed",
  "required_policy_not_in_force",
  "risk_no_treatment",
  "risk_accepted_unapproved",
  "treatment_item_overdue",
]);

export interface Iso27001Route {
  section: Iso27001Section;
  page?: number;
  historyPage?: number;
  peek?: string | null;
  register?: string | null;
  version: string | null;
  entry: string | null;
  snapshot: string | null;
  domain: AnnexADomain | null;
  risk: string | null;
  gapKind: IsmsGapKind | null;
  q: string | null;
  state: string | null;
  engagementId: string | null;
}

export function parseIso27001Route(search: string): Iso27001Route {
  const params = new URLSearchParams(search);
  const rawSection = params.get("section");
  const section: Iso27001Section = isOneOf(ISO27001_SECTIONS, rawSection)
    ? rawSection
    : "overview";

  const rawVersion = params.get("version");
  const version = isProgramRecordId(rawVersion) ? rawVersion : null;

  const rawEntry = params.get("entry");
  const entry = isAnnexACode(rawEntry) ? rawEntry : null;

  const rawSnapshot = params.get("snapshot");
  const snapshot = isProgramRecordId(rawSnapshot) ? rawSnapshot : null;

  const rawDomain = params.get("domain");
  const domain: AnnexADomain | null = isOneOf(ANNEX_A_DOMAINS, rawDomain)
    ? rawDomain
    : null;

  const rawRisk = params.get("risk");
  const risk = isProgramRecordId(rawRisk) ? rawRisk : null;

  const rawGapKind = params.get("gapKind");
  const gapKind: IsmsGapKind | null = isOneOf(GAP_KINDS, rawGapKind)
    ? rawGapKind
    : null;

  const rawQ = params.get("q")?.trim() ?? "";
  const q = rawQ.length > 0 ? rawQ : null;

  const rawState = params.get("state");
  const state = section === "clauses" ? rawState : rawState === "breaks" ? "breaks" : null;
  const register = section === "clauses" ? params.get("tab") : null;

  const rawPeek = params.get("peek");
  const peek = section === "clauses" && isProgramRecordId(rawPeek) ? rawPeek : null;
  const pageIndex = (name: string) => {
    const value = Number(params.get(name));
    return Number.isInteger(value) && value > 0 && value <= 4294967296 ? value - 1 : 0;
  };
  const page = section === "clauses" ? pageIndex("page") : 0;
  const historyPage = peek ? pageIndex("historyPage") : 0;

  const rawEngagementId = params.get("engagementId");
  const engagementId = isValidId(rawEngagementId) ? rawEngagementId : null;

  return { section, register, page, peek, historyPage, version, entry, snapshot, domain, risk, gapKind, q, state, engagementId };
}

const ISO27001_PACK_ID = packKey(ISO27001_PACK_KEY);

function buildIso27001Params(route: Partial<Iso27001Route>): URLSearchParams {
  const params = new URLSearchParams({ pack: ISO27001_PACK_ID });
  if (route.section && route.section !== "overview") params.set("section", route.section);
  if (route.register) params.set("tab", route.register);
  if (route.page) params.set("page", String(route.page + 1));
  if (route.peek) params.set("peek", route.peek);
  if (route.peek && route.historyPage) params.set("historyPage", String(route.historyPage + 1));
  if (route.version) params.set("version", route.version);
  if (route.entry) params.set("entry", route.entry);
  if (route.snapshot) params.set("snapshot", route.snapshot);
  if (route.domain) params.set("domain", route.domain);
  if (route.risk) params.set("risk", route.risk);
  if (route.gapKind) params.set("gapKind", route.gapKind);
  if (route.q) params.set("q", route.q);
  if (route.state) params.set("state", route.state);
  if (route.engagementId) params.set("engagementId", route.engagementId);
  return params;
}

export function buildIso27001Search(route: Partial<Iso27001Route>): string {
  const params = new URLSearchParams({ view: "frameworks" });
  for (const [key, value] of buildIso27001Params(route)) {
    params.set(key, value);
  }
  return `?${params}`;
}

export function iso27001Href(route: Partial<Iso27001Route> = {}): string {
  return workspaceHref("frameworks", buildIso27001Params(route));
}
