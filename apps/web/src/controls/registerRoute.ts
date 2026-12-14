import { isValidMemberId } from "../assignment-members/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch } from "../routes/paths";
import { TITLE_MAX } from "../shared/limits";
import { FRESHNESS_LABELS, type FreshnessState } from "../ui/status/FreshnessText";
import { EVIDENCE_PARAM, isEvidenceType, NOT_SET, parseEvidenceTypeFilter, type EvidenceTypeFilter } from "./evidenceType";
import { isReviewState, type ReviewState } from "./reviewFilter";
import { isFreshnessState, type ControlApplicability, type ControlListFilters, type ControlSort } from "./transport";

export type ControlsPeek =
  | { kind: "valid"; id: string }
  | { kind: "invalid" };

/** Full URL-backed state of the Controls register: search, filters, sort, page, and open peek. */
export type ControlsRegisterRoute = {
  q: string;
  framework?: string;
  owner?: string;
  review?: ReviewState;
  applicability?: ControlApplicability;
  evidence?: EvidenceTypeFilter;
  freshness?: FreshnessState;
  /** Non-default sort order in the URL; omitted means the default (`next_review_asc`). */
  sort?: Exclude<ControlSort, "next_review_asc">;
  page: number;
  peek?: ControlsPeek;
};

export const DEFAULT_CONTROL_SORT: ControlSort = "next_review_asc";

export const APPLICABILITY_OPTIONS: { value: ControlApplicability; label: string }[] = [
  { value: "applicable", label: "Applicable" },
  { value: "excluded", label: "Excluded" },
];

/** The evidence state filter offers the states the register's Evidence column shows, under the same names. */
export const FRESHNESS_OPTIONS = (Object.keys(FRESHNESS_LABELS) as FreshnessState[])
  .map((value) => ({ value, label: FRESHNESS_LABELS[value] }));

export const SORT_OPTIONS: { value: ControlSort; label: string }[] = [
  { value: "next_review_asc", label: "Due first" },
  { value: "next_review_desc", label: "Due last" },
  { value: "newest", label: "Newest" },
  { value: "title_asc", label: "Title A–Z" },
  { value: "title_desc", label: "Title Z–A" },
];

const PEEK_PREFIX = "control:";

export function isControlApplicability(value: string | null | undefined): value is ControlApplicability {
  return value === "applicable" || value === "excluded";
}

export function parseControlSort(value: string | null | undefined): Exclude<ControlSort, "next_review_asc"> | undefined {
  return value === "newest" || value === "title_asc" || value === "title_desc" || value === "next_review_desc"
    ? value
    : undefined;
}

/**
 * Preview (facet filter): a framework or owner filter may hold several values, joined by commas in the URL
 * (`framework=1,2`). The API takes one value per filter today; `previewMultiFacet.ts` reads each value and
 * joins the results.
 */
export function joinFacetValues(values: readonly string[]): string | undefined {
  const unique = [...new Set(values)];
  return unique.length > 0 ? unique.join(",") : undefined;
}

export function splitFacetValues(value: string | null | undefined): string[] {
  return value ? value.split(",").filter(Boolean) : [];
}

export function parseFrameworkFilter(value: string | null | undefined): string | undefined {
  return joinFacetValues(splitFacetValues(value).filter((item) => isProgramRecordId(item)));
}

export function parseEvidenceTypeValue(value: string | null | undefined): EvidenceTypeFilter | undefined {
  if (!value) return undefined;
  return value === NOT_SET || isEvidenceType(value) ? value : undefined;
}

function parsePage(value: string | null): number {
  if (!value || !/^[1-9][0-9]{0,6}$/.test(value)) return 1;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : 1;
}

function parsePeek(params: URLSearchParams): ControlsPeek | undefined {
  if (!params.has("peek")) return undefined;
  const values = params.getAll("peek");
  if (values.length !== 1) return { kind: "invalid" };
  const raw = values[0]!;
  if (!raw.startsWith(PEEK_PREFIX)) return { kind: "invalid" };
  const id = raw.slice(PEEK_PREFIX.length);
  return isProgramRecordId(id) ? { kind: "valid", id } : { kind: "invalid" };
}

/** Caps search text at the API's `TITLE_MAX` character bound so pastes cannot trigger a 400 refresh error. */
export function capSearchQuery(value: string): string {
  const chars = [...value];
  return chars.length <= TITLE_MAX ? value : chars.slice(0, TITLE_MAX).join("");
}

export function parseControlsRegisterRoute(search: string): ControlsRegisterRoute {
  const params = new URLSearchParams(search);
  const q = capSearchQuery(params.get("q") ?? "");
  const framework = parseFrameworkFilter(params.get("framework"));
  const rawOwner = params.get("owner");
  const rawReview = params.get("review");
  // An owner the server cannot name is never sent; when paired with a review filter in a malformed link, ignore both.
  const invalidOwner = rawOwner !== null && !splitFacetValues(rawOwner).every((item) => isValidMemberId(item));
  const owner = !invalidOwner && rawOwner !== null ? rawOwner : undefined;
  const review = !invalidOwner && isReviewState(rawReview) ? rawReview : undefined;
  const rawApplicability = params.get("applicability");
  const applicability = isControlApplicability(rawApplicability) ? rawApplicability : undefined;
  const evidence = parseEvidenceTypeFilter(search);
  const rawFreshness = params.get("freshness");
  const freshness = isFreshnessState(rawFreshness) ? rawFreshness : undefined;
  const sort = parseControlSort(params.get("sort"));
  const page = parsePage(params.get("page"));
  const peek = parsePeek(params);
  return { q, framework, owner, review, applicability, evidence, freshness, sort, page, peek };
}

export function hasActiveFilters(route: ControlsRegisterRoute): boolean {
  return Boolean(route.q.trim() || route.framework || route.owner || route.review || route.applicability || route.evidence || route.freshness);
}

export function toListFilters(route: ControlsRegisterRoute): ControlListFilters {
  const q = route.q.trim();
  const sort: ControlSort = route.sort ?? DEFAULT_CONTROL_SORT;
  return {
    ...(q ? { q } : {}),
    ...(route.framework ? { framework: route.framework } : {}),
    ...(route.owner ? { owner: route.owner } : {}),
    ...(route.review ? { review: route.review } : {}),
    ...(route.applicability ? { applicability: route.applicability } : {}),
    ...(route.evidence ? { evidenceCadence: route.evidence } : {}),
    ...(route.freshness ? { freshness: route.freshness } : {}),
    sort,
    ...(route.page > 1 ? { page: route.page } : {}),
  };
}

function registerParams(route: ControlsRegisterRoute): URLSearchParams {
  const params = new URLSearchParams();
  if (route.q) params.set("q", route.q);
  if (route.framework) params.set("framework", route.framework);
  if (route.owner) params.set("owner", route.owner);
  if (route.review) params.set("review", route.review);
  if (route.applicability) params.set("applicability", route.applicability);
  if (route.evidence) params.set(EVIDENCE_PARAM, route.evidence);
  if (route.freshness) params.set("freshness", route.freshness);
  if (route.sort) params.set("sort", route.sort);
  if (route.page > 1) params.set("page", String(route.page));
  if (route.peek?.kind === "valid") params.set("peek", `${PEEK_PREFIX}${route.peek.id}`);
  return params;
}

/** View search string (`?view=controls&...`) for `onNavigateSearch`. */
export function controlsRegisterSearch(route: ControlsRegisterRoute): string {
  const params = new URLSearchParams({ view: "controls" });
  for (const [key, value] of registerParams(route)) params.set(key, value);
  return `?${params}`;
}

/** Path URL (`/controls?...`) for `<Link href>` and `Pagination.getPageHref`. */
export function controlsRegisterHref(route: ControlsRegisterRoute): string {
  return hrefForViewSearch(controlsRegisterSearch(route));
}

/** Sanitized register query string (no leading `?`, `view=`, or `peek=`) for passing in `from=` to `/controls/$controlId`. */
export function controlsRegisterFrom(route: ControlsRegisterRoute): string | undefined {
  const params = registerParams({ ...route, peek: undefined });
  const query = params.toString();
  return query || undefined;
}

/** Count line beside the filter row (DESIGN.md 4.3), showing the exact server total and page range. */
export function controlsCountText(
  shown: number,
  totalCount: number,
  page: number,
  pageSize: number,
  hasMore: boolean,
): string {
  const total = Math.max(totalCount, shown);
  const noun = total === 1 ? "control" : "controls";
  if (shown === 0) {
    return total === 0 ? "0 controls" : `${total} ${noun}`;
  }
  if (total > shown || page > 1 || hasMore) {
    const start = (page - 1) * pageSize + 1;
    const end = start + shown - 1;
    return total >= end ? `${start}–${end} of ${total}` : `Showing ${shown} ${noun}`;
  }
  return `${total} ${noun}`;
}
