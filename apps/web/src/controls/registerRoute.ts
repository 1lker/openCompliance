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
  owner?: string;
  review?: ReviewState;
  applicability?: ControlApplicability;
  evidence?: EvidenceTypeFilter;
  freshness?: FreshnessState;
  sort?: Exclude<ControlSort, "newest">;
  page: number;
  peek?: ControlsPeek;
};

export const APPLICABILITY_OPTIONS: { value: ControlApplicability; label: string }[] = [
  { value: "applicable", label: "Applicable" },
  { value: "excluded", label: "Excluded" },
];

/** The evidence state filter offers the states the register's Evidence column shows, under the same names. */
export const FRESHNESS_OPTIONS = (Object.keys(FRESHNESS_LABELS) as FreshnessState[])
  .map((value) => ({ value, label: FRESHNESS_LABELS[value] }));

export const SORT_OPTIONS: { value: Exclude<ControlSort, "newest">; label: string }[] = [
  { value: "title_asc", label: "Title (A–Z)" },
  { value: "title_desc", label: "Title (Z–A)" },
  { value: "next_review_asc", label: "Next review (earliest first)" },
  { value: "next_review_desc", label: "Next review (latest first)" },
];

const SORT_COUNT_LABELS: Record<Exclude<ControlSort, "newest">, string> = {
  title_asc: "title A–Z",
  title_desc: "title Z–A",
  next_review_asc: "next review first",
  next_review_desc: "latest review first",
};

const PEEK_PREFIX = "control:";

export function isControlApplicability(value: string | null | undefined): value is ControlApplicability {
  return value === "applicable" || value === "excluded";
}

export function parseControlSort(value: string | null | undefined): Exclude<ControlSort, "newest"> | undefined {
  return value === "title_asc" || value === "title_desc" || value === "next_review_asc" || value === "next_review_desc"
    ? value
    : undefined;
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
  const rawOwner = params.get("owner");
  const rawReview = params.get("review");
  // An owner the server cannot name is never sent; when paired with a review filter in a malformed link, ignore both.
  const invalidOwner = rawOwner !== null && !isValidMemberId(rawOwner);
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
  return { q, owner, review, applicability, evidence, freshness, sort, page, peek };
}

export function hasActiveFilters(route: ControlsRegisterRoute): boolean {
  return Boolean(route.q.trim() || route.owner || route.review || route.applicability || route.evidence || route.freshness);
}

export function toListFilters(route: ControlsRegisterRoute): ControlListFilters {
  const q = route.q.trim();
  return {
    ...(q ? { q } : {}),
    ...(route.owner ? { owner: route.owner } : {}),
    ...(route.review ? { review: route.review } : {}),
    ...(route.applicability ? { applicability: route.applicability } : {}),
    ...(route.evidence ? { evidenceCadence: route.evidence } : {}),
    ...(route.freshness ? { freshness: route.freshness } : {}),
    ...(route.sort ? { sort: route.sort } : {}),
    ...(route.page > 1 ? { page: route.page } : {}),
  };
}

function registerParams(route: ControlsRegisterRoute): URLSearchParams {
  const params = new URLSearchParams();
  if (route.q) params.set("q", route.q);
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

/** Count line beside the filter row (DESIGN.md 4.3): never invents a total the server does not return. */
export function controlsCountText(shown: number, page: number, hasMore: boolean, sort?: Exclude<ControlSort, "newest">): string {
  const noun = shown === 1 ? "control" : "controls";
  const parts: string[] = [
    page > 1 || hasMore ? `Showing ${shown} ${noun}` : `${shown} ${noun}`,
  ];
  if (page > 1) parts.push(`page ${page}`);
  if (sort) parts.push(SORT_COUNT_LABELS[sort]);
  return parts.join(" · ");
}
