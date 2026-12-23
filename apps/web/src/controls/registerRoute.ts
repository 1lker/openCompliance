import { listDisplay, type ListDisplay } from "../ui/listDisplay";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { isValidMemberId } from "../assignment-members/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch } from "../routes/paths";
import { TITLE_MAX } from "../shared/limits";
import { FRESHNESS_LABELS, type FreshnessState } from "../ui/status/FreshnessText";
import { EVIDENCE_PARAM, isEvidenceType, NOT_SET, parseEvidenceTypeFilter, type EvidenceTypeFilter } from "./evidenceType";
import { isReviewState, type ReviewState } from "./reviewFilter";
import type { ControlSectionKey } from "./controlSections";
import { isFreshnessState, type ControlApplicability, type ControlListFilters, type ControlSort } from "./transport";

export type ControlsPeek =
  | { kind: "valid"; id: string }
  | { kind: "invalid" };

const display = listDisplay("health", ["references", "owner", "review", "threads"], true);

/** Full URL-backed state of the Controls register: search, filters, sort, page, and open peek. */
export type ControlsRegisterRoute = ListDisplay & {
  q: string;
  framework?: string;
  owner?: string;
  review?: ReviewState;
  applicability?: ControlApplicability;
  /** Retired controls stand in the list beside the active ones. */
  retired?: true;
  evidence?: EvidenceTypeFilter;
  freshness?: FreshnessState;
  /** The one health group shown, chosen in the bar over the list; the address has it only while the list is grouped by health. */
  health?: ControlSectionKey;
  /** Non-default sort order in the URL; omitted means the default (`next_review_asc`). */
  sort?: Exclude<ControlSort, "next_review_asc">;
  page: number;
  peek?: ControlsPeek;
};

export const DEFAULT_CONTROL_SORT: ControlSort = "next_review_asc";

export const APPLICABILITY_OPTIONS: { value: ControlApplicability; label: string }[] = [
  { value: "applicable", get label() { return translate("applicable"); } },
  { value: "excluded", get label() { return translate("excluded"); } },
];

/** The evidence state filter offers the states the register's Evidence column shows, under the same names. */
export const FRESHNESS_OPTIONS = (Object.keys(FRESHNESS_LABELS) as FreshnessState[])
  .map((value) => ({ value, get label() { return FRESHNESS_LABELS[value]; } }));

export const SORT_OPTIONS: { value: ControlSort; label: string }[] = [
  { value: "next_review_asc", get label() { return translate("dueFirst"); } },
  { value: "next_review_desc", get label() { return translate("dueLast"); } },
  { value: "newest", get label() { return translate("newest"); } },
  { value: "title_asc", get label() { return translate("titleAZ"); } },
  { value: "title_desc", get label() { return translate("titleZA"); } },
];

/** The health groups by the name a link gives them. */
const HEALTH_GROUPS: readonly ControlSectionKey[] = ["check_failed", "needs_attention", "review_overdue", "no_evidence", "current", "excluded"];

function parseHealthGroup(value: string | null): ControlSectionKey | undefined {
  return HEALTH_GROUPS.find((key) => key === value);
}

const PEEK_PREFIX = "control:";

export function isControlApplicability(value: string | null | undefined): value is ControlApplicability {
  return value === "applicable" || value === "excluded";
}

export function parseControlSort(value: string | null | undefined): Exclude<ControlSort, "next_review_asc"> | undefined {
  return value === "newest" || value === "title_asc" || value === "title_desc" || value === "next_review_desc"
    ? value
    : undefined;
}

export function parseFrameworkFilter(value: string | null | undefined): string | undefined {
  return value && isProgramRecordId(value) ? value : undefined;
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

/** Whether the list stands in its health groups: only the first page does. */
function isGrouped({ grouped, page }: Pick<ControlsRegisterRoute, "grouped" | "page">): boolean {
  return Boolean(grouped) && page === 1;
}

export function parseControlsRegisterRoute(search: string): ControlsRegisterRoute {
  const params = new URLSearchParams(search);
  const q = capSearchQuery(params.get("q") ?? "");
  const framework = parseFrameworkFilter(params.get("framework"));
  const rawOwner = params.get("owner");
  const rawReview = params.get("review");
  // An owner the server cannot name is never sent; when paired with a review filter in a malformed link, ignore both.
  const invalidOwner = rawOwner !== null && !isValidMemberId(rawOwner);
  const owner = !invalidOwner && rawOwner !== null ? rawOwner : undefined;
  const review = !invalidOwner && isReviewState(rawReview) ? rawReview : undefined;
  const rawApplicability = params.get("applicability");
  const applicability = isControlApplicability(rawApplicability) ? rawApplicability : undefined;
  const retired = params.get("retired") === "include" || undefined;
  const evidence = parseEvidenceTypeFilter(search);
  const rawFreshness = params.get("freshness");
  const freshness = isFreshnessState(rawFreshness) ? rawFreshness : undefined;
  const sort = parseControlSort(params.get("sort"));
  const page = parsePage(params.get("page"));
  const peek = parsePeek(params);
  const shownProperties = display.read(params);
  const health = isGrouped({ ...shownProperties, page }) ? parseHealthGroup(params.get("health")) : undefined;
  return { ...shownProperties, q, framework, owner, review, applicability, retired, evidence, freshness, health, sort, page, peek };
}

export function hasActiveFilters(route: ControlsRegisterRoute): boolean {
  return Boolean(route.q.trim() || route.framework || route.owner || route.review || route.applicability || route.retired || route.evidence || route.freshness);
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
    ...(route.retired ? { includeRetired: true } : {}),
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
  if (route.retired) params.set("retired", "include");
  if (route.evidence) params.set(EVIDENCE_PARAM, route.evidence);
  if (route.freshness) params.set("freshness", route.freshness);
  if (route.health && isGrouped(route)) params.set("health", route.health);
  display.write(params, route);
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
  if (shown === 0) {
    return total === 0 ? translate("label0Controls") : translate("controlCount", { count: total, value: formatInlineCount(total) });
  }
  if (total > shown || page > 1 || hasMore) {
    const start = (page - 1) * pageSize + 1;
    const end = start + shown - 1;
    return total >= end ? translate("pageRange", { value: formatInlineCount(start), second: formatInlineCount(end), third: formatInlineCount(total) }) : translate("controlCount", { count: shown, value: formatInlineCount(shown) });
  }
  return translate("controlCount", { count: total, value: formatInlineCount(total) });
}
