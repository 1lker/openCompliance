import {
  isCheckStatus,
  isConnectorProvider,
  type CheckCursor,
  type CheckSource,
  type CheckStatus,
  type CheckSummary,
} from "../api";
import { isTimestamp } from "../shared/decoders";

/** Server-side filters kept in the Evidence Checks URL. */
export type EvidenceFilters = {
  q: string;
  result: CheckStatus | null;
  provider: CheckSource["provider"] | null;
  repository: string | null;
  /** Only the latest run of each rule on each target, which Home's totals count; absent, earlier runs too. */
  latest: boolean;
};

export const EMPTY_EVIDENCE_FILTERS: EvidenceFilters = {
  q: "",
  result: null,
  provider: null,
  repository: null,
  latest: false,
};

/** The Evidence position kept in the URL: active filters, the page cursor, the opened check, and an optional follow-up deep-link. */
export type EvidenceRoute = EvidenceFilters & {
  cursor: CheckCursor | null;
  checkId: string | null;
  followUpId: string | null;
};

const CURSOR_TIME = "afterCheckedAt";
const CURSOR_RESULT = "afterResult";
const CURSOR_ID = "afterId";
const FOLLOW_UP_PARAM = "followUp";
const SEARCH_PARAM = "q";
const RESULT_PARAM = "result";
const PROVIDER_PARAM = "provider";
const REPOSITORY_PARAM = "repository";
const RUNS_PARAM = "runs";
const LATEST_RUNS = "latest";
/** The engagement a shared check's page belongs to, beside `check` in an auditor's URL. */
export const SHARED_CHECK_ENGAGEMENT_PARAM = "engagement";
/** The shared revision, since an engagement can hold two of one check. `revision` names an exception's check instead. */
export const SHARED_CHECK_DIGEST_PARAM = "digest";
const FOLLOW_UP_ID = /^[1-9][0-9]*$/;

export function parseEvidenceRoute(search: string): EvidenceRoute {
  const params = new URLSearchParams(search);
  const checkedAt = params.get(CURSOR_TIME);
  const id = params.get(CURSOR_ID);
  // Chronological bookmarks have no status. Restart those at the first band.
  const status = params.get(CURSOR_RESULT);
  const cursor = isCheckStatus(status) && isTimestamp(checkedAt) && id !== null && id !== ""
    ? { checkedAt, id, status }
    : null;
  const rawFollowUp = params.get(FOLLOW_UP_PARAM);
  const followUpId = rawFollowUp !== null && FOLLOW_UP_ID.test(rawFollowUp) ? rawFollowUp : null;
  const rawQ = params.get(SEARCH_PARAM);
  const q = rawQ !== null && !rawQ.includes("\0") ? rawQ.trim() : "";
  const rawResult = params.get(RESULT_PARAM);
  const result = isCheckStatus(rawResult) ? rawResult : null;
  const rawProvider = params.get(PROVIDER_PARAM);
  const provider = isConnectorProvider(rawProvider) ? rawProvider : null;
  const rawRepository = params.get(REPOSITORY_PARAM)?.trim() ?? "";
  const repository = rawRepository !== "" && !rawRepository.includes("\0") ? rawRepository : null;
  const latest = params.get(RUNS_PARAM) === LATEST_RUNS;
  return { cursor, checkId: params.get("check"), followUpId, q, result, provider, repository, latest };
}

export function hasActiveEvidenceFilters(filters: EvidenceFilters): boolean {
  return filters.q.trim() !== ""
    || filters.result !== null
    || filters.provider !== null
    || filters.repository !== null
    || filters.latest;
}

/** Names the page `cursor` and active filters read, so two reads of one page can be told from another page or filter. */
export function pageKey(
  route: Pick<EvidenceRoute, "cursor" | "q" | "result" | "provider" | "repository" | "latest">,
): string {
  return JSON.stringify([
    route.q.trim(),
    route.result,
    route.provider,
    route.repository,
    route.latest,
    route.cursor?.checkedAt ?? null,
    route.cursor?.status ?? null,
    route.cursor?.id ?? null,
  ]);
}

/** The current Evidence URL with its page cursor dropped, which names the newest page; `check` stays. */
export function withoutPageCursor(search: string): string {
  const params = new URLSearchParams(search);
  params.delete(CURSOR_TIME);
  params.delete(CURSOR_ID);
  params.delete(CURSOR_RESULT);
  return `?${params}`;
}

/** The Evidence page that starts after `cursor` for `filters`; without any, the newest unfiltered page. */
export function evidencePageSearch(
  cursor: CheckCursor | null,
  filters: Partial<EvidenceFilters> = {},
): string {
  const params = new URLSearchParams({ view: "evidence" });
  const q = filters.q?.replace(/\0/g, "").trim();
  if (q) params.set(SEARCH_PARAM, q);
  if (filters.result) params.set(RESULT_PARAM, filters.result);
  if (filters.provider) params.set(PROVIDER_PARAM, filters.provider);
  if (filters.repository) params.set(REPOSITORY_PARAM, filters.repository);
  if (filters.latest) params.set(RUNS_PARAM, LATEST_RUNS);
  if (cursor) {
    params.set(CURSOR_TIME, cursor.checkedAt);
    params.set(CURSOR_ID, cursor.id);
    if (cursor.status) params.set(CURSOR_RESULT, cursor.status);
  }
  return `?${params}`;
}

/** The current Evidence URL with `check` opened; the page cursor stays and any prior follow-up target clears. */
export function openCheckSearch(search: string, check: Pick<CheckSummary, "id">): string {
  const params = new URLSearchParams(search);
  params.set("check", check.id);
  params.delete(FOLLOW_UP_PARAM);
  return `?${params}`;
}
