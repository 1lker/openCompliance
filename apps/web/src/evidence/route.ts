import type { CheckCursor, CheckSummary } from "../api";
import { isTimestamp } from "../shared/decoders";

/** The Evidence position kept in the URL: the page cursor, the opened check, and an optional follow-up deep-link. */
export type EvidenceRoute = { cursor: CheckCursor | null; checkId: string | null; followUpId: string | null };

const CURSOR_TIME = "afterCheckedAt";
const CURSOR_ID = "afterId";
const FOLLOW_UP_PARAM = "followUp";
const FOLLOW_UP_ID = /^[1-9][0-9]*$/;

export function parseEvidenceRoute(search: string): EvidenceRoute {
  const params = new URLSearchParams(search);
  const checkedAt = params.get(CURSOR_TIME);
  const id = params.get(CURSOR_ID);
  const cursor = isTimestamp(checkedAt) && id !== null && id !== ""
    ? { checkedAt, id }
    : null;
  const rawFollowUp = params.get(FOLLOW_UP_PARAM);
  const followUpId = rawFollowUp !== null && FOLLOW_UP_ID.test(rawFollowUp) ? rawFollowUp : null;
  return { cursor, checkId: params.get("check"), followUpId };
}

/** Names the page `cursor` starts, so two reads of one page can be told from reads of two pages. */
export function pageKey(cursor: CheckCursor | null): string {
  return cursor ? `${cursor.checkedAt}\n${cursor.id}` : "";
}

/** The current Evidence URL with its page cursor dropped, which names the newest page; `check` stays. */
export function withoutPageCursor(search: string): string {
  const params = new URLSearchParams(search);
  params.delete(CURSOR_TIME);
  params.delete(CURSOR_ID);
  return `?${params}`;
}

/** The Evidence page that starts after `cursor`; without one, the newest page. */
export function evidencePageSearch(cursor: CheckCursor | null): string {
  const params = new URLSearchParams({ view: "evidence" });
  if (cursor) {
    params.set(CURSOR_TIME, cursor.checkedAt);
    params.set(CURSOR_ID, cursor.id);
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
