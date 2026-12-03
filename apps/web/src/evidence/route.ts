import type { CheckCursor, CheckSummary } from "../api";

/** The Evidence position kept in the URL: the page cursor and the opened check. */
export type EvidenceRoute = { cursor: CheckCursor | null; checkId: string | null };

const CURSOR_TIME = "afterCheckedAt";
const CURSOR_ID = "afterId";

export function parseEvidenceRoute(search: string): EvidenceRoute {
  const params = new URLSearchParams(search);
  const checkedAt = params.get(CURSOR_TIME);
  const id = params.get(CURSOR_ID);
  const cursor = checkedAt !== null && id !== null && id !== "" && Number.isFinite(Date.parse(checkedAt))
    ? { checkedAt, id }
    : null;
  return { cursor, checkId: params.get("check") };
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

/** The current Evidence URL with `check` opened; the page cursor stays. */
export function openCheckSearch(search: string, check: Pick<CheckSummary, "id">): string {
  const params = new URLSearchParams(search);
  params.set("check", check.id);
  return `?${params}`;
}
