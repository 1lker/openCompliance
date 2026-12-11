import { ApiError, loadCheckDetail, loadCheckPage, type Check, type CheckPage } from "../api";
import { pageKey, type EvidenceRoute } from "../evidence/route";
import { sameAccess } from "../shared/access";
import type { Evidence } from "./types";

export type EvidenceRead =
  | { kind: "read"; page: CheckPage; evidence: Evidence }
  /** The server refused the page cursor in the URL; the newest page is the way back. */
  | { kind: "invalid_cursor" };

/**
 * Reads what Evidence shows for `route`: its page and the detail of the check it opens. `held` is a
 * page already read for the same cursor; with it, opening another check reads only that check.
 * A check is unavailable only when its own detail read answers 404.
 */
export async function readEvidence(
  route: EvidenceRoute,
  held: CheckPage | undefined,
  signal: AbortSignal,
): Promise<EvidenceRead> {
  let page = held;
  if (!page) {
    try {
      page = await loadCheckPage(
        {
          cursor: route.cursor,
          search: route.q.trim() || undefined,
          results: route.result ? [route.result] : undefined,
          providers: route.provider ? [route.provider] : undefined,
          repository: route.repository ?? undefined,
        },
        signal,
      );
    } catch (failure) {
      if (route.cursor && failure instanceof ApiError && failure.status === 400) return { kind: "invalid_cursor" };
      throw failure;
    }
  }
  const openedId = route.checkId ?? page.checks[0]?.id ?? null;
  let selected: Check | undefined;
  let selectedRetentionDueAt: string | null | undefined;
  let access = page.access;
  if (openedId !== null) {
    try {
      const detail = await loadCheckDetail(openedId, signal);
      if (detail.access && page.access && !sameAccess(detail.access, page.access)) {
        throw new Error("The workspace session changed while a check was opening");
      }
      selected = detail.check;
      selectedRetentionDueAt = detail.retentionDueAt;
      access = detail.access ?? access;
    } catch (failure) {
      if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
    }
  }
  return {
    kind: "read",
    page,
    evidence: {
      checks: page.checks,
      nextCursor: page.nextCursor,
      pageKey: pageKey(route),
      openedId,
      selected,
      ...(selectedRetentionDueAt !== undefined ? { selectedRetentionDueAt } : {}),
      access,
    },
  };
}
