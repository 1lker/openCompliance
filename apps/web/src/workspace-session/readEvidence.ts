import { ApiError, loadCheckDetail, loadCheckPage, type Check, type CheckPage } from "../api";
import { decodeBlocker } from "../evidence-retention/transport";
import type { RetentionBlocker } from "../evidence-retention/types";
import { hasActiveEvidenceFilters, pageKey, type EvidenceRoute } from "../evidence/route";
import { sameAccess } from "../shared/access";
import { COMPACT_MEDIA_QUERY } from "../ui/breakpoints";
import type { Evidence } from "./types";

export type EvidenceRead =
  | { kind: "read"; page: CheckPage; evidence: Evidence }
  /** The server refused the page cursor in the URL; the newest page is the way back. */
  | { kind: "invalid_cursor" };

/**
 * Reads what Evidence shows for `route`: its page and the detail of the check it opens. `held` is a
 * page already read for the same cursor; with it, opening another check reads only that check.
 * A check is unavailable only when its own detail read answers 404, and then a held page is read
 * again: it may list a check the reader's narrowed access no longer reaches.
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
          current: route.latest || undefined,
        },
        signal,
      );
    } catch (failure) {
      if (route.cursor && failure instanceof ApiError && failure.status === 400) return { kind: "invalid_cursor" };
      throw failure;
    }
  }
  const engagementScopedReviewer = page.access?.role === "reviewer"
    && page.checks.length === 0
    && route.cursor === null
    && !hasActiveEvidenceFilters({
      q: route.q,
      result: route.result,
      provider: route.provider,
      repository: route.repository,
      latest: route.latest,
    });
  // Beside the list the newest check opens by itself; on a narrow screen the check replaces the list, so the list
  // shows first and no check is read until one is chosen.
  const opensFirstCheck = typeof window === "undefined" || !window.matchMedia(COMPACT_MEDIA_QUERY).matches;
  const openedId = engagementScopedReviewer
    ? null
    : (route.checkId ?? (opensFirstCheck ? page.checks[0]?.id : undefined) ?? null);
  let selected: Check | undefined;
  let selectedRetentionDueAt: string | null | undefined;
  let selectedBlockers: RetentionBlocker[] | undefined;
  let detailFailed = false;
  let access = page.access;
  if (openedId !== null) {
    let detail: Awaited<ReturnType<typeof loadCheckDetail>> | undefined;
    try {
      detail = await loadCheckDetail(openedId, signal);
    } catch (failure) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) throw failure;
      if (!(failure instanceof ApiError && failure.status === 404)) {
        detailFailed = true;
      } else if (held) {
        return readEvidence(route, undefined, signal);
      }
    }
    if (detail) {
      if (detail.access && page.access && !sameAccess(detail.access, page.access)) {
        throw new Error("The workspace session changed while a check was opening");
      }
      selected = detail.check;
      selectedRetentionDueAt = detail.retentionDueAt;
      selectedBlockers = detail.blockers?.map(decodeBlocker);
      access = detail.access ?? access;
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
      ...(detailFailed ? { detailFailed: true } : {}),
      ...(selectedRetentionDueAt !== undefined ? { selectedRetentionDueAt } : {}),
      ...(selectedBlockers ? { selectedBlockers } : {}),
      access,
    },
  };
}
