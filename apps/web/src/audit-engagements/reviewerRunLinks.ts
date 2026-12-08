import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isTransientFailure } from "../data/queryClient";
import { evidenceHref } from "../overview-workflow/workflowState";
import { hrefForViewSearch } from "../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { buildEngagementsSearch } from "./helpers";
import { getAuditEngagement, listAuditEngagements } from "./transport";
import type { AuditEngagement } from "./types";

/** Resolves the destination href for a check run, or `undefined` when no link may be shown. */
export type RunHrefResolver = (checkId: string) => string | undefined;

/** Deep-link URL to a pinned check at its pinned revision inside an audit engagement. */
export function pinnedCheckEngagementHref(
  engagementId: string,
  checkId: string,
  evidenceRevisionDigest: string,
): string {
  return hrefForViewSearch(
    buildEngagementsSearch({
      engagementId,
      item: { kind: "check", checkId, evidenceRevisionDigest },
    }),
  );
}

function isOpenForReviewer(engagement: AuditEngagement): boolean {
  return !engagement.revokedAt && (engagement.state === "released" || engagement.state === "in_review");
}

async function listReviewerEngagements(access: WorkspaceAccess, signal: AbortSignal): Promise<AuditEngagement[]> {
  const engagements: AuditEngagement[] = [];
  const seenIds = new Set<string>();
  const seenCursors = new Set<string>();
  let after: string | undefined;

  while (true) {
    const page = await listAuditEngagements(after, withRequestTimeout(signal));
    if (!sameMemberScope(page.access, access)) throw new ControlScopeError();
    for (const engagement of page.engagements) {
      if (seenIds.has(engagement.id)) continue;
      seenIds.add(engagement.id);
      if (isOpenForReviewer(engagement)) engagements.push(engagement);
    }
    const next = page.nextAfter ?? undefined;
    if (!next || seenCursors.has(next)) break;
    seenCursors.add(next);
    after = next;
  }

  return engagements;
}

/**
 * Loads the reviewer's open engagements and maps each pinned `checkId` to the deep-link URL of its
 * pinned revision inside that engagement. Fails closed (empty map) on non-auth/non-scope errors so
 * a reviewer is never offered a link to a check page they cannot read.
 */
async function loadReviewerRunLinks(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<ReadonlyMap<string, string>> {
  let engagements: AuditEngagement[];
  try {
    engagements = await listReviewerEngagements(access, signal);
  } catch (failure: unknown) {
    if (signal.aborted || isAuthError(failure) || failure instanceof ControlScopeError || isTransientFailure(failure)) {
      throw failure;
    }
    return new Map();
  }

  if (engagements.length === 0) return new Map();

  const settled = await Promise.allSettled(
    engagements.map((engagement) => getAuditEngagement(engagement.id, withRequestTimeout(signal))),
  );
  signal.throwIfAborted();

  let firstTransient: unknown;
  let fulfilledCount = 0;
  const links = new Map<string, string>();
  for (const result of settled) {
    if (result.status === "rejected") {
      if (isAuthError(result.reason) || result.reason instanceof ControlScopeError) throw result.reason;
      if (firstTransient === undefined && isTransientFailure(result.reason)) firstTransient = result.reason;
      continue;
    }
    fulfilledCount += 1;
    const detail = result.value;
    if (!sameMemberScope(detail.access, access)) throw new ControlScopeError();
    if (!isOpenForReviewer(detail.engagement)) continue;
    for (const selection of detail.selections) {
      if (selection.kind !== "check" || links.has(selection.checkId)) continue;
      links.set(
        selection.checkId,
        pinnedCheckEngagementHref(detail.engagement.id, selection.checkId, selection.evidenceRevisionDigest),
      );
    }
  }
  if (fulfilledCount === 0 && firstTransient !== undefined) throw firstTransient;
  return links;
}

/**
 * Resolves check-run links for the signed-in member:
 * - Operators keep their normal `/evidence?check=<id>` links with no engagement reads.
 * - Reviewers follow a pinned run to its pinned revision inside their open engagement, and see no
 *   link where no open engagement pins it (nor while the lookup is loading).
 */
export function useRunHref(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  enabled = true,
): RunHrefResolver {
  const isReviewer = access.role === "reviewer";
  const isOperator = access.role === "operator";
  const query = useQuery({
    queryKey: ["audit-engagements", ...sessionScopeKey(access), "reviewer-run-links"] as const,
    queryFn: ({ signal }) => loadReviewerRunLinks(access, signal),
    enabled: isReviewer && enabled,
  });

  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const error = query.error;
  useEffect(() => {
    if (error instanceof ControlScopeError) onAccessChangeRef.current();
  }, [error]);

  const links = query.error ? undefined : query.data;
  return useCallback(
    (checkId: string) => {
      if (isOperator) return evidenceHref(checkId);
      if (!isReviewer) return undefined;
      return links?.get(checkId);
    },
    [isOperator, isReviewer, links],
  );
}
