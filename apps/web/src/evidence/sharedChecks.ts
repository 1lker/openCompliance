import {
  feedbackSelectionKey,
  followUpsForTarget,
  latestDispositionsByTarget,
  type TargetDispositionSummary,
  type TargetFollowUpSummary,
} from "../audit-engagements/helpers";
import type { WorkspaceAccess } from "../api";
import {
  getAuditEngagement,
  listAuditEngagementFeedback,
  listAuditEngagements,
} from "../audit-engagements/transport";
import type { AuditEngagement, AuditFeedbackEvent, FollowUpTurnState, PinnedSelection } from "../audit-engagements/types";
import { ControlScopeError } from "../controls/transport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, isRecordLevelForbiddenError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";

export type PinnedCheckSelection = Extract<PinnedSelection, { kind: "check" }>;

export type SharedCheckFollowUp = TargetFollowUpSummary & {
  turnState: FollowUpTurnState;
};

export type SharedCheckItem = {
  key: string;
  engagement: AuditEngagement;
  selection: PinnedCheckSelection;
  disposition?: TargetDispositionSummary;
  followUps: SharedCheckFollowUp[];
};

type LoadedSharedChecks = {
  items: SharedCheckItem[];
  failedCount: number;
};

function isOpenForReviewer(engagement: AuditEngagement): boolean {
  return !engagement.revokedAt && (engagement.state === "released" || engagement.state === "in_review");
}

async function listAllOpenReviewerEngagements(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<AuditEngagement[]> {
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

async function listAllEngagementFeedback(
  engagementId: string,
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<{ entries: AuditFeedbackEvent[]; followUpStates: Record<string, FollowUpTurnState> }> {
  const entries: AuditFeedbackEvent[] = [];
  const followUpStates: Record<string, FollowUpTurnState> = {};
  const seenIds = new Set<string>();
  const seenCursors = new Set<string>();
  let before: string | undefined;

  while (true) {
    const page = await listAuditEngagementFeedback(engagementId, before, withRequestTimeout(signal));
    if (!sameMemberScope(page.access, access)) throw new ControlScopeError();
    for (const entry of page.entries) {
      if (seenIds.has(entry.id)) continue;
      seenIds.add(entry.id);
      entries.push(entry);
    }
    if (page.followUpStates) {
      for (const [id, state] of Object.entries(page.followUpStates)) {
        if (!(id in followUpStates)) followUpStates[id] = state;
      }
    }
    const next = page.nextBefore ?? undefined;
    if (!next || seenCursors.has(next)) break;
    seenCursors.add(next);
    before = next;
  }

  return { entries, followUpStates };
}

export async function loadSharedChecks(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<LoadedSharedChecks> {
  const engagements = await listAllOpenReviewerEngagements(access, signal);
  if (engagements.length === 0) return { items: [], failedCount: 0 };

  const settled = await Promise.allSettled(
    engagements.map(async (engagement) => {
      const [detail, feedback] = await Promise.all([
        getAuditEngagement(engagement.id, withRequestTimeout(signal)),
        listAllEngagementFeedback(engagement.id, access, signal),
      ]);
      if (!sameMemberScope(detail.access, access)) {
        throw new ControlScopeError();
      }
      return { detail, feedback };
    }),
  );
  signal.throwIfAborted();

  let firstError: unknown;
  let failedCount = 0;
  let fulfilled = 0;
  const items: SharedCheckItem[] = [];

  for (const result of settled) {
    if (result.status === "rejected") {
      if (
        result.reason instanceof ControlScopeError
        || (isAuthError(result.reason) && !isRecordLevelForbiddenError(result.reason))
      ) {
        throw result.reason;
      }
      if (isNotFoundError(result.reason)) {
        continue;
      }
      failedCount += 1;
      if (firstError === undefined) firstError = result.reason;
      continue;
    }
    fulfilled += 1;
    const { detail, feedback } = result.value;
    if (!isOpenForReviewer(detail.engagement)) continue;
    const dispositions = latestDispositionsByTarget(feedback.entries);
    const statesById = feedback.followUpStates;
    for (const selection of detail.selections) {
      if (selection.kind !== "check") continue;
      const targetKey = feedbackSelectionKey(selection);
      const followUps = followUpsForTarget(feedback.entries, selection).map((entry) => ({
        ...entry,
        turnState:
          statesById[entry.id]
          ?? (entry.resolved
            ? "resolved"
            : entry.replyCount > 0
              ? "waiting_on_reviewer"
              : "waiting_on_operator"),
      }));
      items.push({
        key: `${detail.engagement.id}:${selection.checkId}:${selection.evidenceRevisionDigest}`,
        engagement: detail.engagement,
        selection,
        disposition: dispositions.get(targetKey),
        followUps,
      });
    }
  }

  if (fulfilled === 0 && firstError !== undefined) throw firstError;
  return { items, failedCount };
}
