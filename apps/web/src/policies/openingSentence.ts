import { formatInlineCount, formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import type { PolicyDetail, PolicyRevision, PolicyRosterCounts } from "./transport";

/** The calm half says what waits; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** What a policy's record page says first: whether it applies and who has read it, then what still waits. */
export type PolicyOpening = {
  strong: string;
  calm: string[];
};

/** Who acknowledged the revision in force: its counts, or why they are not here. */
export type PolicyAcknowledgements =
  | { status: "ready"; counts: Pick<PolicyRosterCounts, "acknowledged" | "overdue" | "pending" | "requiredTotal"> }
  | { status: "loading" | "failed" | "hidden" };

/** Where the revision that is not in force yet stands, or null for one that needs nothing. */
function revisionSentence(revision: PolicyRevision): string | null {
  const value = formatInlineCount(revision.revision);
  switch (revision.state) {
    case "draft":
      return translate("policies.opening.draft", { value });
    case "in_review":
      return translate("policies.opening.inReview", { value });
    case "changes_requested":
      return translate("policies.opening.changesRequested", { value });
    case "approved":
      return revision.publication
        ? translate("policies.opening.scheduled", { value, date: formatInlineDate(revision.publication.effectiveFrom) })
        : translate("policies.opening.approved", { value });
    case "in_force":
    case "superseded":
    case "retired":
      return null;
  }
}

export function policyOpening(
  { policy, currentRevision }: Pick<PolicyDetail, "policy" | "currentRevision">,
  acknowledgements: PolicyAcknowledgements,
): PolicyOpening {
  if (policy.currentState === "retired" || policy.retiredAt) {
    return {
      strong: policy.retiredAt
        ? translate("policies.opening.retired", { date: formatInlineDate(policy.retiredAt) })
        : translate("policies.opening.retiredUndated"),
      calm: [translate("policies.opening.noLongerApplies")],
    };
  }
  const pending = revisionSentence(currentRevision);
  if (policy.inForceRevision === null) {
    return { strong: translate("policies.opening.notInForce"), calm: pending ? [pending] : [] };
  }

  const inForce = policy.effectiveFrom
    ? translate("policies.opening.inForceSince", { date: formatInlineDate(policy.effectiveFrom) })
    : translate("policies.opening.inForce");
  const late = policy.reviewDue && policy.nextReviewOn
    ? translate("policies.opening.reviewLate", { date: formatInlineDate(policy.nextReviewOn) })
    : null;
  const waiting = [late, pending].filter((sentence) => sentence !== null);

  if (acknowledgements.status !== "ready") {
    const failed = acknowledgements.status === "failed" ? [translate("policies.opening.acknowledgementsFailed")] : [];
    return { strong: inForce, calm: [...failed, ...waiting].slice(0, WAITING_MAX) };
  }
  const { acknowledged, requiredTotal } = acknowledgements.counts;
  if (requiredTotal === 0) {
    return { strong: inForce, calm: [...waiting, translate("policies.opening.nobodyAsked")].slice(0, WAITING_MAX) };
  }
  return {
    strong: acknowledged >= requiredTotal
      ? translate("policies.opening.allAcknowledged", { count: requiredTotal, value: formatInlineCount(requiredTotal) })
      : translate("policies.opening.someAcknowledged", {
        count: requiredTotal, acknowledged: formatInlineCount(acknowledged), value: formatInlineCount(requiredTotal),
      }),
    calm: [...waiting, inForce].slice(0, WAITING_MAX),
  };
}
