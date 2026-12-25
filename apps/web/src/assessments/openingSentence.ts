import { formatInlineDate } from "../i18n/policiesRisksChecks";
import { formatInlineCount, translate } from "../i18n/privacy";
import { personName } from "../ui/Person";
import type { Kind, Version } from "./queries";

/** The calm half says what waits or is missing; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** What an assessment's record page says first: the decision, or how far it got. */
export type AssessmentOpening = {
  strong: string;
  calm: string[];
};

/** The decision of an approved version, by the outcomes its form offers. */
const DECISION_KEYS: Record<string, string> = {
  approved: "assessment.opening.approved",
  approved_with_measures: "assessment.opening.approvedWithMeasures",
  consult_authority: "assessment.opening.consult",
  rejected: "assessment.opening.rejected",
  proceed: "assessment.opening.proceed",
  suspend: "assessment.opening.suspend",
};

/** Whether the next review of an approved version has passed. A replaced version is reviewed through the newer one. */
export function isReviewLate({ fields, superseded }: Version): boolean {
  return fields.status === "approved" && !superseded && Boolean(fields.reviewDate && fields.reviewDate < new Date().toISOString().slice(0, 10));
}

/** Before the named person approved from their own account, whoever recorded the version entered the approval. */
export function isEnteredForApprover({ fields, approver, recordedBy }: Version): boolean {
  return fields.status === "approved" && !fields.singleOperator && approver !== null && approver !== undefined && approver.id !== recordedBy.id;
}

function standing({ fields, approver, awaitingApproval, legacy }: Version): { strong: string; next: (string | null)[] } {
  if (awaitingApproval && approver) {
    return {
      strong: translate("assessment.opening.waits", { name: personName(approver) }),
      next: [translate("assessment.opening.proposed")],
    };
  }
  const key = fields.outcome ? DECISION_KEYS[fields.outcome] : undefined;
  switch (fields.status) {
    case "approved":
      return {
        strong: translate(key ?? "assessment.opening.approvedPlain"),
        next: [key ? null : translate("assessment.opening.noDecision")],
      };
    case "draft":
    case "in_review":
    case "needs_update":
      return {
        strong: translate(`assessment.opening.${fields.status}`),
        // A record from before the full form was decided when it was entered, also where it needs an update since.
        next: [translate((legacy && key) || (fields.outcome ? "assessment.opening.proposed" : "assessment.opening.noDecision"))],
      };
  }
}

/** How many risks to people a DPIA records and how many are severe: what the bar under the sentence counts. */
function risksSentence({ fields }: Version): string | null {
  const harms = fields.harms ?? [];
  if (harms.length === 0) return null;
  const high = harms.filter((harm) => harm.severity === "high").length;
  return translate(high > 0 ? "assessment.opening.risksHigh" : "assessment.opening.risksNoneHigh", {
    count: harms.length, value: formatInlineCount(harms.length), high: formatInlineCount(high),
  });
}

/** Where an assessment version stands, true in every state, from what the version holds. */
export function assessmentOpening(kind: Kind, row: Version): AssessmentOpening {
  const { fields } = row;
  const { strong, next } = standing(row);
  const calm = [
    // These two stay whatever else is open: they say how far the version can be relied on.
    row.superseded ? translate("assessment.previous") : null,
    row.legacy ? translate("assessment.legacy") : null,
    fields.status === "approved" && fields.singleOperator ? translate("assessment.opening.notIndependent") : null,
    isEnteredForApprover(row) ? translate("assessment.opening.enteredForApprover", { name: personName(row.recordedBy) }) : null,
    isReviewLate(row) && fields.reviewDate
      ? translate("assessment.opening.reviewWasDue", { date: formatInlineDate(fields.reviewDate) })
      : null,
    ...next,
    kind === "dpia" && !fields.harms?.length ? translate("assessment.opening.noRisks") : null,
    fields.residualRisk?.trim() ? null : translate("assessment.opening.noResidual"),
  ].filter((sentence) => sentence !== null);
  const risks = kind === "dpia" ? risksSentence(row) : null;
  return { strong, calm: [...calm.slice(0, WAITING_MAX), ...(risks ? [risks] : [])] };
}
