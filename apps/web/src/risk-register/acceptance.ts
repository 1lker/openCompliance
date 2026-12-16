import { translate } from "../i18n/policiesRisksChecks";
import type { PersonRecord } from "../ui/Person";
import { personOf } from "../people/personRecord";
import { isValidMemberId } from "../assignment-members/transport";
import { isControlDate } from "../controls/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { isRecord, isTimestamp, isTrimmedText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";

/**
 * Why a risk is accepted: the four reason codes of the risk acceptance playbook, with a concise
 * option label and summary for forms alongside the full label and official definition.
 */
export const riskAcceptanceReasons = {
  RESIDUAL_RISK_WITHIN_APPETITE: {
    get shortLabel() { return translate("risks.appetiteShort"); },
    get summary() { return translate("risks.appetiteSummary"); },
    get label() { return translate("risks.appetiteLabel"); },
    get whenValid() { return translate("risks.appetiteDefinition"); },
  },
  PROPORTIONALITY_COST_VS_IMPACT: {
    get shortLabel() { return translate("risks.costShort"); },
    get summary() { return translate("risks.costSummary"); },
    get label() { return translate("risks.costLabel"); },
    get whenValid() { return translate("risks.costDefinition"); },
  },
  SHARED_CLOUD_PLATFORM_LIMITATION: {
    get shortLabel() { return translate("risks.platformShort"); },
    get summary() { return translate("risks.platformSummary"); },
    get label() { return translate("risks.platformLabel"); },
    get whenValid() { return translate("risks.platformDefinition"); },
  },
  INSURED_OR_CONTRACTUALLY_CAPPED: {
    get shortLabel() { return translate("risks.transferredShort"); },
    get summary() { return translate("risks.transferredSummary"); },
    get label() { return translate("risks.transferredLabel"); },
    get whenValid() { return translate("risks.transferredDefinition"); },
  },
} as const;
export type RiskAcceptanceReason = keyof typeof riskAcceptanceReasons;
export const riskAcceptanceReasonCodes = Object.keys(riskAcceptanceReasons) as RiskAcceptanceReason[];

/**
 * Where an acceptance stands now: waiting for an approver, approved, approved and past its review
 * date (back in the queue), rejected, withdrawn by its proposer, lapsed (its review date passed
 * without a decision), or for an earlier revision of the risk than the current one.
 */
export const riskAcceptanceStates = ["pending", "approved", "review_due", "rejected", "withdrawn", "lapsed", "superseded"] as const;
export type RiskAcceptanceState = (typeof riskAcceptanceStates)[number];

/** Label for the acceptance's review date, or null when the date does not govern anything. */
export function riskReviewDateLabel(state: RiskAcceptanceState): string | null {
  switch (state) {
    case "approved":
      return translate("risks.reviewOn");
    case "review_due":
      return translate("risks.reviewWasDue");
    case "pending":
    case "lapsed":
      return translate("risks.requestedReview");
    case "rejected":
    case "withdrawn":
    case "superseded":
      return null;
  }
}

export type RiskAcceptanceDecision = {
  decision: "approved" | "rejected";
  reason: string;
  decidedAt: string;
  decidedByMemberId: string;
  decidedBy?: PersonRecord;
  /** The proposer or the risk owner approved it without an independent approver. */
  singleOperator: boolean;
};

export type RiskAcceptanceWithdrawal = {
  withdrawnAt: string;
  withdrawnByMemberId: string;
  withdrawnBy?: PersonRecord;
};

/** The newest acceptance of a risk: the proposal and, once decided or withdrawn, that outcome. */
export type RiskAcceptance = {
  id: string;
  riskRevision: number;
  reasonCode: RiskAcceptanceReason;
  reason: string;
  /** UTC date, YYYY-MM-DD. */
  reviewOn: string;
  proposedAt: string;
  proposedByMemberId: string;
  proposedBy?: PersonRecord;
  state: RiskAcceptanceState;
  decision: RiskAcceptanceDecision | null;
  withdrawal?: RiskAcceptanceWithdrawal | null;
};

/** The risk owner's separate acceptance of a residual risk on a specific revision (ISO/IEC 27001 6.1.3 f). */
export type RiskOwnerAcceptance = {
  riskRevision: number;
  acceptedAt: string;
  acceptedByMemberId: string;
  acceptedBy?: PersonRecord;
};

export class RiskAcceptanceShapeError extends Error {}

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new RiskAcceptanceShapeError();
  return value;
}

function reasonCode(value: unknown): value is RiskAcceptanceReason {
  return typeof value === "string" && Object.hasOwn(riskAcceptanceReasons, value);
}

function acceptanceState(value: unknown): value is RiskAcceptanceState {
  return typeof value === "string" && (riskAcceptanceStates as readonly string[]).includes(value);
}

function decodeDecision(value: unknown): RiskAcceptanceDecision | null {
  if (value === null) return null;
  const raw = record(value);
  const { decision, reason, decidedAt, decidedByMemberId, singleOperator } = raw;
  if ((decision !== "approved" && decision !== "rejected") || !isTrimmedText(reason, TEXT_MAX) || !isTimestamp(decidedAt)
    || typeof decidedByMemberId !== "string" || !isValidMemberId(decidedByMemberId)
    || typeof singleOperator !== "boolean" || (singleOperator && decision !== "approved")) {
    throw new RiskAcceptanceShapeError();
  }
  const decidedBy = personOf(raw.decidedBy, decidedByMemberId);
  if (decidedBy === undefined) throw new RiskAcceptanceShapeError();
  return { decision, reason, decidedAt, decidedByMemberId, singleOperator, ...(decidedBy ? { decidedBy } : {}) };
}

function decodeWithdrawal(value: unknown): RiskAcceptanceWithdrawal | null {
  if (value === undefined || value === null) return null;
  const raw = record(value);
  const { withdrawnAt, withdrawnByMemberId } = raw;
  if (!isTimestamp(withdrawnAt) || typeof withdrawnByMemberId !== "string" || !isValidMemberId(withdrawnByMemberId)) {
    throw new RiskAcceptanceShapeError();
  }
  const withdrawnBy = personOf(raw.withdrawnBy, withdrawnByMemberId);
  if (withdrawnBy === undefined) throw new RiskAcceptanceShapeError();
  return { withdrawnAt, withdrawnByMemberId, ...(withdrawnBy ? { withdrawnBy } : {}) };
}

/**
 * Decodes a risk's acceptance as the server sends it. `currentRevision` is the risk revision the
 * record belongs to: an acceptance can name no later one, and only an earlier one is superseded.
 */
export function decodeRiskAcceptance(value: unknown, currentRevision: number): RiskAcceptance | null {
  if (value === undefined || value === null) return null;
  const raw = record(value);
  const { id, riskRevision, reasonCode: code, reason, reviewOn, proposedAt, proposedByMemberId, state } = raw;
  if (!isProgramRecordId(id) || typeof riskRevision !== "number" || !Number.isInteger(riskRevision)
    || riskRevision < 1 || riskRevision > currentRevision || !reasonCode(code) || !isTrimmedText(reason, TEXT_MAX)
    || !isControlDate(reviewOn) || !isTimestamp(proposedAt)
    || typeof proposedByMemberId !== "string" || !isValidMemberId(proposedByMemberId) || !acceptanceState(state)) {
    throw new RiskAcceptanceShapeError();
  }
  const decision = decodeDecision(raw.decision);
  const withdrawal = decodeWithdrawal(raw.withdrawal);
  const proposedBy = personOf(raw.proposedBy, proposedByMemberId);
  if (proposedBy === undefined) throw new RiskAcceptanceShapeError();
  if (withdrawal !== null && (decision !== null || withdrawal.withdrawnByMemberId !== proposedByMemberId)) {
    throw new RiskAcceptanceShapeError();
  }
  const consistent = state === "superseded" ? riskRevision < currentRevision
    : riskRevision === currentRevision && (
      state === "withdrawn" ? decision === null && withdrawal !== null
        : withdrawal === null && (state === "pending" || state === "lapsed" ? decision === null
          : state === "rejected" ? decision?.decision === "rejected"
            : decision?.decision === "approved")
    );
  if (!consistent) throw new RiskAcceptanceShapeError();
  return {
    id, riskRevision, reasonCode: code, reason, reviewOn, proposedAt, proposedByMemberId,
    state, decision, ...(withdrawal ? { withdrawal } : {}), ...(proposedBy ? { proposedBy } : {}),
  };
}

/**
 * Decodes the risk owner's acceptance of the residual risk for `currentRevision`.
 * Payloads without the field read as null.
 */
export function decodeRiskOwnerAcceptance(value: unknown, currentRevision: number): RiskOwnerAcceptance | null {
  if (value === undefined || value === null) return null;
  const raw = record(value);
  const { riskRevision, acceptedAt, acceptedByMemberId } = raw;
  if (typeof riskRevision !== "number" || !Number.isInteger(riskRevision) || riskRevision !== currentRevision
    || !isTimestamp(acceptedAt) || typeof acceptedByMemberId !== "string" || !isValidMemberId(acceptedByMemberId)) {
    throw new RiskAcceptanceShapeError();
  }
  const acceptedBy = personOf(raw.acceptedBy, acceptedByMemberId);
  if (acceptedBy === undefined) throw new RiskAcceptanceShapeError();
  return { riskRevision, acceptedAt, acceptedByMemberId, ...(acceptedBy ? { acceptedBy } : {}) };
}

/** Whether a new acceptance may be proposed for the risk's current revision. */
export function acceptanceOpen(acceptance: RiskAcceptance | null): boolean {
  return acceptance === null || acceptance.state === "rejected" || acceptance.state === "withdrawn"
    || acceptance.state === "lapsed" || acceptance.state === "review_due" || acceptance.state === "superseded";
}

/** Why the server refused an approver, as the decision form says it. */
export const riskApproverRefusals = {
  get approver_is_proposer() { return translate("risks.proposedByYou"); },
  get approver_is_risk_owner() { return translate("risks.ownedByYou"); },
} as const;
