import type { PersonRecord } from "../ui/Person";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { personOf } from "../people/personRecord";
import { isValidMemberId } from "../assignment-members/transport";
import { isControlDate } from "../controls/transport";
import { trimProgramText, isProgramRecordId } from "../program-scope/transport";

/**
 * Why a risk is accepted: the four reason codes of the risk acceptance playbook, with its label and
 * when each is valid, as written there.
 */
export const riskAcceptanceReasons = {
  RESIDUAL_RISK_WITHIN_APPETITE: {
    label: "Residual risk within approved organizational risk appetite",
    whenValid: "After existing controls, remaining likelihood and impact fall below the organization's approved risk-acceptance threshold and further mitigation cost is disproportionate to risk reduction.",
  },
  PROPORTIONALITY_COST_VS_IMPACT: {
    label: "Mitigation cost grossly disproportionate to low impact",
    whenValid: "Low-severity or edge-case threat where technical/financial cost of full elimination clearly exceeds worst-case operational or privacy impact, documented via NIST SP 800-30 risk assessment.",
  },
  SHARED_CLOUD_PLATFORM_LIMITATION: {
    label: "Inherent third-party cloud/SaaS platform architecture limit",
    whenValid: "Risk stems from a well-understood shared-responsibility boundary of a vetted Tier-1 cloud/SaaS provider (covered by provider assurance reports and contractual terms) where customer-side controls are maximized.",
  },
  INSURED_OR_CONTRACTUALLY_CAPPED: {
    label: "Residual financial impact partially transferred with documented acceptance of remainder",
    whenValid: "Combined with treatment strategy 'transfer' (cyber insurance or contractual indemnity); explicitly accepts any remaining operational/reputational residual risk not covered by insurance.",
  },
} as const;
export type RiskAcceptanceReason = keyof typeof riskAcceptanceReasons;
export const riskAcceptanceReasonCodes = Object.keys(riskAcceptanceReasons) as RiskAcceptanceReason[];

/**
 * Where an acceptance stands now: waiting for an approver, approved, approved and past its review
 * date (back in the queue), rejected, or for an earlier revision of the risk than the current one.
 */
export const riskAcceptanceStates = ["pending", "approved", "review_due", "rejected", "lapsed", "superseded"] as const;
export type RiskAcceptanceState = (typeof riskAcceptanceStates)[number];
export const riskAcceptanceStateLabels: Record<RiskAcceptanceState, string> = {
  pending: "Awaiting approval",
  approved: "Accepted",
  review_due: "Review due",
  rejected: "Not accepted",
  lapsed: "Not decided in time",
  superseded: "Earlier revision",
};

/** Label for the acceptance's review date, or null when the date does not govern anything. */
export function riskReviewDateLabel(state: RiskAcceptanceState): string | null {
  switch (state) {
    case "approved":
      return "Review on";
    case "review_due":
      return "Review was due";
    case "pending":
    case "lapsed":
      return "Requested review on";
    case "rejected":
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

/** The newest acceptance of a risk: the proposal and, once an approver decided it, the decision. */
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
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new RiskAcceptanceShapeError();
  return value as Record<string, unknown>;
}

function validText(value: unknown, max: number): value is string {
  return typeof value === "string" && value === trimProgramText(value)
    && value.length > 0 && !value.includes("\0") && [...value].length <= max;
}

function timestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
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
  if ((decision !== "approved" && decision !== "rejected") || !validText(reason, 2000) || !timestamp(decidedAt)
    || typeof decidedByMemberId !== "string" || !isValidMemberId(decidedByMemberId)
    || typeof singleOperator !== "boolean" || (singleOperator && decision !== "approved")) {
    throw new RiskAcceptanceShapeError();
  }
  const decidedBy = personOf(raw.decidedBy, decidedByMemberId);
  if (decidedBy === undefined) throw new RiskAcceptanceShapeError();
  return { decision, reason, decidedAt, decidedByMemberId, singleOperator, ...(decidedBy ? { decidedBy } : {}) };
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
    || riskRevision < 1 || riskRevision > currentRevision || !reasonCode(code) || !validText(reason, 2000)
    || !isControlDate(reviewOn) || !timestamp(proposedAt)
    || typeof proposedByMemberId !== "string" || !isValidMemberId(proposedByMemberId) || !acceptanceState(state)) {
    throw new RiskAcceptanceShapeError();
  }
  const decision = decodeDecision(raw.decision);
  const proposedBy = personOf(raw.proposedBy, proposedByMemberId);
  if (proposedBy === undefined) throw new RiskAcceptanceShapeError();
  const consistent = state === "superseded" ? riskRevision < currentRevision
    : riskRevision === currentRevision && (state === "pending" || state === "lapsed" ? decision === null
      : state === "rejected" ? decision?.decision === "rejected"
        : decision?.decision === "approved");
  if (!consistent) throw new RiskAcceptanceShapeError();
  return {
    id, riskRevision, reasonCode: code, reason, reviewOn, proposedAt, proposedByMemberId,
    state, decision, ...(proposedBy ? { proposedBy } : {}),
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
    || !timestamp(acceptedAt) || typeof acceptedByMemberId !== "string" || !isValidMemberId(acceptedByMemberId)) {
    throw new RiskAcceptanceShapeError();
  }
  const acceptedBy = personOf(raw.acceptedBy, acceptedByMemberId);
  if (acceptedBy === undefined) throw new RiskAcceptanceShapeError();
  return { riskRevision, acceptedAt, acceptedByMemberId, ...(acceptedBy ? { acceptedBy } : {}) };
}

/** Whether a new acceptance may be proposed for the risk's current revision. */
export function acceptanceOpen(acceptance: RiskAcceptance | null): boolean {
  return acceptance === null || acceptance.state === "rejected" || acceptance.state === "lapsed"
    || acceptance.state === "review_due" || acceptance.state === "superseded";
}

/** The single-operator mark on a decided acceptance: who approved it without an independent approver. */
export function riskSingleOperatorText(acceptance: RiskAcceptance): string {
  const who = acceptance.decision?.decidedByMemberId === acceptance.proposedByMemberId ? "the proposer" : "the risk owner";
  return `${NO_INDEPENDENT_APPROVER}: ${who} approved this acceptance.`;
}

/** Why the server refused an approver, as the decision form says it. */
export const riskApproverRefusals = {
  approver_is_proposer: "You proposed this acceptance, so another approver decides it. On a team of one, approve it without an independent approver.",
  approver_is_risk_owner: "You own this risk, so another approver decides its acceptance. On a team of one, approve it without an independent approver.",
} as const;
