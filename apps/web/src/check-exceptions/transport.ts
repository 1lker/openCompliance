import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { isProgramRecordId, trimProgramText } from "../program-scope/transport";
import type { VerifiedProof } from "../remediation/types";
import { sameAccess } from "../workspace-session/selectors";

export type Decision = "approved" | "rejected";
type ExceptionState = "pending" | "approved" | "rejected" | "expired";
type CompensatingControl = { controlId: string; controlRevision: number; controlTitle: string };
type Proposal = {
  ownerMemberId: string;
  reason: string;
  expiresAt: string;
  compensatingControl?: CompensatingControl;
  /** The risk the exception accepts, chosen from the risk register. */
  riskId?: string | null;
  /** The newest earlier exception this proposal renews. */
  renewsExceptionId?: string | null;
};
type RecordedDecision = { decision: Decision; reason: string; decidedByMemberId: string; decidedAt: string };
export type VerifiedRetest = {
  remediationId: string;
  proofRunId: string;
  proofCheckId: string;
  proofEvidenceRevisionDigest: string;
  observedAt: string;
  verifiedAt: string;
  verifiedByMemberId: string;
  linkedAt: string;
  linkedByMemberId: string;
};
export type RetestCandidate = { id: string; proof: VerifiedProof };
export type CheckException = Proposal & {
  id: string;
  proposedByMemberId: string;
  proposedAt: string;
  state: ExceptionState;
  decision: RecordedDecision | null;
  verifiedRetest?: VerifiedRetest;
  riskTitle?: string | null;
};
export type ExceptionResponse = {
  eligible: boolean;
  exception: CheckException | null;
  /** Earlier exceptions of the check, newest first: the renewal chain. */
  earlier: CheckException[];
  serverClockOffset: number;
};
export type ExceptionScope = { access: WorkspaceAccess; checkId: string; digest: string; expectedExceptionId?: string };
export type ExceptionDraft =
  | { kind: "proposal"; proposal: Proposal }
  | { kind: "decision"; exceptionId: string; decision: Decision; reason: string; compensatingControl?: CompensatingControl }
  | { kind: "retest"; exception: CheckException; remediation: RetestCandidate };

export class ExceptionScopeError extends Error {
  constructor(readonly recheckSession = false) { super(); }
}
export class ExceptionApiError extends ApiError {
  constructor(status: number, readonly code?: string) { super(status); }
}

const digestPattern = /^sha256:[0-9a-f]{64}$/;
const timestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/;
const exceptionIdPattern = /^[1-9][0-9]{0,18}$/;
const invalidReasonCharacter = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;

export function normalizeReason(value: string) {
  const reason = trimProgramText(value);
  return reason && !invalidReasonCharacter.test(reason) && [...reason].length <= 2000 ? reason : undefined;
}

export function parseUtcExpiry(value: string) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/.test(value)) return;
  const parsed = new Date(`${value}Z`);
  if (!Number.isFinite(parsed.getTime()) || !parsed.toISOString().startsWith(value)) return;
  return parsed.toISOString();
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new ExceptionScopeError();
  return value as Record<string, unknown>;
}

function timestamp(value: unknown): value is string {
  return typeof value === "string" && timestampPattern.test(value) && Number.isFinite(Date.parse(value));
}

function exceptionId(value: unknown): value is string {
  return typeof value === "string" && exceptionIdPattern.test(value) && BigInt(value) <= 9223372036854775807n;
}

function reasonText(value: unknown): value is string {
  return typeof value === "string" && normalizeReason(value) === value;
}

function decodeDecision(value: unknown): RecordedDecision | null {
  if (value === null) return null;
  const { decision, reason, decidedByMemberId, decidedAt } = record(value);
  if ((decision !== "approved" && decision !== "rejected") || !reasonText(reason)
    || !isValidMemberId(decidedByMemberId) || !timestamp(decidedAt)) throw new ExceptionScopeError();
  return { decision, reason, decidedByMemberId, decidedAt };
}

function decodeCompensatingControl(value: unknown): CompensatingControl | undefined {
  if (value == null) return;
  const { controlId, controlRevision, controlTitle } = record(value);
  if (!isProgramRecordId(controlId) || !isRevisionNumber(controlRevision)
    || typeof controlTitle !== "string" || !controlTitle || trimProgramText(controlTitle) !== controlTitle
    || controlTitle.includes("\0") || [...controlTitle].length > 160) throw new ExceptionScopeError();
  return { controlId, controlRevision, controlTitle };
}

function sameCompensatingControl(actual?: CompensatingControl, expected?: CompensatingControl) {
  return actual?.controlId === expected?.controlId && actual?.controlRevision === expected?.controlRevision
    && actual?.controlTitle === expected?.controlTitle;
}

function decodeVerifiedRetest(value: unknown): VerifiedRetest | undefined {
  if (value == null) return;
  const {
    remediationId, proofRunId, proofCheckId, proofEvidenceRevisionDigest, observedAt, verifiedAt, verifiedByMemberId, linkedAt, linkedByMemberId,
  } = record(value);
  if (!isProgramRecordId(remediationId) || !isProgramRecordId(proofRunId) || typeof proofCheckId !== "string" || !proofCheckId
    || typeof proofEvidenceRevisionDigest !== "string" || !digestPattern.test(proofEvidenceRevisionDigest)
    || !timestamp(observedAt) || !timestamp(verifiedAt) || !timestamp(linkedAt)
    || !isValidMemberId(verifiedByMemberId) || !isValidMemberId(linkedByMemberId)) throw new ExceptionScopeError();
  return { remediationId, proofRunId, proofCheckId, proofEvidenceRevisionDigest, observedAt, verifiedAt, verifiedByMemberId, linkedAt, linkedByMemberId };
}

function decodeException(value: unknown): CheckException | null {
  if (value === null) return null;
  const {
    id, ownerMemberId, proposedByMemberId, proposedAt, reason, expiresAt, state, decision, compensatingControl, verifiedRetest,
    riskId, riskTitle, renewsExceptionId,
  } = record(value);
  if (!exceptionId(id) || !isValidMemberId(ownerMemberId) || !isValidMemberId(proposedByMemberId)
    || !timestamp(proposedAt) || !timestamp(expiresAt) || !reasonText(reason)
    || (state !== "pending" && state !== "approved" && state !== "rejected" && state !== "expired")
    || (riskId != null && !isProgramRecordId(riskId)) || (riskTitle != null && typeof riskTitle !== "string")
    || (renewsExceptionId != null && !exceptionId(renewsExceptionId))) {
    throw new ExceptionScopeError();
  }
  const recorded = decodeDecision(decision);
  if ((state === "pending" && recorded !== null) || (state === "approved" && recorded?.decision !== "approved")
    || (state === "rejected" && recorded?.decision !== "rejected") || (state === "expired" && recorded?.decision === "rejected")) {
    throw new ExceptionScopeError();
  }
  return {
    id, ownerMemberId, proposedByMemberId, proposedAt, reason, expiresAt, state, decision: recorded,
    compensatingControl: decodeCompensatingControl(compensatingControl),
    verifiedRetest: decodeVerifiedRetest(verifiedRetest),
    riskId: (riskId as string | null | undefined) ?? null,
    riskTitle: (riskTitle as string | null | undefined) ?? null,
    renewsExceptionId: (renewsExceptionId as string | null | undefined) ?? null,
  };
}

function endpoint({ access, checkId, digest, expectedExceptionId }: ExceptionScope) {
  if ((access.role !== "operator" && access.role !== "reviewer") || access.workspaceId === "demo"
    || !checkId || !digestPattern.test(digest)) throw new ExceptionScopeError();
  if (expectedExceptionId !== undefined && (access.role !== "operator" || !exceptionId(expectedExceptionId))) throw new ExceptionScopeError();
  return `/api/checks/${encodeURIComponent(checkId)}/exceptions`;
}

async function request(scope: ExceptionScope, path: string, signal: AbortSignal, body?: object): Promise<ExceptionResponse> {
  const response = await fetch(path, {
    method: body ? "POST" : "GET", cache: "no-store", mode: "same-origin", credentials: "same-origin", redirect: "error",
    ...(body ? { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
    signal,
  });
  const text = await response.text();
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    if (!response.ok) throw new ExceptionApiError(response.status);
    throw new ExceptionScopeError();
  }
  if (!response.ok) {
    const error = value && typeof value === "object" && "error" in value ? value.error : undefined;
    throw new ExceptionApiError(response.status, typeof error === "string" ? error : undefined);
  }
  const { access, checkId, evidenceRevisionDigest, eligible, exception, earlier = [] } = record(value);
  let actual: WorkspaceAccess;
  try {
    actual = decodeWorkspaceAccess(access);
  } catch {
    throw new ExceptionScopeError();
  }
  if (!sameAccess(actual, scope.access)) throw new ExceptionScopeError(true);
  if (checkId !== scope.checkId || evidenceRevisionDigest !== scope.digest
    || typeof eligible !== "boolean" || (response.status !== 200 && (!body || response.status !== 201))) {
    throw new ExceptionScopeError();
  }
  const serverTime = Date.parse(response.headers.get("date") ?? "");
  const serverClockOffset = Number.isFinite(serverTime) ? serverTime - Date.now() : 0;
  const decoded = decodeException(exception);
  if (decoded?.verifiedRetest?.proofCheckId === scope.checkId) throw new ExceptionScopeError();
  if (scope.expectedExceptionId !== undefined && decoded?.id !== scope.expectedExceptionId) throw new ExceptionScopeError();
  if (!Array.isArray(earlier)) throw new ExceptionScopeError();
  const chain = earlier.map(decodeException).filter((item): item is CheckException => item !== null);
  return { eligible, exception: decoded, earlier: chain, serverClockOffset };
}

export function loadCheckException(scope: ExceptionScope, signal: AbortSignal) {
  const query = new URLSearchParams({ evidenceRevisionDigest: scope.digest });
  return request(scope, `${endpoint(scope)}?${query}`, signal);
}

function sameProposal(actual: CheckException, expected: CheckException) {
  return actual.id === expected.id && actual.ownerMemberId === expected.ownerMemberId
    && actual.proposedByMemberId === expected.proposedByMemberId && actual.proposedAt === expected.proposedAt
    && actual.reason === expected.reason && actual.expiresAt === expected.expiresAt
    && sameCompensatingControl(actual.compensatingControl, expected.compensatingControl);
}

function retainedDecision(actual: RecordedDecision | null, expected: RecordedDecision | null) {
  return !expected || (actual?.decision === expected.decision && actual.reason === expected.reason
    && actual.decidedByMemberId === expected.decidedByMemberId && actual.decidedAt === expected.decidedAt);
}

export async function saveCheckException(scope: ExceptionScope, draft: ExceptionDraft, requestId: string, signal: AbortSignal) {
  const { access, digest } = scope;
  const path = endpoint(scope);
  const binding = { workspaceId: access.workspaceId, memberId: access.memberId, requestId, evidenceRevisionDigest: digest };
  if (draft.kind === "retest") {
    const { exception, remediation } = draft;
    if (!exceptionId(exception.id) || !isProgramRecordId(remediation.id)) throw new ExceptionScopeError();
    const result = await request(scope, `${path}/${encodeURIComponent(exception.id)}/retest`, signal, {
      ...binding, remediationId: remediation.id,
    });
    const saved = result.exception;
    const proof = saved?.verifiedRetest;
    if (!saved || !proof || !sameProposal(saved, exception) || !retainedDecision(saved.decision, exception.decision)
      || proof.remediationId !== remediation.id || proof.proofRunId !== remediation.proof.runId
      || proof.proofCheckId !== remediation.proof.checkId || proof.observedAt !== remediation.proof.observedAt
      || proof.verifiedAt !== remediation.proof.verifiedAt || proof.verifiedByMemberId !== remediation.proof.verifiedBy
      || proof.linkedByMemberId !== access.memberId) throw new ExceptionScopeError();
    return result;
  }
  if (draft.kind === "decision" && !exceptionId(draft.exceptionId)) throw new ExceptionScopeError();
  const expectedControl = draft.kind === "proposal" ? draft.proposal.compensatingControl : draft.compensatingControl;
  const result = draft.kind === "proposal"
    ? await request(scope, path, signal, {
      ...binding, ownerMemberId: draft.proposal.ownerMemberId, reason: draft.proposal.reason, expiresAt: draft.proposal.expiresAt,
      ...(expectedControl && { compensatingControl: { controlId: expectedControl.controlId, controlRevision: expectedControl.controlRevision } }),
      ...(draft.proposal.riskId && { riskId: draft.proposal.riskId }),
      ...(draft.proposal.renewsExceptionId && { renewsExceptionId: draft.proposal.renewsExceptionId }),
    })
    : await request(scope, `${path}/${encodeURIComponent(draft.exceptionId)}/decision`, signal,
      { ...binding, decision: draft.decision, reason: draft.reason });
  const saved = result.exception;
  if (!saved || !sameCompensatingControl(saved.compensatingControl, expectedControl)) throw new ExceptionScopeError();
  if (draft.kind === "proposal") {
    if (saved.ownerMemberId !== draft.proposal.ownerMemberId || saved.proposedByMemberId !== access.memberId
      || saved.reason !== draft.proposal.reason || Date.parse(saved.expiresAt) !== Date.parse(draft.proposal.expiresAt)) {
      throw new ExceptionScopeError();
    }
  } else if (saved.id !== draft.exceptionId || saved.decision?.decision !== draft.decision
    || saved.decision.reason !== draft.reason || saved.decision.decidedByMemberId !== access.memberId) {
    throw new ExceptionScopeError();
  }
  return result;
}
