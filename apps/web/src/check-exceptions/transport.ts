import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { peopleOf, personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import {
  riskAcceptanceReasonCodes, riskAcceptanceReasons, type RiskAcceptanceReason,
} from "../risk-register/acceptance";
import { sameAccess } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { codePointLength, isRecord, isTrimmedText, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { PersonRecord } from "../ui/Person";

export { riskAcceptanceReasonCodes as exceptionReasonCodes, riskAcceptanceReasons as exceptionReasons };
export type ExceptionReasonCode = RiskAcceptanceReason;

export function isExceptionReasonCode(value: unknown): value is ExceptionReasonCode {
  return typeof value === "string" && Object.hasOwn(riskAcceptanceReasons, value);
}

export type Decision = "approved" | "rejected";
export type ExceptionState = "pending" | "approved" | "rejected" | "withdrawn" | "expired" | "lapsed" | "undecidable";
const exceptionStates: readonly unknown[] = ["pending", "approved", "rejected", "withdrawn", "expired", "lapsed", "undecidable"];

function isExceptionState(value: unknown): value is ExceptionState {
  return exceptionStates.includes(value);
}
type CompensatingControl = { controlId: string; controlRevision: number; controlTitle: string };
type Proposal = {
  ownerMemberId: string;
  reasonCode: ExceptionReasonCode;
  reason: string;
  expiresAt: string;
  compensatingControl?: CompensatingControl;
  /** The risk the exception accepts, chosen from the risk register. */
  riskId?: string | null;
  /** The newest earlier exception this proposal renews. */
  renewsExceptionId?: string | null;
  /** IDs of the failing resources the exception accepts; absent to accept the whole test on its target. */
  acceptedResources?: string[] | null;
};
/** A resource a failed run failed on: a bucket, a function, a user. */
export type FailingResource = { id: string; name: string };
/** An approved exception of another run that accepts some, not all, of the resources this run failed on. */
export type PartlyAccepted = { exceptionId: string; checkId: string; expiresAt: string; accepted: FailingResource[] };
type RecordedDecision = {
  decision: Decision; reason: string; decidedByMemberId: string; decidedBy?: PersonRecord; decidedAt: string;
  /** The role the decider held: an internal approver, or an external reviewer before exceptions were approved internally. */
  decidedAs?: "operator" | "reviewer";
  /** The proposer or an owner approved it without an independent approver. */
  singleOperator?: boolean;
};
export type RecordedWithdrawal = {
  withdrawnByMemberId: string;
  withdrawnBy?: PersonRecord;
  withdrawnAt: string;
};
export type VerifiedRetest = {
  remediationId: string;
  proofRunId?: string;
  proofCheckId: string;
  proofEvidenceRevisionDigest: string;
  observedAt: string;
  verifiedAt: string;
  verifiedByMemberId?: string;
  verifiedBy?: PersonRecord;
  linkedAt: string;
  linkedByMemberId: string;
  linkedBy?: PersonRecord;
};
export type RetestCandidate = {
  id: string;
  proof: {
    runId?: string;
    checkId: string;
    observedAt: string;
    verifiedAt: string;
    verifiedBy?: string;
    verifiedByPerson?: PersonRecord;
  };
};
export type CheckException = Omit<Proposal, "reasonCode" | "acceptedResources"> & {
  /** The resources it accepts; absent when it accepts the whole test on its target. */
  acceptedResources?: FailingResource[] | null;
  id: string;
  /** The check the exception was recorded on: this run, or another run of the same rule and target. */
  checkId?: string | null;
  /** Structured reason code from the risk acceptance list; null for exceptions recorded before reason codes existed. */
  reasonCode?: ExceptionReasonCode | null;
  owner?: PersonRecord;
  proposedByMemberId: string;
  proposedBy?: PersonRecord;
  proposedAt: string;
  state: ExceptionState;
  decision: RecordedDecision | null;
  withdrawal?: RecordedWithdrawal | null;
  verifiedRetest?: VerifiedRetest;
  riskTitle?: string | null;
};
/** The approved exception that covered a later failed run of its rule and target when the run arrived. */
export type CoveringException = {
  exceptionId: string;
  /** The check the exception was decided on. */
  checkId: string;
  owner: PersonRecord;
  /** Structured reason code from the risk acceptance list; null for exceptions recorded before reason codes existed. */
  reasonCode?: ExceptionReasonCode | null;
  reason: string;
  expiresAt: string;
  state: ExceptionState;
  recordedAt: string;
  /** The role its decider held: an internal approver, or an external reviewer before exceptions were approved internally. */
  decidedAs: "operator" | "reviewer";
  /** The proposer or an owner approved it without an independent approver. */
  singleOperator: boolean;
};
/** One later failed run an exception covered. */
export type CoveredRun = {
  checkId: string;
  checkedAt: string;
  ruleVersion: string;
  evidenceRevisionDigest: string;
  recordedAt: string;
};
export type LaterPass = { checkId: string; checkedAt: string };
export type CoveredRunPage = { runs: CoveredRun[]; nextBefore: string | null };
export type EarlierExceptionPage = { earlier: CheckException[]; nextBefore: string | null };
export type ExceptionResponse = {
  eligible: boolean;
  exception: CheckException | null;
  /** The newest page of earlier exceptions of the check's rule and target, newest first: the renewal chain. */
  earlier: CheckException[];
  /** Pass to `loadEarlierExceptions` for older ones; null when there are none. */
  earlierNextBefore: string | null;
  /** Latest expiry a proposal made now may have, from the server's read; write responses omit it. */
  latestExpiresAt: string | null;
  /** The maximum exception length in months that `latestExpiresAt` comes from, sent with it. */
  maximumMonths: number | null;
  coveredBy: CoveringException | null;
  /** The exception in `earlier`, proposed on another run, that a proposal here waits for while it can still be decided. */
  proposalWaitsFor: string | null;
  /** The resources this run failed on, which a proposal may accept one by one. */
  failingResources: FailingResource[];
  /**
   * Whether what `exception` accepts covers everything this run failed on: false also when the run did not read
   * everything, because named resources never accept incomplete evidence. Null without an exception.
   */
  namesEveryFailure: boolean | null;
  partlyAccepted: PartlyAccepted | null;
  /** The first complete passing run after this failed one; an exception decided here covers no failure after it. */
  laterPass: LaterPass | null;
  /** A remediation task of this check has a passing retest that the exception can link. */
  retestAvailable: boolean;
  serverClockOffset: number;
};
export type ExceptionScope = {
  access: WorkspaceAccess;
  checkId: string;
  digest: string;
  expectedExceptionId?: string;
  /** The member may propose or renew an exception and link its verified retest: program management. */
  followsUp?: boolean;
};
export type ExceptionDraft =
  | { kind: "proposal"; proposal: Proposal }
  | {
    kind: "decision"; exceptionId: string; decision: Decision; reason: string; compensatingControl?: CompensatingControl;
    /** Approve as the proposer or an owner, without an independent approver. */
    singleOperator?: boolean;
  }
  | { kind: "withdraw"; exceptionId: string; exception: CheckException }
  | { kind: "retest"; exception: CheckException; remediation: RetestCandidate };

export class ExceptionScopeError extends Error {
  constructor(readonly recheckSession = false) { super(); }
}

const digestPattern = /^sha256:[0-9a-f]{64}$/;
const timestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/;
const exceptionIdPattern = /^[1-9][0-9]{0,18}$/;
const invalidReasonCharacter = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;

export function normalizeReason(value: string) {
  const reason = trimProgramText(value);
  return reason && !invalidReasonCharacter.test(reason) && codePointLength(reason) <= TEXT_MAX ? reason : undefined;
}

export function parseUtcExpiry(value: string) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/.test(value)) return;
  const parsed = new Date(`${value}Z`);
  if (!Number.isFinite(parsed.getTime()) || !parsed.toISOString().startsWith(value)) return;
  return parsed.toISOString();
}

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ExceptionScopeError();
  return value;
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

function decodeReasonCode(value: unknown): ExceptionReasonCode | null {
  if (value === undefined || value === null) return null;
  if (!isExceptionReasonCode(value)) throw new ExceptionScopeError();
  return value;
}

function decodeDecision(value: unknown): RecordedDecision | null {
  if (value === null) return null;
  const raw = record(value);
  const { decision, reason, decidedByMemberId, decidedAt, decidedAs, singleOperator = false } = raw;
  const people = peopleOf(raw, { decidedBy: "decidedByMemberId" });
  if ((decision !== "approved" && decision !== "rejected") || !reasonText(reason) || !people
    || !isValidMemberId(decidedByMemberId) || !timestamp(decidedAt)
    || (decidedAs !== undefined && decidedAs !== "operator" && decidedAs !== "reviewer")
    || typeof singleOperator !== "boolean" || (singleOperator && (decision !== "approved" || decidedAs !== "operator"))) {
    throw new ExceptionScopeError();
  }
  return {
    decision, reason, decidedByMemberId, ...people, decidedAt, ...(decidedAs !== undefined && { decidedAs }),
    ...(singleOperator && { singleOperator }),
  };
}

function decodeCompensatingControl(value: unknown): CompensatingControl | undefined {
  if (value == null) return;
  const { controlId, controlRevision, controlTitle } = record(value);
  if (!isProgramRecordId(controlId) || !isRevisionNumber(controlRevision)
    || !isTrimmedText(controlTitle, TITLE_MAX)) throw new ExceptionScopeError();
  return { controlId, controlRevision, controlTitle };
}

function sameCompensatingControl(actual?: CompensatingControl, expected?: CompensatingControl) {
  return actual?.controlId === expected?.controlId && actual?.controlRevision === expected?.controlRevision
    && actual?.controlTitle === expected?.controlTitle;
}

function decodeVerifiedRetest(value: unknown): VerifiedRetest | undefined {
  if (value == null) return;
  const raw = record(value);
  const {
    remediationId, proofRunId, proofCheckId, proofEvidenceRevisionDigest, observedAt, verifiedAt, verifiedByMemberId, linkedAt, linkedByMemberId,
  } = raw;
  const hasVerifier = verifiedByMemberId !== undefined && verifiedByMemberId !== null;
  const people = hasVerifier
    ? peopleOf(raw, { verifiedBy: "verifiedByMemberId", linkedBy: "linkedByMemberId" })
    : peopleOf(raw, { linkedBy: "linkedByMemberId" });
  if (!people || !isProgramRecordId(remediationId)
    || (proofRunId !== undefined && proofRunId !== null && !isProgramRecordId(proofRunId))
    || typeof proofCheckId !== "string" || !proofCheckId
    || typeof proofEvidenceRevisionDigest !== "string" || !digestPattern.test(proofEvidenceRevisionDigest)
    || !timestamp(observedAt) || !timestamp(verifiedAt) || !timestamp(linkedAt)
    || (hasVerifier && !isValidMemberId(verifiedByMemberId))
    || !isValidMemberId(linkedByMemberId)) throw new ExceptionScopeError();
  return {
    remediationId,
    ...(typeof proofRunId === "string" ? { proofRunId } : {}),
    proofCheckId,
    proofEvidenceRevisionDigest,
    observedAt,
    verifiedAt,
    ...(typeof verifiedByMemberId === "string" ? { verifiedByMemberId } : {}),
    linkedAt,
    linkedByMemberId,
    ...people,
  };
}

function decodeWithdrawal(value: unknown): RecordedWithdrawal | null {
  if (value === undefined || value === null) return null;
  const raw = record(value);
  const { withdrawnByMemberId, withdrawnAt } = raw;
  const people = peopleOf(raw, { withdrawnBy: "withdrawnByMemberId" });
  if (!people || !isValidMemberId(withdrawnByMemberId) || !timestamp(withdrawnAt)) {
    throw new ExceptionScopeError();
  }
  return { withdrawnByMemberId, ...people, withdrawnAt };
}

/** One exception as the API sends it; throws `ExceptionScopeError` on anything it cannot read. */
function decodeResources(value: unknown): FailingResource[] {
  if (!Array.isArray(value)) throw new ExceptionScopeError();
  return value.map((item) => {
    const { id, name } = record(item);
    if (typeof id !== "string" || !id || typeof name !== "string" || !name) throw new ExceptionScopeError();
    return { id, name };
  });
}

function decodePartlyAccepted(value: unknown): PartlyAccepted | null {
  if (value == null) return null;
  const { exceptionId: id, checkId, expiresAt, accepted } = record(value);
  if (!exceptionId(id) || typeof checkId !== "string" || !checkId || !timestamp(expiresAt)) throw new ExceptionScopeError();
  const resources = decodeResources(accepted);
  if (!resources.length) throw new ExceptionScopeError();
  return { exceptionId: id, checkId, expiresAt, accepted: resources };
}

function decodeLaterPass(value: unknown): LaterPass | null {
  if (value == null) return null;
  const { checkId, checkedAt } = record(value);
  if (typeof checkId !== "string" || !checkId || !timestamp(checkedAt)) throw new ExceptionScopeError();
  return { checkId, checkedAt };
}

export function decodeException(value: unknown): CheckException | null {
  if (value === null) return null;
  const raw = record(value);
  const {
    id, checkId, ownerMemberId, proposedByMemberId, proposedAt, reasonCode, reason, expiresAt, state, decision, withdrawal, compensatingControl,
    verifiedRetest, riskId, riskTitle, renewsExceptionId, acceptedResources,
  } = raw;
  const people = peopleOf(raw, { owner: "ownerMemberId", proposedBy: "proposedByMemberId" });
  const decodedReasonCode = decodeReasonCode(reasonCode);
  if (!people || !exceptionId(id) || (checkId != null && (typeof checkId !== "string" || !checkId))
    || !isValidMemberId(ownerMemberId) || !isValidMemberId(proposedByMemberId)
    || !timestamp(proposedAt) || !timestamp(expiresAt) || !reasonText(reason)
    || !isExceptionState(state)
    || (riskId != null && !isProgramRecordId(riskId)) || (riskTitle != null && typeof riskTitle !== "string")
    || (renewsExceptionId != null && !exceptionId(renewsExceptionId))) {
    throw new ExceptionScopeError();
  }
  const recorded = decodeDecision(decision);
  const recordedWithdrawal = decodeWithdrawal(withdrawal);
  if (recordedWithdrawal !== null && (recorded !== null || recordedWithdrawal.withdrawnByMemberId !== proposedByMemberId)) {
    throw new ExceptionScopeError();
  }
  if ((state === "withdrawn" && (recorded !== null || recordedWithdrawal === null))
    || (state !== "withdrawn" && recordedWithdrawal !== null)
    || ((state === "pending" || state === "lapsed" || state === "undecidable") && recorded !== null)
    || (state === "approved" && recorded?.decision !== "approved")
    || (state === "rejected" && recorded?.decision !== "rejected")
    || (state === "expired" && recorded?.decision !== "approved")) {
    throw new ExceptionScopeError();
  }
  return {
    id, checkId: (checkId as string | null | undefined) ?? null,
    ...people, ownerMemberId, proposedByMemberId, proposedAt, reasonCode: decodedReasonCode, reason, expiresAt, state, decision: recorded,
    ...(recordedWithdrawal ? { withdrawal: recordedWithdrawal } : {}),
    compensatingControl: decodeCompensatingControl(compensatingControl),
    verifiedRetest: decodeVerifiedRetest(verifiedRetest),
    riskId: (riskId as string | null | undefined) ?? null,
    riskTitle: (riskTitle as string | null | undefined) ?? null,
    renewsExceptionId: (renewsExceptionId as string | null | undefined) ?? null,
    acceptedResources: acceptedResources == null ? null : decodeResources(acceptedResources),
  };
}

/** The exception that covered a failed run, as the API sends it; throws `ExceptionScopeError` on anything it cannot read. */
export function decodeCoveringException(value: unknown): CoveringException | null {
  if (value == null) return null;
  const { exceptionId: id, checkId, owner, reasonCode, reason, expiresAt, state, recordedAt, decidedAs, singleOperator } = record(value);
  const memberId = owner == null ? null : record(owner).id;
  const person = typeof memberId === "string" && isValidMemberId(memberId) ? personOf(owner, memberId) : null;
  const decodedReasonCode = decodeReasonCode(reasonCode);
  if (!exceptionId(id) || typeof checkId !== "string" || !checkId || !person || !reasonText(reason)
    || !timestamp(expiresAt) || !timestamp(recordedAt) || !isExceptionState(state)
    || (decidedAs !== "operator" && decidedAs !== "reviewer") || typeof singleOperator !== "boolean"
    || (singleOperator && decidedAs !== "operator")) {
    throw new ExceptionScopeError();
  }
  return {
    exceptionId: id, checkId, reasonCode: decodedReasonCode, reason, expiresAt, state, recordedAt,
    owner: person, decidedAs, singleOperator,
  };
}

function decodeCoveredRun(value: unknown): CoveredRun {
  const { checkId, checkedAt, ruleVersion, evidenceRevisionDigest, recordedAt } = record(value);
  if (typeof checkId !== "string" || !checkId || !timestamp(checkedAt) || typeof ruleVersion !== "string"
    || typeof evidenceRevisionDigest !== "string" || !digestPattern.test(evidenceRevisionDigest) || !timestamp(recordedAt)) {
    throw new ExceptionScopeError();
  }
  return { checkId, checkedAt, ruleVersion, evidenceRevisionDigest, recordedAt };
}

/** Later failed runs the exception covered, newest first, one page after `before`. */
export async function loadCoveredRuns(
  checkId: string, exception: string, before: string | null, signal: AbortSignal,
): Promise<CoveredRunPage> {
  if (!checkId || !exceptionId(exception)) throw new ExceptionScopeError();
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/exceptions/${encodeURIComponent(exception)}/covered-runs${query}`,
    { cache: "no-store", mode: "same-origin", credentials: "same-origin", redirect: "error", signal },
  );
  if (!response.ok) throw new ApiError(response.status);
  const { runs, nextBefore } = record(await response.json());
  if (!Array.isArray(runs) || (nextBefore != null && typeof nextBefore !== "string")) throw new ExceptionScopeError();
  return { runs: runs.map(decodeCoveredRun), nextBefore: (nextBefore as string | null | undefined) ?? null };
}

/** Older exceptions of the check's rule and target, newest first, one page after `before`. */
export async function loadEarlierExceptions(
  checkId: string, before: string, signal: AbortSignal,
): Promise<EarlierExceptionPage> {
  if (!checkId || !exceptionId(before)) throw new ExceptionScopeError();
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/exceptions/earlier?${new URLSearchParams({ before })}`,
    { cache: "no-store", mode: "same-origin", credentials: "same-origin", redirect: "error", signal },
  );
  if (!response.ok) throw new ApiError(response.status);
  const { earlier, nextBefore } = record(await response.json());
  if (!Array.isArray(earlier) || (nextBefore != null && !exceptionId(nextBefore))) throw new ExceptionScopeError();
  return {
    earlier: earlier.map(decodeException).filter((item): item is CheckException => item !== null),
    nextBefore: (nextBefore as string | null | undefined) ?? null,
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
    if (!response.ok) throw new ApiError(response.status);
    throw new ExceptionScopeError();
  }
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(value));
  }
  const {
    access, checkId, evidenceRevisionDigest, eligible, exception, earlier = [], earlierNextBefore, latestExpiresAt, maximumMonths,
    coveredBy, proposalWaitsFor, failingResources = [], namesEveryFailure = null, partlyAccepted, laterPass, retestAvailable,
  } = record(value);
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
  if (!Array.isArray(earlier) || (earlierNextBefore != null && !exceptionId(earlierNextBefore))) throw new ExceptionScopeError();
  const chain = earlier.map(decodeException).filter((item): item is CheckException => item !== null);
  return {
    eligible, exception: decoded, earlier: chain, earlierNextBefore: (earlierNextBefore as string | null | undefined) ?? null,
    serverClockOffset,
    latestExpiresAt: timestamp(latestExpiresAt) ? latestExpiresAt : null,
    maximumMonths: Number.isSafeInteger(maximumMonths) && (maximumMonths as number) > 0 ? maximumMonths as number : null,
    coveredBy: decodeCoveringException(coveredBy),
    proposalWaitsFor: typeof proposalWaitsFor === "string" ? proposalWaitsFor : null,
    failingResources: decodeResources(failingResources),
    namesEveryFailure: typeof namesEveryFailure === "boolean" ? namesEveryFailure : null,
    partlyAccepted: decodePartlyAccepted(partlyAccepted),
    laterPass: decodeLaterPass(laterPass),
    retestAvailable: retestAvailable === true,
  };
}

export function loadCheckException(scope: ExceptionScope, signal: AbortSignal) {
  const query = new URLSearchParams({ evidenceRevisionDigest: scope.digest });
  return request(scope, `${endpoint(scope)}?${query}`, signal);
}

function sameProposal(actual: CheckException, expected: CheckException) {
  return actual.id === expected.id && actual.ownerMemberId === expected.ownerMemberId
    && actual.proposedByMemberId === expected.proposedByMemberId && actual.proposedAt === expected.proposedAt
    && (actual.reasonCode ?? null) === (expected.reasonCode ?? null)
    && actual.reason === expected.reason && actual.expiresAt === expected.expiresAt
    && sameCompensatingControl(actual.compensatingControl, expected.compensatingControl);
}

function retainedDecision(actual: RecordedDecision | null, expected: RecordedDecision | null) {
  return !expected || (actual?.decision === expected.decision && actual.reason === expected.reason
    && actual.decidedByMemberId === expected.decidedByMemberId && actual.decidedAt === expected.decidedAt
    && actual.decidedAs === expected.decidedAs && (actual.singleOperator === true) === (expected.singleOperator === true));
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
      || proof.remediationId !== remediation.id
      || (proof.proofRunId ?? undefined) !== (remediation.proof.runId ?? undefined)
      || proof.proofCheckId !== remediation.proof.checkId || proof.observedAt !== remediation.proof.observedAt
      || proof.verifiedAt !== remediation.proof.verifiedAt
      || (proof.verifiedByMemberId ?? undefined) !== (remediation.proof.verifiedBy ?? undefined)
      || proof.linkedByMemberId !== access.memberId) throw new ExceptionScopeError();
    return result;
  }
  if (draft.kind === "withdraw") {
    if (!exceptionId(draft.exceptionId)) throw new ExceptionScopeError();
    const result = await request(scope, `${path}/${encodeURIComponent(draft.exceptionId)}/withdraw`, signal, binding);
    const saved = result.exception;
    if (!saved || saved.id !== draft.exceptionId || saved.state !== "withdrawn"
      || saved.withdrawal?.withdrawnByMemberId !== access.memberId || !sameProposal(saved, draft.exception)) {
      throw new ExceptionScopeError();
    }
    return result;
  }
  if (draft.kind === "decision" && !exceptionId(draft.exceptionId)) throw new ExceptionScopeError();
  const expectedControl = draft.kind === "proposal" ? draft.proposal.compensatingControl : draft.compensatingControl;
  const result = draft.kind === "proposal"
    ? await request(scope, path, signal, {
      ...binding, ownerMemberId: draft.proposal.ownerMemberId, reasonCode: draft.proposal.reasonCode,
      reason: draft.proposal.reason, expiresAt: draft.proposal.expiresAt,
      ...(expectedControl && { compensatingControl: { controlId: expectedControl.controlId, controlRevision: expectedControl.controlRevision } }),
      ...(draft.proposal.riskId && { riskId: draft.proposal.riskId }),
      ...(draft.proposal.renewsExceptionId && { renewsExceptionId: draft.proposal.renewsExceptionId }),
      ...(draft.proposal.acceptedResources && { acceptedResources: draft.proposal.acceptedResources }),
    })
    : await request(scope, `${path}/${encodeURIComponent(draft.exceptionId)}/decision`, signal,
      { ...binding, decision: draft.decision, reason: draft.reason, ...(draft.singleOperator && { singleOperator: true }) });
  const saved = result.exception;
  if (!saved || !sameCompensatingControl(saved.compensatingControl, expectedControl)) throw new ExceptionScopeError();
  if (draft.kind === "proposal") {
    if (saved.ownerMemberId !== draft.proposal.ownerMemberId || saved.proposedByMemberId !== access.memberId
      || saved.reasonCode !== draft.proposal.reasonCode
      || saved.reason !== draft.proposal.reason || Date.parse(saved.expiresAt) !== Date.parse(draft.proposal.expiresAt)
      || sortedIds(saved.acceptedResources?.map((resource) => resource.id)) !== sortedIds(draft.proposal.acceptedResources)) {
      throw new ExceptionScopeError();
    }
  } else if (saved.id !== draft.exceptionId || saved.decision?.decision !== draft.decision
    || saved.decision.reason !== draft.reason || saved.decision.decidedByMemberId !== access.memberId
    || (saved.decision.singleOperator === true) !== (draft.singleOperator === true)) {
    throw new ExceptionScopeError();
  }
  return result;
}

/** The IDs, sorted and joined, or "" for none: compares what was asked with what was saved. */
function sortedIds(ids: readonly string[] | null | undefined) {
  return ids ? [...new Set(ids)].sort().join("\n") : "";
}
