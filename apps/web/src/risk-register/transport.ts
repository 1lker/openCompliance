import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlApiError, ControlScopeError, requestControlResponse } from "../controls/transport";
import { isCheckId } from "../evidence/exceptionRoute";
import type { paths } from "../generated/schema";
import type { FieldProblem } from "../ui/feedback";
import { peopleOf, type OptionalPeople } from "../people/personRecord";
import { decodeScopeEntrySummary, isProgramRecordId, listProgramRecords, trimProgramText } from "../program-scope/transport";
import {
  decodeRiskAcceptance, decodeRiskOwnerAcceptance, riskApproverRefusals, RiskAcceptanceShapeError,
  type RiskAcceptance, type RiskAcceptanceReason, type RiskOwnerAcceptance,
} from "./acceptance";

type Endpoint = paths["/api/program/risks"];
type Revisions = paths["/api/program/risks/{id}/revisions"];
type OwnerAcceptanceEndpoint = paths["/api/program/risks/{id}/owner-acceptance"];
type Create = Endpoint["post"]["requestBody"]["content"]["application/json"];
type Revise = Revisions["post"]["requestBody"]["content"]["application/json"];
type OwnerAcceptanceRequest = OwnerAcceptanceEndpoint["post"]["requestBody"]["content"]["application/json"];
type ListedRisk = Endpoint["get"]["responses"][200]["content"]["application/json"]["risks"][number];
export const riskExceptionStates = ["pending", "approved", "rejected", "expired", "lapsed", "undecidable"] as const;
export type RiskExceptionState = (typeof riskExceptionStates)[number];
/** A check exception that names the risk. */
export type RiskException = {
  id: string; checkId: string; checkTitle: string; state: RiskExceptionState; expiresAt: string;
  /** Approved without an independent approver; false while it is undecided. */
  singleOperator: boolean;
};
export type Risk = OptionalPeople<Omit<ListedRisk, "exceptions" | "acceptance" | "ownerAcceptance">, "owner" | "createdBy" | "revisedBy"> & {
  exceptions: RiskException[];
  /** The newest acceptance at or before this revision; null when none was proposed. */
  acceptance: RiskAcceptance | null;
  /** The risk owner's acceptance of the residual risk for this revision; null until accepted. */
  ownerAcceptance?: RiskOwnerAcceptance | null;
};
/** A proposal to accept the risk's current revision, as the proposal form collects it. */
export type AcceptanceProposal = { reasonCode: RiskAcceptanceReason; reason: string; reviewOn: string };
/** An approver's decision on a pending acceptance; only the proposer or the risk owner marks an approval as their own. */
export type AcceptanceDecision = { decision: "approved" | "rejected"; reason: string; singleOperator?: true };
export type RiskDefinition = Required<Omit<Create, "workspaceId" | "memberId" | "requestId">>;
export type RiskScopeSelection = Risk["scopeEntries"][number] & { description?: string };
type RiskWriteResult = { status: 200 | 201; risk: Risk };
type RiskLevel = NonNullable<Risk["likelihood"]>;
type TreatmentStrategy = NonNullable<Risk["treatment"]>["strategy"];
type RiskDraft = Omit<RiskDefinition, "likelihood" | "impact" | "treatment"> & {
  likelihood: string | null;
  impact: string | null;
  strategy: string | null;
  rationale: string;
};

const risksPath = "/api/program/risks";
export const riskLevels: Record<RiskLevel, string> = { low: "Low", medium: "Medium", high: "High" };
export const treatmentStrategies: Record<TreatmentStrategy, string> = {
  mitigate: "Mitigate", accept: "Accept", avoid: "Avoid", transfer: "Transfer",
};

function riskLevel(value: unknown): value is RiskLevel | null {
  return value === null || (typeof value === "string" && Object.hasOwn(riskLevels, value));
}

function treatmentStrategy(value: unknown): value is TreatmentStrategy {
  return typeof value === "string" && Object.hasOwn(treatmentStrategies, value);
}

function riskExceptionState(value: unknown): value is RiskExceptionState {
  return typeof value === "string" && (riskExceptionStates as readonly string[]).includes(value);
}

function validText(value: unknown, max: number): value is string {
  return typeof value === "string" && value === trimProgramText(value)
    && value.length > 0 && !value.includes("\0") && [...value].length <= max;
}

/** The risk form's fields that a check can name. */
export type RiskField = "title" | "riskStatement" | "owner" | "scope" | "likelihood" | "impact" | "rationale";

export function normalizeRisk(draft: RiskDraft): { value: RiskDefinition } | { error: FieldProblem<RiskField> } {
  const { ownerMemberId, likelihood, impact, strategy } = draft;
  const title = trimProgramText(draft.title);
  const riskStatement = trimProgramText(draft.riskStatement);
  const rationale = trimProgramText(draft.rationale);
  if (!validText(title, 160)) return { error: { field: "title", message: "Enter a title of up to 160 characters." } };
  if (!validText(riskStatement, 2000)) {
    return { error: { field: "riskStatement", message: "Enter a risk statement of up to 2,000 characters." } };
  }
  if (!isValidMemberId(ownerMemberId)) return { error: { field: "owner", message: "Choose an active operator as the risk owner." } };
  if (!riskLevel(likelihood)) return { error: { field: "likelihood", message: "Choose a qualitative likelihood or impact." } };
  if (!riskLevel(impact)) return { error: { field: "impact", message: "Choose a qualitative likelihood or impact." } };
  let treatment: Risk["treatment"] = null;
  if (strategy !== null) {
    if (!treatmentStrategy(strategy) || !validText(rationale, 2000)) {
      return { error: { field: "rationale", message: "Enter a rationale of up to 2,000 characters for the selected treatment." } };
    }
    treatment = { strategy, rationale };
  }
  if (draft.scopeEntryIds.length > 30 || !draft.scopeEntryIds.every(isProgramRecordId)) {
    return { error: { field: "scope", message: "Choose up to 30 scope entries." } };
  }
  const scopeEntryIds = [...new Set(draft.scopeEntryIds)].sort((left, right) => Number(BigInt(left) - BigInt(right)));
  return { value: { title, riskStatement, ownerMemberId, scopeEntryIds, likelihood, impact, treatment } };
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

function decodeTreatment(value: unknown): Risk["treatment"] {
  if (value === null) return null;
  const { strategy, rationale } = record(value);
  if (!treatmentStrategy(strategy) || !validText(rationale, 2000)) throw new ControlScopeError();
  return { strategy, rationale };
}

function decodeRiskException(value: unknown): RiskException {
  const { id, checkId, checkTitle, state, expiresAt, singleOperator } = record(value);
  if (!isProgramRecordId(id) || !isCheckId(checkId) || typeof checkTitle !== "string" || !checkTitle.trim()
    || checkTitle.includes("\0") || !riskExceptionState(state)
    || typeof expiresAt !== "string" || !Number.isFinite(Date.parse(expiresAt))
    || typeof singleOperator !== "boolean" || (singleOperator && state !== "approved" && state !== "expired")) throw new ControlScopeError();
  return { id, checkId, checkTitle, state, expiresAt, singleOperator };
}

/** A payload from before risks listed their exceptions has no field; that reads as none. */
function decodeRiskExceptions(value: unknown): RiskException[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new ControlScopeError();
  return value.map(decodeRiskException);
}

/** A payload from before risks carried their acceptance has no field; that reads as none. */
function decodeAcceptance(value: unknown, revision: number): RiskAcceptance | null {
  try {
    return decodeRiskAcceptance(value, revision);
  } catch (failure) {
    if (failure instanceof RiskAcceptanceShapeError) throw new ControlScopeError();
    throw failure;
  }
}

/** A payload from before owner acceptance existed has no field; that reads as none. */
function decodeOwnerAcceptance(value: unknown, revision: number): RiskOwnerAcceptance | null {
  try {
    return decodeRiskOwnerAcceptance(value, revision);
  } catch (failure) {
    if (failure instanceof RiskAcceptanceShapeError) throw new ControlScopeError();
    throw failure;
  }
}

function decodeRisk(value: unknown): Risk {
  const raw = record(value);
  const {
    id, title, riskStatement, ownerMemberId, ownerActive, scopeEntries, likelihood, impact, treatment, createdAt, createdByMemberId,
    revision, revisedAt, revisedByMemberId, exceptions,
  } = raw;
  const people = peopleOf(raw, { owner: "ownerMemberId", createdBy: "createdByMemberId", revisedBy: "revisedByMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !validText(title, 160) || !validText(riskStatement, 2000)
    || !isValidMemberId(ownerMemberId) || typeof ownerActive !== "boolean" || !isValidMemberId(createdByMemberId)
    || typeof createdAt !== "string" || !Number.isFinite(Date.parse(createdAt))
    || typeof revision !== "number" || !Number.isInteger(revision) || revision < 1 || revision > 2147483647
    || typeof revisedAt !== "string" || !Number.isFinite(Date.parse(revisedAt)) || !isValidMemberId(revisedByMemberId)
    || (revision === 1 && (revisedAt !== createdAt || revisedByMemberId !== createdByMemberId))
    || !riskLevel(likelihood) || !riskLevel(impact) || !Array.isArray(scopeEntries) || scopeEntries.length > 30) {
    throw new ControlScopeError();
  }
  const entries = scopeEntries.map(decodeScopeEntrySummary);
  let last = 0n;
  for (const entry of entries) {
    const entryId = BigInt(entry.id);
    if (entryId <= last) throw new ControlScopeError();
    last = entryId;
  }
  return {
    ...people,
    id, title, riskStatement, ownerMemberId, ownerActive, scopeEntries: entries,
    likelihood, impact, treatment: decodeTreatment(treatment), createdAt, createdByMemberId,
    revision, revisedAt, revisedByMemberId, exceptions: decodeRiskExceptions(exceptions),
    acceptance: decodeAcceptance(raw.acceptance, revision),
    ownerAcceptance: decodeOwnerAcceptance(raw.ownerAcceptance, revision),
  };
}

export function listRisks(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(risksPath, "risks", decodeRisk, access, before, signal);
}

/** Reads a single risk's latest revision directly by ID (used when deep-linking to a risk off page 1). */
export async function readRisk(access: WorkspaceAccess, riskId: string, signal: AbortSignal): Promise<Risk> {
  if (!isProgramRecordId(riskId)) throw new ControlScopeError();
  const { payload, status } = await requestControlResponse(revisionsPath(riskId), access, { signal });
  const { revisions } = payload;
  if (status !== 200 || !Array.isArray(revisions) || revisions.length === 0 || revisions.length > 30) {
    throw new ControlScopeError();
  }
  const latest = decodeRisk(revisions[0]);
  if (latest.id !== riskId) throw new ControlScopeError();
  return latest;
}

function revisionsPath(id: string) {
  return `${risksPath}/${encodeURIComponent(id)}/revisions`;
}

export function sameRiskOrigin(current: Risk, other: Risk) {
  return current.id === other.id && current.createdAt === other.createdAt && current.createdByMemberId === other.createdByMemberId;
}

export async function listRiskRevisions(access: WorkspaceAccess, current: Risk, before: string | null, signal: AbortSignal) {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(revisionsPath(current.id) + query, access, { signal });
  const { revisions, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(revisions) || revisions.length > 30) throw new ControlScopeError();
  const snapshots = revisions.map(decodeRisk);
  let bound = before === null ? Infinity : Number(before);
  for (const snapshot of snapshots) {
    if (snapshot.revision >= bound || !sameRiskOrigin(current, snapshot)) throw new ControlScopeError();
    bound = snapshot.revision;
  }
  const last = snapshots.at(-1);
  if (nextBefore !== null && (!last || nextBefore !== String(last.revision))) throw new ControlScopeError();
  return { revisions: snapshots, nextBefore };
}

async function writeRisk(
  path: string, access: WorkspaceAccess, input: RiskDefinition, body: Create | Revise, signal: AbortSignal,
): Promise<RiskWriteResult> {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (risk.revisedByMemberId !== access.memberId || risk.ownerMemberId !== input.ownerMemberId
    || (status === 201 && !risk.ownerActive) || risk.title !== input.title || risk.riskStatement !== input.riskStatement
    || risk.likelihood !== input.likelihood || risk.impact !== input.impact
    || risk.treatment?.strategy !== input.treatment?.strategy || risk.treatment?.rationale !== input.treatment?.rationale
    || risk.scopeEntries.length !== input.scopeEntryIds.length
    || risk.scopeEntries.some((entry, index) => entry.id !== input.scopeEntryIds[index])) throw new ControlScopeError();
  return { status, risk };
}

export async function createRisk(access: WorkspaceAccess, input: RiskDefinition, requestId: string, signal: AbortSignal) {
  const body: Create = { ...input, workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const result = await writeRisk(risksPath, access, input, body, signal);
  if (result.risk.revision !== 1 || result.risk.createdByMemberId !== access.memberId) throw new ControlScopeError();
  return result;
}

export async function reviseRisk(
  access: WorkspaceAccess, current: Risk, input: RiskDefinition, requestId: string, signal: AbortSignal,
) {
  const body: Revise = {
    ...input, workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: current.revision,
  };
  const result = await writeRisk(revisionsPath(current.id), access, input, body, signal);
  if (!sameRiskOrigin(current, result.risk) || result.risk.revision !== current.revision + 1) throw new ControlScopeError();
  return result;
}

function acceptancesPath(id: string) {
  return `${risksPath}/${encodeURIComponent(id)}/acceptances`;
}

/** Writes an acceptance and reads back the risk at the revision it was written for. */
async function writeAcceptance(path: string, access: WorkspaceAccess, current: Risk, body: object, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (!sameRiskOrigin(current, risk) || risk.revision !== current.revision || !risk.acceptance
    || risk.acceptance.riskRevision !== current.revision) throw new ControlScopeError();
  return { risk, acceptance: risk.acceptance };
}

/** Proposes accepting the risk's current revision; the risk comes back with the new acceptance waiting for an approver. */
export async function proposeRiskAcceptance(
  access: WorkspaceAccess, current: Risk, input: AcceptanceProposal, requestId: string, signal: AbortSignal,
): Promise<Risk> {
  const body = {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: current.revision, ...input,
  };
  const { risk, acceptance } = await writeAcceptance(acceptancesPath(current.id), access, current, body, signal);
  if (acceptance.proposedByMemberId !== access.memberId || acceptance.reasonCode !== input.reasonCode
    || acceptance.reason !== input.reason || acceptance.reviewOn !== input.reviewOn) throw new ControlScopeError();
  return risk;
}

/**
 * The server refused this member as approver of the acceptance: a refusal of the decision, which the form shows at
 * the choice it refuses, not a refusal of the session.
 */
export class RiskApproverRefusal extends Error {
  constructor(readonly code: keyof typeof riskApproverRefusals) {
    super(code);
  }
}

/** Records an approver's decision on the risk's pending acceptance. */
export async function decideRiskAcceptance(
  access: WorkspaceAccess, current: Risk, acceptanceId: string, input: AcceptanceDecision, requestId: string, signal: AbortSignal,
): Promise<Risk> {
  const body = { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input };
  const path = `${acceptancesPath(current.id)}/${encodeURIComponent(acceptanceId)}/decision`;
  const { risk, acceptance } = await writeAcceptance(path, access, current, body, signal).catch((failure: unknown) => {
    if (failure instanceof ControlApiError && failure.status === 403 && failure.code && Object.hasOwn(riskApproverRefusals, failure.code)) {
      throw new RiskApproverRefusal(failure.code as keyof typeof riskApproverRefusals);
    }
    throw failure;
  });
  const { decision } = acceptance;
  if (acceptance.id !== acceptanceId || !decision || decision.decision !== input.decision || decision.reason !== input.reason
    || decision.decidedByMemberId !== access.memberId || decision.singleOperator !== (input.singleOperator === true)) {
    throw new ControlScopeError();
  }
  return risk;
}

/** The server refused this member because they are not the risk's current owner. */
export class NotRiskOwnerError extends Error {
  constructor() {
    super("not_risk_owner");
  }
}

/** Records the risk owner's acceptance of the residual risk on the current revision. */
export async function acceptResidualRiskAsOwner(
  access: WorkspaceAccess, current: Risk, requestId: string, signal: AbortSignal,
): Promise<Risk> {
  const path = `${risksPath}/${encodeURIComponent(current.id)}/owner-acceptance`;
  const body: OwnerAcceptanceRequest = {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: current.revision,
  };
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  }).catch((failure: unknown) => {
    if (failure instanceof ControlApiError && failure.status === 403 && failure.code === "not_risk_owner") {
      throw new NotRiskOwnerError();
    }
    throw failure;
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (!sameRiskOrigin(current, risk) || risk.revision !== current.revision
    || risk.ownerMemberId !== access.memberId
    || !risk.ownerAcceptance || risk.ownerAcceptance.riskRevision !== current.revision
    || risk.ownerAcceptance.acceptedByMemberId !== access.memberId) {
    throw new ControlScopeError();
  }
  return risk;
}
