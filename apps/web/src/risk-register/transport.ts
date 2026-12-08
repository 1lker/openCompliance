import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlApiError, ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import { isCheckId } from "../evidence/exceptionRoute";
import type { components, paths } from "../generated/schema";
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
type TreatmentItemsEndpoint = paths["/api/program/risks/{id}/treatment-items"];
type TreatmentItemUpdateEndpoint = paths["/api/program/risks/{id}/treatment-items/{item_id}"];
type Create = Endpoint["post"]["requestBody"]["content"]["application/json"];
type Revise = Revisions["post"]["requestBody"]["content"]["application/json"];
type OwnerAcceptanceRequest = OwnerAcceptanceEndpoint["post"]["requestBody"]["content"]["application/json"];
type CreateTreatmentItemRequest = TreatmentItemsEndpoint["post"]["requestBody"]["content"]["application/json"];
type UpdateTreatmentItemRequest = TreatmentItemUpdateEndpoint["put"]["requestBody"]["content"]["application/json"];
type ListedRisk = Endpoint["get"]["responses"][200]["content"]["application/json"]["risks"][number];
export type TreatmentItemCounts = components["schemas"]["TreatmentItemCounts"];
export type RiskTreatmentItemStatus = components["schemas"]["RiskTreatmentItemStatus"];
export type RiskTreatmentItem = OptionalPeople<
  components["schemas"]["RiskTreatmentItem"],
  "owner" | "createdBy" | "updatedBy"
>;
export type RiskTreatmentItemPage = {
  items: RiskTreatmentItem[];
  nextAfter: string | null;
};
export type RiskTreatmentItemInput = {
  title: string;
  description: string | null;
  ownerMemberId: string;
  dueOn: string;
  status: RiskTreatmentItemStatus;
  controlId: string | null;
};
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
  ownerAcceptance: RiskOwnerAcceptance | null;
};
/** A proposal to accept the risk's current revision, as the proposal form collects it. */
export type AcceptanceProposal = { reasonCode: RiskAcceptanceReason; reason: string; reviewOn: string };
/** An approver's decision on a pending acceptance; only the proposer or the risk owner marks an approval as their own. */
export type AcceptanceDecision = { decision: "approved" | "rejected"; reason: string; singleOperator?: true };
export type RiskDefinition = {
  title: string;
  riskStatement: string;
  ownerMemberId: string;
  scopeEntryIds: string[];
  likelihood: RiskLevel | null;
  impact: RiskLevel | null;
  residualLikelihood: RiskLevel | null;
  residualImpact: RiskLevel | null;
  treatment: Risk["treatment"];
  annexACodes: string[];
};
export type RiskScopeSelection = Risk["scopeEntries"][number] & { description?: string };
type RiskWriteResult = { status: 200 | 201; risk: Risk };
export type RiskLevel = NonNullable<Risk["likelihood"]>;
type TreatmentStrategy = NonNullable<Risk["treatment"]>["strategy"];
type RiskDraft = Omit<
  RiskDefinition,
  "likelihood" | "impact" | "residualLikelihood" | "residualImpact" | "treatment" | "annexACodes"
> & {
  likelihood: string | null;
  impact: string | null;
  residualLikelihood?: string | null;
  residualImpact?: string | null;
  strategy: string | null;
  rationale: string;
  annexACodes?: readonly string[];
};

const risksPath = "/api/program/risks";
export const riskLevels: Record<RiskLevel, string> = { low: "Low", medium: "Medium", high: "High" };
export const treatmentStrategies: Record<TreatmentStrategy, string> = {
  mitigate: "Mitigate", accept: "Accept", avoid: "Avoid", transfer: "Transfer",
};
export const treatmentItemStatuses: Record<RiskTreatmentItemStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  completed: "Completed",
};

const ANNEX_A_DOMAINS: readonly { prefix: string; count: number }[] = [
  { prefix: "A.5", count: 37 },
  { prefix: "A.6", count: 8 },
  { prefix: "A.7", count: 14 },
  { prefix: "A.8", count: 34 },
];
/** Canonical ISO/IEC 27001:2022 Annex A leaf control identifiers (`A.5.1`–`A.8.34`, 93 total). */
export const ANNEX_A_CODES: readonly string[] = ANNEX_A_DOMAINS.flatMap(({ prefix, count }) =>
  Array.from({ length: count }, (_, index) => `${prefix}.${index + 1}`),
);
const ANNEX_A_CODE_SET: ReadonlySet<string> = new Set(ANNEX_A_CODES);

export function isAnnexACode(value: unknown): value is string {
  return typeof value === "string" && ANNEX_A_CODE_SET.has(value);
}

function compareAscii(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function riskLevel(value: unknown): value is RiskLevel | null {
  return value === null || (typeof value === "string" && Object.hasOwn(riskLevels, value));
}

function treatmentStrategy(value: unknown): value is TreatmentStrategy {
  return typeof value === "string" && Object.hasOwn(treatmentStrategies, value);
}

function treatmentItemStatus(value: unknown): value is RiskTreatmentItemStatus {
  return typeof value === "string" && Object.hasOwn(treatmentItemStatuses, value);
}

function riskExceptionState(value: unknown): value is RiskExceptionState {
  return typeof value === "string" && (riskExceptionStates as readonly string[]).includes(value);
}

function validText(value: unknown, max: number): value is string {
  return typeof value === "string" && value === trimProgramText(value)
    && value.length > 0 && !value.includes("\0") && [...value].length <= max;
}

/** The risk form's fields that a check can name. */
export type RiskField =
  | "title"
  | "riskStatement"
  | "owner"
  | "scope"
  | "likelihood"
  | "impact"
  | "residualLikelihood"
  | "residualImpact"
  | "rationale"
  | "annexACodes";

export function normalizeRisk(draft: RiskDraft): { value: RiskDefinition } | { error: FieldProblem<RiskField> } {
  const { ownerMemberId, likelihood, impact, strategy } = draft;
  const residualLikelihood = draft.residualLikelihood ?? null;
  const residualImpact = draft.residualImpact ?? null;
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
  if (!riskLevel(residualLikelihood)) {
    return { error: { field: "residualLikelihood", message: "Choose a qualitative residual likelihood." } };
  }
  if (!riskLevel(residualImpact)) {
    return { error: { field: "residualImpact", message: "Choose a qualitative residual impact." } };
  }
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
  const rawAnnexA = draft.annexACodes ?? [];
  const trimmedAnnexA: string[] = [];
  for (const raw of rawAnnexA) {
    const code = raw.trim();
    if (!code) continue;
    if (!isAnnexACode(code)) {
      return { error: { field: "annexACodes", message: `Unknown ISO 27001 Annex A code "${code}". Choose codes from A.5.1 to A.8.34.` } };
    }
    trimmedAnnexA.push(code);
  }
  const annexACodes = [...new Set(trimmedAnnexA)].sort(compareAscii);
  if (annexACodes.length > ANNEX_A_CODES.length) {
    return { error: { field: "annexACodes", message: "Choose canonical ISO 27001 Annex A codes from A.5.1 to A.8.34." } };
  }
  const scopeEntryIds = [...new Set(draft.scopeEntryIds)].sort((left, right) => Number(BigInt(left) - BigInt(right)));
  return {
    value: {
      title,
      riskStatement,
      ownerMemberId,
      scopeEntryIds,
      likelihood,
      impact,
      residualLikelihood,
      residualImpact,
      treatment,
      annexACodes,
    },
  };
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

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function decodeTreatmentItemCounts(value: unknown): TreatmentItemCounts | undefined {
  if (value === undefined) return undefined;
  const raw = record(value);
  const { total, open, inProgress, completed, overdue } = raw;
  if (!isCount(total) || !isCount(open) || !isCount(inProgress) || !isCount(completed) || !isCount(overdue)) {
    throw new ControlScopeError();
  }
  return { total, open, inProgress, completed, overdue };
}

function decodeAnnexACodes(value: unknown): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > ANNEX_A_CODES.length || !value.every(isAnnexACode)) {
    throw new ControlScopeError();
  }
  return value;
}

function decodeRisk(value: unknown): Risk {
  const raw = record(value);
  const {
    id, title, riskStatement, ownerMemberId, ownerActive, scopeEntries, likelihood, impact, treatment, createdAt, createdByMemberId,
    revision, revisedAt, revisedByMemberId, exceptions,
  } = raw;
  const residualLikelihood = raw.residualLikelihood === undefined ? null : raw.residualLikelihood;
  const residualImpact = raw.residualImpact === undefined ? null : raw.residualImpact;
  const people = peopleOf(raw, { owner: "ownerMemberId", createdBy: "createdByMemberId", revisedBy: "revisedByMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !validText(title, 160) || !validText(riskStatement, 2000)
    || !isValidMemberId(ownerMemberId) || typeof ownerActive !== "boolean" || !isValidMemberId(createdByMemberId)
    || typeof createdAt !== "string" || !Number.isFinite(Date.parse(createdAt))
    || typeof revision !== "number" || !Number.isInteger(revision) || revision < 1 || revision > 2147483647
    || typeof revisedAt !== "string" || !Number.isFinite(Date.parse(revisedAt)) || !isValidMemberId(revisedByMemberId)
    || (revision === 1 && (revisedAt !== createdAt || revisedByMemberId !== createdByMemberId))
    || !riskLevel(likelihood) || !riskLevel(impact)
    || !riskLevel(residualLikelihood) || !riskLevel(residualImpact)
    || !Array.isArray(scopeEntries) || scopeEntries.length > 30) {
    throw new ControlScopeError();
  }
  const annexACodes = decodeAnnexACodes(raw.annexACodes);
  const treatmentItemCounts = decodeTreatmentItemCounts(raw.treatmentItemCounts);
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
    likelihood, impact, residualLikelihood, residualImpact, annexACodes,
    ...(treatmentItemCounts ? { treatmentItemCounts } : {}),
    treatment: decodeTreatment(treatment), createdAt, createdByMemberId,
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

function riskPayloadFields(input: RiskDefinition, previous?: Risk) {
  const includeResidualLikelihood = input.residualLikelihood !== null || (previous?.residualLikelihood ?? null) !== null;
  const includeResidualImpact = input.residualImpact !== null || (previous?.residualImpact ?? null) !== null;
  const includeAnnexACodes = input.annexACodes.length > 0 || (previous?.annexACodes?.length ?? 0) > 0;
  return {
    title: input.title,
    riskStatement: input.riskStatement,
    ownerMemberId: input.ownerMemberId,
    scopeEntryIds: input.scopeEntryIds,
    likelihood: input.likelihood,
    impact: input.impact,
    treatment: input.treatment,
    ...(includeResidualLikelihood ? { residualLikelihood: input.residualLikelihood } : {}),
    ...(includeResidualImpact ? { residualImpact: input.residualImpact } : {}),
    ...(includeAnnexACodes ? { annexACodes: input.annexACodes } : {}),
  };
}

async function writeRisk(
  path: string, access: WorkspaceAccess, input: RiskDefinition, body: Create | Revise, signal: AbortSignal,
): Promise<RiskWriteResult> {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  const returnedCodes = risk.annexACodes ?? [];
  if (risk.revisedByMemberId !== access.memberId || risk.ownerMemberId !== input.ownerMemberId
    || (status === 201 && !risk.ownerActive) || risk.title !== input.title || risk.riskStatement !== input.riskStatement
    || risk.likelihood !== input.likelihood || risk.impact !== input.impact
    || (risk.residualLikelihood ?? null) !== input.residualLikelihood
    || (risk.residualImpact ?? null) !== input.residualImpact
    || returnedCodes.length !== input.annexACodes.length
    || returnedCodes.some((code, index) => code !== input.annexACodes[index])
    || risk.treatment?.strategy !== input.treatment?.strategy || risk.treatment?.rationale !== input.treatment?.rationale
    || risk.scopeEntries.length !== input.scopeEntryIds.length
    || risk.scopeEntries.some((entry, index) => entry.id !== input.scopeEntryIds[index])) throw new ControlScopeError();
  return { status, risk };
}

export async function createRisk(access: WorkspaceAccess, input: RiskDefinition, requestId: string, signal: AbortSignal) {
  const body: Create = { ...riskPayloadFields(input), workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const result = await writeRisk(risksPath, access, input, body, signal);
  if (result.risk.revision !== 1 || result.risk.createdByMemberId !== access.memberId) throw new ControlScopeError();
  return result;
}

export async function reviseRisk(
  access: WorkspaceAccess, current: Risk, input: RiskDefinition, requestId: string, signal: AbortSignal,
) {
  const body: Revise = {
    ...riskPayloadFields(input, current),
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: current.revision,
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

function treatmentItemsPath(riskId: string) {
  return `${risksPath}/${encodeURIComponent(riskId)}/treatment-items`;
}

function decodeTreatmentItem(value: unknown, expectedRiskId?: string): RiskTreatmentItem {
  const raw = record(value);
  const {
    id, riskId, title, description, ownerMemberId, ownerActive, dueOn, status, overdue,
    controlId, controlTitle, revision, createdAt, createdByMemberId, updatedAt, updatedByMemberId, completedAt,
  } = raw;
  const people = peopleOf(raw, { owner: "ownerMemberId", createdBy: "createdByMemberId", updatedBy: "updatedByMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !isProgramRecordId(riskId)
    || (expectedRiskId !== undefined && riskId !== expectedRiskId)
    || !validText(title, 160)
    || (description !== null && !validText(description, 2000))
    || !isValidMemberId(ownerMemberId) || typeof ownerActive !== "boolean"
    || !isControlDate(dueOn) || !treatmentItemStatus(status) || typeof overdue !== "boolean"
    || (controlId !== null && !isProgramRecordId(controlId))
    || (controlTitle !== null && typeof controlTitle !== "string")
    || (controlId === null && controlTitle !== null)
    || typeof revision !== "number" || !Number.isInteger(revision) || revision < 1 || revision > 2147483647
    || typeof createdAt !== "string" || !Number.isFinite(Date.parse(createdAt))
    || !isValidMemberId(createdByMemberId)
    || typeof updatedAt !== "string" || !Number.isFinite(Date.parse(updatedAt))
    || !isValidMemberId(updatedByMemberId)
    || (completedAt !== null && (typeof completedAt !== "string" || !Number.isFinite(Date.parse(completedAt))))) {
    throw new ControlScopeError();
  }
  return {
    ...people,
    id,
    riskId,
    title,
    description,
    ownerMemberId,
    ownerActive,
    dueOn,
    status,
    overdue,
    controlId,
    controlTitle,
    revision,
    createdAt,
    createdByMemberId,
    updatedAt,
    updatedByMemberId,
    completedAt,
  };
}

export async function listRiskTreatmentItems(
  access: WorkspaceAccess,
  riskId: string,
  after: string | null,
  signal: AbortSignal,
): Promise<RiskTreatmentItemPage> {
  if (!isProgramRecordId(riskId)) throw new ControlScopeError();
  const query = after === null ? "" : `?${new URLSearchParams({ after })}`;
  const { payload, status } = await requestControlResponse(treatmentItemsPath(riskId) + query, access, { signal });
  const { items, nextAfter } = payload;
  if (status !== 200 || !Array.isArray(items) || items.length > 30
    || (nextAfter !== null && (typeof nextAfter !== "string" || nextAfter.length === 0))) {
    throw new ControlScopeError();
  }
  return {
    items: items.map((entry) => decodeTreatmentItem(entry, riskId)),
    nextAfter,
  };
}

export async function createRiskTreatmentItem(
  access: WorkspaceAccess,
  riskId: string,
  input: RiskTreatmentItemInput,
  requestId: string,
  signal: AbortSignal,
): Promise<{ status: 200 | 201; item: RiskTreatmentItem }> {
  if (!isProgramRecordId(riskId)) throw new ControlScopeError();
  const body: CreateTreatmentItemRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    title: input.title,
    description: input.description,
    ownerMemberId: input.ownerMemberId,
    dueOn: input.dueOn,
    status: input.status,
    controlId: input.controlId,
  };
  const { payload, status } = await requestControlResponse(treatmentItemsPath(riskId), access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const item = decodeTreatmentItem(payload.item, riskId);
  if (item.title !== input.title || item.ownerMemberId !== input.ownerMemberId
    || item.dueOn !== input.dueOn || item.status !== input.status || item.controlId !== input.controlId) {
    throw new ControlScopeError();
  }
  return { status, item };
}

export async function updateRiskTreatmentItem(
  access: WorkspaceAccess,
  riskId: string,
  itemId: string,
  expectedRevision: number,
  input: RiskTreatmentItemInput,
  signal: AbortSignal,
): Promise<RiskTreatmentItem> {
  if (!isProgramRecordId(riskId) || !isProgramRecordId(itemId)) throw new ControlScopeError();
  const body: UpdateTreatmentItemRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision,
    title: input.title,
    description: input.description,
    ownerMemberId: input.ownerMemberId,
    dueOn: input.dueOn,
    status: input.status,
    controlId: input.controlId,
  };
  const path = `${treatmentItemsPath(riskId)}/${encodeURIComponent(itemId)}`;
  const { payload, status } = await requestControlResponse(path, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200) throw new ControlScopeError();
  const item = decodeTreatmentItem(payload.item, riskId);
  if (item.id !== itemId || item.revision !== expectedRevision + 1) {
    throw new ControlScopeError();
  }
  return item;
}
