import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import { isCheckId } from "../evidence/exceptionRoute";
import type { paths } from "../generated/schema";
import type { FieldProblem } from "../ui/feedback";
import { peopleOf, type OptionalPeople } from "../people/personRecord";
import { decodeScopeEntrySummary, isProgramRecordId, listProgramRecords, trimProgramText } from "../program-scope/transport";

type Endpoint = paths["/api/program/risks"];
type Revisions = paths["/api/program/risks/{id}/revisions"];
type Create = Endpoint["post"]["requestBody"]["content"]["application/json"];
type Revise = Revisions["post"]["requestBody"]["content"]["application/json"];
type ListedRisk = Endpoint["get"]["responses"][200]["content"]["application/json"]["risks"][number];
export const riskExceptionStates = ["pending", "approved", "rejected", "expired", "lapsed", "undecidable"] as const;
export type RiskExceptionState = (typeof riskExceptionStates)[number];
/** A check exception that names the risk. */
export type RiskException = {
  id: string; checkId: string; checkTitle: string; state: RiskExceptionState; expiresAt: string;
  /** Approved without an independent approver; false while it is undecided. */
  singleOperator: boolean;
};
export type Risk = OptionalPeople<Omit<ListedRisk, "exceptions">, "owner" | "createdBy" | "revisedBy"> & {
  exceptions: RiskException[];
};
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
  };
}

export function listRisks(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(risksPath, "risks", decodeRisk, access, before, signal);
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
