import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { paths } from "../generated/schema";
import { decodeScopeEntrySummary, isProgramRecordId, listProgramRecords, trimProgramText } from "../program-scope/transport";

type Endpoint = paths["/api/program/risks"];
type Create = Endpoint["post"]["requestBody"]["content"]["application/json"];
export type Risk = Endpoint["get"]["responses"][200]["content"]["application/json"]["risks"][number];
export type RiskDefinition = Required<Omit<Create, "workspaceId" | "memberId" | "requestId">>;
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

function validText(value: unknown, max: number): value is string {
  return typeof value === "string" && value === trimProgramText(value)
    && value.length > 0 && !value.includes("\0") && [...value].length <= max;
}

export function normalizeRisk(draft: RiskDraft): { value: RiskDefinition } | { error: string } {
  const { ownerMemberId, likelihood, impact, strategy } = draft;
  const title = trimProgramText(draft.title);
  const riskStatement = trimProgramText(draft.riskStatement);
  const rationale = trimProgramText(draft.rationale);
  if (!validText(title, 160)) return { error: "Enter a title of up to 160 characters." };
  if (!validText(riskStatement, 2000)) return { error: "Enter a risk statement of up to 2,000 characters." };
  if (!isValidMemberId(ownerMemberId)) return { error: "Choose an active operator as the risk owner." };
  if (!riskLevel(likelihood) || !riskLevel(impact)) return { error: "Choose a qualitative likelihood or impact." };
  let treatment: Risk["treatment"] = null;
  if (strategy !== null) {
    if (!treatmentStrategy(strategy) || !validText(rationale, 2000)) {
      return { error: "Enter a rationale of up to 2,000 characters for the selected treatment." };
    }
    treatment = { strategy, rationale };
  }
  if (draft.scopeEntryIds.length > 30 || !draft.scopeEntryIds.every(isProgramRecordId)) {
    return { error: "Choose up to 30 scope entries." };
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

function decodeRisk(value: unknown): Risk {
  const {
    id, title, riskStatement, ownerMemberId, ownerActive, scopeEntries, likelihood, impact, treatment, createdAt, createdByMemberId,
  } = record(value);
  if (!isProgramRecordId(id) || !validText(title, 160) || !validText(riskStatement, 2000)
    || !isValidMemberId(ownerMemberId) || typeof ownerActive !== "boolean" || !isValidMemberId(createdByMemberId)
    || typeof createdAt !== "string" || !Number.isFinite(Date.parse(createdAt))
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
    id, title, riskStatement, ownerMemberId, ownerActive, scopeEntries: entries,
    likelihood, impact, treatment: decodeTreatment(treatment), createdAt, createdByMemberId,
  };
}

export function listRisks(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(risksPath, "risks", decodeRisk, access, before, signal);
}

export async function createRisk(access: WorkspaceAccess, input: RiskDefinition, requestId: string, signal: AbortSignal) {
  const body: Create = { ...input, workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const { payload, status } = await requestControlResponse(risksPath, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (risk.createdByMemberId !== access.memberId || risk.ownerMemberId !== input.ownerMemberId
    || (status === 201 && !risk.ownerActive) || risk.title !== input.title || risk.riskStatement !== input.riskStatement
    || risk.likelihood !== input.likelihood || risk.impact !== input.impact
    || risk.treatment?.strategy !== input.treatment?.strategy || risk.treatment?.rationale !== input.treatment?.rationale
    || risk.scopeEntries.length !== input.scopeEntryIds.length
    || risk.scopeEntries.some((entry, index) => entry.id !== input.scopeEntryIds[index])) throw new ControlScopeError();
  return risk;
}
