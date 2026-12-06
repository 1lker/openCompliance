import { ApiError, isRecord, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";

export type CustomRuleDefinition = components["schemas"]["CustomRuleDefinition"];
export type CustomCatalogEntry = components["schemas"]["CustomCatalogEntry"];
export type CustomSubjectResult = components["schemas"]["CustomSubjectResult"];
export type CustomRuleResult = components["schemas"]["CustomRuleResult"];
export type CustomRuleDetail = components["schemas"]["CustomRuleDetail"];
export type CustomResultCoverage = components["schemas"]["CustomResultCoverage"];
type CreateCustomRuleBody = components["schemas"]["CreateCustomRule"];
export type NewCustomRule = Omit<CreateCustomRuleBody, "requestId">;

/** The bounds the API puts on a rule: its identifier, its title and each text. */
export const RULE_ID_MAX_CHARS = 128;
export const TITLE_MAX_CHARS = 160;
export const TEXT_MAX_CHARS = 2000;
const RULE_ID = /^[a-z0-9]+([.-][a-z0-9]+)*$/;

export function isRuleId(value: string) {
  return value.length <= RULE_ID_MAX_CHARS && RULE_ID.test(value);
}

const rulesPath = "/api/custom-rules";

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isDefinition(value: unknown): value is CustomRuleDefinition {
  return isRecord(value) && typeof value.id === "string" && isRuleId(value.id)
    && typeof value.title === "string" && typeof value.description === "string"
    && typeof value.passesWhen === "string" && typeof value.failsWhen === "string"
    && typeof value.cadenceHours === "number" && Number.isSafeInteger(value.cadenceHours) && value.cadenceHours > 0
    && isRecord(value.createdBy) && typeof value.createdBy.id === "string" && isPersonOf(value.createdBy, value.createdBy.id)
    && isTimestamp(value.createdAt);
}

export function isCustomEntry(value: unknown): value is CustomCatalogEntry {
  return isRecord(value) && isDefinition(value.rule)
    && (value.state === "reported" || value.state === "not_reported")
    && (value.latestReportedAt === null || isTimestamp(value.latestReportedAt))
    && Array.isArray(value.subjects);
}

/** A page of the workspace's custom rules, for an administrator choosing the rules a token reports for. */
export async function listCustomRules(access: WorkspaceAccess, after: string | null,
  signal: AbortSignal): Promise<{ rules: CustomRuleDefinition[]; nextAfter: string | null }> {
  const query = after ? `?${new URLSearchParams({ after })}` : "";
  const { rules, nextAfter } = await requestControlPayload(`${rulesPath}${query}`, access, { signal });
  if (!Array.isArray(rules) || !rules.every(isDefinition) || (nextAfter !== null && typeof nextAfter !== "string")) {
    throw new Error("Invalid custom rules");
  }
  return { rules, nextAfter };
}

export async function createCustomRule(access: WorkspaceAccess, input: NewCustomRule, requestId: string,
  signal: AbortSignal): Promise<CustomRuleDefinition> {
  const body: CreateCustomRuleBody = { ...input, requestId };
  const { rule } = await requestControlPayload(rulesPath, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isDefinition(rule) || rule.id !== input.id) throw new Error("Invalid custom rule");
  return rule;
}

export async function readCustomRule(access: WorkspaceAccess, ruleId: string, after: string | null,
  signal: AbortSignal): Promise<CustomRuleDetail> {
  if (access.role !== "operator" && access.role !== "reviewer") throw new ControlScopeError();
  const query = after ? `?${new URLSearchParams({ after })}` : "";
  const response = await fetch(`${rulesPath}/${encodeURIComponent(ruleId)}${query}`, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ControlApiError(response.status, isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined);
  }
  if (!isRecord(payload) || !isRecord(payload.access) || payload.access.workspaceId !== access.workspaceId
    || payload.access.memberId !== access.memberId || payload.access.role !== access.role) {
    throw new ControlScopeError();
  }
  if (!isCustomEntry(payload.entry) || payload.entry.rule.id !== ruleId || !Array.isArray(payload.results)
    || !Array.isArray(payload.controls) || (payload.nextAfter !== null && typeof payload.nextAfter !== "string")) {
    throw new ApiError(500);
  }
  return payload as CustomRuleDetail;
}

export function cadenceLabel(hours: number) {
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

export const COVERAGE_LABELS: Record<CustomResultCoverage, string> = {
  complete: "Complete",
  incomplete: "Incomplete",
  not_stated: "Not stated",
};
