import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { CUSTOM_RULE_ID_MAX } from "../shared/limits";

export type CustomRuleDefinition = components["schemas"]["CustomRuleDefinition"];
export type CustomCatalogEntry = components["schemas"]["CustomCatalogEntry"];
export type CustomCatalogPage = components["schemas"]["CustomCatalogPage"];
export type CustomResultCounts = components["schemas"]["CustomResultCounts"];
export type CustomRuleResult = components["schemas"]["CustomRuleResult"];
export type CustomRuleDetail = components["schemas"]["CustomRuleDetail"];
export type CustomResultCoverage = components["schemas"]["CustomResultCoverage"];
type CreateCustomRuleBody = components["schemas"]["CreateCustomRule"];
export type NewCustomRule = Omit<CreateCustomRuleBody, "requestId">;
type ReviseCustomRuleBody = components["schemas"]["ReviseCustomRule"];
/** An edit of a rule's definition: everything but its identifier, which never changes. */
export type CustomRuleRevision = Omit<ReviseCustomRuleBody, "requestId" | "version">;
type RetireCustomRuleBody = components["schemas"]["RetireCustomRule"];

/** The largest cadence the API stores: the column is a 32-bit integer. */
export const CADENCE_MAX_HOURS = 2147483647;
const RULE_ID = /^[a-z0-9]+([.-][a-z0-9]+)*$/;

export function isRuleId(value: string) {
  return value.length <= CUSTOM_RULE_ID_MAX && RULE_ID.test(value);
}

const rulesPath = "/api/custom-rules";
const catalogPath = "/api/test-catalog/custom-rules";

const CHECK_STATUSES: ReadonlySet<unknown> = new Set(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const COVERAGES: ReadonlySet<unknown> = new Set(["complete", "incomplete", "not_stated"]);

function isDefinition(value: unknown): value is CustomRuleDefinition {
  return isRecord(value) && typeof value.id === "string" && isRuleId(value.id)
    && isNonEmptyString(value.title) && typeof value.description === "string"
    && typeof value.passesWhen === "string" && typeof value.failsWhen === "string"
    && isPositiveSafeInteger(value.cadenceHours)
    && value.cadenceHours <= CADENCE_MAX_HOURS
    && isRecord(value.createdBy) && typeof value.createdBy.id === "string" && isPersonOf(value.createdBy, value.createdBy.id)
    && isTimestamp(value.createdAt)
    && isPositiveSafeInteger(value.version)
    && (value.retirement === null || (isRecord(value.retirement) && isTimestamp(value.retirement.retiredAt)
      && isRecord(value.retirement.retiredBy) && typeof value.retirement.retiredBy.id === "string"
      && isPersonOf(value.retirement.retiredBy, value.retirement.retiredBy.id)));
}

/** Whether a rule is retired: it takes no result and none is expected. */
export function isRetired(rule: CustomRuleDefinition) {
  return rule.retirement !== null;
}

function isCounts(value: unknown): value is CustomResultCounts {
  if (!isRecord(value)) return false;
  const { subjects, passed, failed, insufficientEvidence, notApplicable } = value;
  return isNonNegativeSafeInteger(subjects) && isNonNegativeSafeInteger(passed) && isNonNegativeSafeInteger(failed)
    && isNonNegativeSafeInteger(insufficientEvidence) && isNonNegativeSafeInteger(notApplicable)
    && passed + failed + insufficientEvidence + notApplicable === subjects;
}

function isCustomEntry(value: unknown): value is CustomCatalogEntry {
  return isRecord(value) && isDefinition(value.rule)
    && (value.state === "reported" || value.state === "not_reported" || value.state === "retired")
    && isNullableTimestamp(value.latestReportedAt)
    && isCounts(value.results);
}

function isResult(value: unknown): value is CustomRuleResult {
  return isRecord(value) && isNonEmptyString(value.checkId) && isTimestamp(value.checkedAt)
    && COVERAGES.has(value.coverage) && isNullableString(value.coverageReason)
    && CHECK_STATUSES.has(value.reportedOutcome) && CHECK_STATUSES.has(value.result)
    && isNonEmptyString(value.subject) && isNonEmptyString(value.tokenName);
}

function isPinnedControl(value: unknown): value is CustomRuleDetail["controls"][number] {
  return isRecord(value) && isNonEmptyString(value.controlId) && isNonEmptyString(value.title) && isNonEmptyString(value.checkId)
    && isPositiveSafeInteger(value.controlRevision);
}

function isCursor(value: unknown): value is string | null {
  return value === null || isNonEmptyString(value);
}

/** A read a reviewer may make too: the answer must name the signed-in session, or the session changed under it. */
async function readAsViewer(path: string, access: WorkspaceAccess, signal: AbortSignal) {
  if (access.role !== "operator" && access.role !== "reviewer") throw new ControlScopeError();
  const response = await fetch(path, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload));
  }
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

/** A page of the workspace's custom rules, for an administrator choosing the rules a token reports for. */
export async function listCustomRules(access: WorkspaceAccess, after: string | null,
  signal: AbortSignal): Promise<{ rules: CustomRuleDefinition[]; nextAfter: string | null }> {
  const query = after ? `?${new URLSearchParams({ after })}` : "";
  const { rules, nextAfter } = await requestControlPayload(`${rulesPath}${query}`, access, { signal });
  if (!Array.isArray(rules) || !rules.every(isDefinition) || !isCursor(nextAfter)) {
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

/** Saves a new version of the rule's definition, made from `version`, its current one. */
export async function reviseCustomRule(access: WorkspaceAccess, ruleId: string, version: number, input: CustomRuleRevision,
  requestId: string, signal: AbortSignal): Promise<CustomRuleDefinition> {
  const body: ReviseCustomRuleBody = { ...input, version, requestId };
  const { rule } = await requestControlPayload(`${rulesPath}/${encodeURIComponent(ruleId)}/versions`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isDefinition(rule) || rule.id !== ruleId) throw new Error("Invalid custom rule");
  return rule;
}

/** Retires the rule: it takes no result from then on, and its results stay. */
export async function retireCustomRule(access: WorkspaceAccess, ruleId: string, requestId: string,
  signal: AbortSignal): Promise<CustomRuleDefinition> {
  const body: RetireCustomRuleBody = { requestId };
  const { rule } = await requestControlPayload(`${rulesPath}/${encodeURIComponent(ruleId)}/retire`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isDefinition(rule) || rule.id !== ruleId || !isRetired(rule)) throw new Error("Invalid custom rule");
  return rule;
}

/**
 * The catalog's custom rules, a page at a time by identifier; `search` keeps the titles or identifiers that contain it,
 * and `archived` reads the retired rules in place of the rules in use.
 */
export async function readCustomCatalog(access: WorkspaceAccess, after: string | null, search: string, archived: boolean,
  signal: AbortSignal): Promise<CustomCatalogPage> {
  const params = new URLSearchParams();
  if (after) params.set("after", after);
  if (search) params.set("search", search);
  if (archived) params.set("archived", "true");
  const query = params.toString();
  const payload = await readAsViewer(query ? `${catalogPath}?${query}` : catalogPath, access, signal);
  if (!Array.isArray(payload.rules) || !payload.rules.every(isCustomEntry) || !isCursor(payload.nextAfter)
    || !isNonNegativeSafeInteger(payload.total) || payload.total < payload.rules.length) throw new ApiError(500);
  return payload as CustomCatalogPage;
}

export async function readCustomRule(access: WorkspaceAccess, ruleId: string, after: string | null,
  signal: AbortSignal): Promise<CustomRuleDetail> {
  const query = after ? `?${new URLSearchParams({ after })}` : "";
  const payload = await readAsViewer(`${rulesPath}/${encodeURIComponent(ruleId)}${query}`, access, signal);
  if (!isCustomEntry(payload.entry) || payload.entry.rule.id !== ruleId
    || !Array.isArray(payload.results) || !payload.results.every(isResult)
    || !Array.isArray(payload.controls) || !payload.controls.every(isPinnedControl)
    || !isCursor(payload.nextAfter)) {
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
