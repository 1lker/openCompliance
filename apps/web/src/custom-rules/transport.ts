import { ApiError, isRecord, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";

export type CustomRuleDefinition = components["schemas"]["CustomRuleDefinition"];
export type CustomCatalogEntry = components["schemas"]["CustomCatalogEntry"];
export type CustomCatalogPage = components["schemas"]["CustomCatalogPage"];
export type CustomResultCounts = components["schemas"]["CustomResultCounts"];
export type CustomRuleResult = components["schemas"]["CustomRuleResult"];
export type CustomRuleDetail = components["schemas"]["CustomRuleDetail"];
export type CustomResultCoverage = components["schemas"]["CustomResultCoverage"];
type CreateCustomRuleBody = components["schemas"]["CreateCustomRule"];
export type NewCustomRule = Omit<CreateCustomRuleBody, "requestId">;

/** The bounds the API puts on a rule: its identifier, its title and each text. */
export const RULE_ID_MAX_CHARS = 128;
export const TITLE_MAX_CHARS = 160;
export const TEXT_MAX_CHARS = 2000;
/** The largest cadence the API stores: the column is a 32-bit integer. */
export const CADENCE_MAX_HOURS = 2147483647;
const RULE_ID = /^[a-z0-9]+([.-][a-z0-9]+)*$/;

export function isRuleId(value: string) {
  return value.length <= RULE_ID_MAX_CHARS && RULE_ID.test(value);
}

const rulesPath = "/api/custom-rules";
const catalogPath = "/api/test-catalog/custom-rules";

const CHECK_STATUSES: ReadonlySet<unknown> = new Set(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const COVERAGES: ReadonlySet<unknown> = new Set(["complete", "incomplete", "not_stated"]);

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isDefinition(value: unknown): value is CustomRuleDefinition {
  return isRecord(value) && typeof value.id === "string" && isRuleId(value.id)
    && isText(value.title) && typeof value.description === "string"
    && typeof value.passesWhen === "string" && typeof value.failsWhen === "string"
    && typeof value.cadenceHours === "number" && Number.isSafeInteger(value.cadenceHours) && value.cadenceHours > 0
    && value.cadenceHours <= CADENCE_MAX_HOURS
    && isRecord(value.createdBy) && typeof value.createdBy.id === "string" && isPersonOf(value.createdBy, value.createdBy.id)
    && isTimestamp(value.createdAt);
}

function isCounts(value: unknown): value is CustomResultCounts {
  if (!isRecord(value)) return false;
  const { subjects, passed, failed, insufficientEvidence, notApplicable } = value;
  return isCount(subjects) && isCount(passed) && isCount(failed) && isCount(insufficientEvidence) && isCount(notApplicable)
    && passed + failed + insufficientEvidence + notApplicable === subjects;
}

function isCustomEntry(value: unknown): value is CustomCatalogEntry {
  return isRecord(value) && isDefinition(value.rule)
    && (value.state === "reported" || value.state === "not_reported")
    && (value.latestReportedAt === null || isTimestamp(value.latestReportedAt))
    && isCounts(value.results);
}

function isResult(value: unknown): value is CustomRuleResult {
  return isRecord(value) && isText(value.checkId) && isTimestamp(value.checkedAt)
    && COVERAGES.has(value.coverage) && (value.coverageReason === null || typeof value.coverageReason === "string")
    && CHECK_STATUSES.has(value.reportedOutcome) && CHECK_STATUSES.has(value.result)
    && isText(value.subject) && isText(value.tokenName);
}

function isPinnedControl(value: unknown): value is CustomRuleDetail["controls"][number] {
  return isRecord(value) && isText(value.controlId) && isText(value.title) && isText(value.checkId)
    && typeof value.controlRevision === "number" && Number.isSafeInteger(value.controlRevision) && value.controlRevision > 0;
}

function isCursor(value: unknown): value is string | null {
  return value === null || isText(value);
}

/** A read a reviewer may make too: the answer must name the signed-in session, or the session changed under it. */
async function readAsViewer(path: string, access: WorkspaceAccess, signal: AbortSignal) {
  if (access.role !== "operator" && access.role !== "reviewer") throw new ControlScopeError();
  const response = await fetch(path, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ControlApiError(response.status, isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined);
  }
  if (!isRecord(payload) || !isRecord(payload.access) || payload.access.workspaceId !== access.workspaceId
    || payload.access.memberId !== access.memberId || payload.access.role !== access.role) {
    throw new ControlScopeError();
  }
  return payload;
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

/** The catalog's custom rules, a page at a time by identifier; `search` keeps the titles or identifiers that contain it. */
export async function readCustomCatalog(access: WorkspaceAccess, after: string | null, search: string,
  signal: AbortSignal): Promise<CustomCatalogPage> {
  const params = new URLSearchParams();
  if (after) params.set("after", after);
  if (search) params.set("search", search);
  const query = params.toString();
  const payload = await readAsViewer(query ? `${catalogPath}?${query}` : catalogPath, access, signal);
  if (!Array.isArray(payload.rules) || !payload.rules.every(isCustomEntry) || !isCursor(payload.nextAfter)
    || !isCount(payload.total) || payload.total < payload.rules.length) throw new ApiError(500);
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
