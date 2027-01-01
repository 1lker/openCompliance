import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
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
import { isConditionList, isConditions, type CustomTestConditions } from "./conditions";

export type CustomRuleDefinition = components["schemas"]["CustomRuleDefinition"];
export type CustomCatalogEntry = components["schemas"]["CustomCatalogEntry"];
export type CustomCatalogPage = components["schemas"]["CustomCatalogPage"];
export type CustomResultCounts = components["schemas"]["CustomResultCounts"];
export type CustomRuleResult = components["schemas"]["CustomRuleResult"];
export type CustomRuleDetail = components["schemas"]["CustomRuleDetail"];
type CreateCustomRuleBody = components["schemas"]["CreateCustomRule"];
export type NewCustomRule = Omit<CreateCustomRuleBody, "requestId">;
type ReviseCustomRuleBody = components["schemas"]["ReviseCustomRule"];
/** An edit of a rule's definition: everything but its identifier, which never changes. */
export type CustomRuleRevision = Omit<ReviseCustomRuleBody, "requestId" | "version">;
type CreateCustomTestBody = components["schemas"]["CreateCustomTest"];
export type NewCustomTest = Omit<CreateCustomTestBody, "requestId">;
type ReviseCustomTestBody = components["schemas"]["ReviseCustomTest"];
export type CustomTestRevision = Omit<ReviseCustomTestBody, "requestId" | "version">;
export type CustomTestEvaluation = components["schemas"]["CustomTestEvaluation"];
export type CustomTestSources = Pick<components["schemas"]["CustomTestSources"], "sources" | "waiting">;
export type CustomTestResource = components["schemas"]["CustomTestResource"];
export type CustomTestSourceChoice = components["schemas"]["CustomTestSourceChoice"];
export type CustomTestPreview = Pick<components["schemas"]["CustomTestPreview"], "result" | "evaluation">;
type RetireCustomRuleBody = components["schemas"]["RetireCustomRule"];

/** The largest cadence the API stores: the column is a 32-bit integer. */
export const CADENCE_MAX_HOURS = 2147483647;
const RULE_ID = /^[a-z0-9]+([.-][a-z0-9]+)*$/;

export function isRuleId(value: string) {
  return value.length <= CUSTOM_RULE_ID_MAX && RULE_ID.test(value);
}

const rulesPath = "/api/custom-rules";
const testsPath = "/api/custom-tests";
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
    && (value.conditions === null || isConditions(value.conditions))
    && Array.isArray(value.controlIds) && value.controlIds.every(isNonEmptyString)
    && (value.retirement === null || (isRecord(value.retirement) && isTimestamp(value.retirement.retiredAt)
      && isRecord(value.retirement.retiredBy) && typeof value.retirement.retiredBy.id === "string"
      && isPersonOf(value.retirement.retiredBy, value.retirement.retiredBy.id)));
}

/** Whether Open Compliance judges the rule itself on connected data, instead of a script reporting its results. */
export function isConnectedTest(rule: CustomRuleDefinition): rule is CustomRuleDefinition & { conditions: CustomTestConditions } {
  return rule.conditions !== null;
}

function isResource(value: unknown): value is CustomTestResource {
  return isRecord(value) && isNonEmptyString(value.assetId) && isNonEmptyString(value.name)
    && (value.verdict === "passed" || value.verdict === "failed" || value.verdict === "undecided")
    && isConditionList(value.conditions)
    && (value.comparison === undefined || typeof value.comparison === "boolean");
}

function isComparedSource(value: unknown): value is NonNullable<CustomTestEvaluation["compared"]> {
  return isRecord(value) && isNullableTimestamp(value.collectedAt)
    && typeof value.complete === "boolean" && typeof value.outdated === "boolean"
    && [value.listed, value.unmatchable, value.shared].every(isNonNegativeSafeInteger) && typeof value.sameSystem === "boolean";
}

function isChangedColumn(value: unknown) {
  return isRecord(value) && isNonEmptyString(value.name) && (value.type === null || isNonEmptyString(value.type))
    && (value.listName === undefined || value.listName === null || isNonEmptyString(value.listName));
}

function isEvaluation(value: unknown): value is CustomTestEvaluation {
  return isRecord(value) && isTimestamp(value.collectedAt) && isNullableTimestamp(value.decidedAt)
    && typeof value.complete === "boolean" && typeof value.outdated === "boolean"
    && [value.listed, value.applies, value.passed, value.failed, value.undecided].every(isNonNegativeSafeInteger)
    && (value.changedColumns === undefined || (Array.isArray(value.changedColumns) && value.changedColumns.every(isChangedColumn)))
    && Array.isArray(value.resources) && value.resources.every(isResource)
    && (value.compared === undefined || value.compared === null || isComparedSource(value.compared));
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
    && (value.state === "reported" || value.state === "not_reported" || value.state === "source_disconnected"
      || value.state === "source_waiting" || value.state === "retired")
    && isNullableTimestamp(value.latestReportedAt)
    && isCounts(value.results);
}

function isResult(value: unknown): value is CustomRuleResult {
  return isRecord(value) && isNonEmptyString(value.checkId) && isTimestamp(value.checkedAt)
    && COVERAGES.has(value.coverage) && isNullableString(value.coverageReason)
    && CHECK_STATUSES.has(value.reportedOutcome) && CHECK_STATUSES.has(value.result)
    && isNonEmptyString(value.subject)
    && (value.tokenName === null || isNonEmptyString(value.tokenName))
    && isPositiveSafeInteger(value.ruleVersion)
    && (value.conditions === null || isConditions(value.conditions))
    && (value.evaluation === null || isEvaluation(value.evaluation));
}

function isPinnedControl(value: unknown): value is CustomRuleDetail["controls"][number] {
  return isRecord(value) && isNonEmptyString(value.controlId) && isNonEmptyString(value.title) && isNonEmptyString(value.checkId)
    && isPositiveSafeInteger(value.controlRevision);
}

function isCheckedControl(value: unknown): value is CustomRuleDetail["checkedControls"][number] {
  return isRecord(value) && isNonEmptyString(value.controlId) && isNonEmptyString(value.title);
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

function sendJson(path: string, access: WorkspaceAccess, body: unknown, signal: AbortSignal) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
}

function isSourceChoice(value: unknown): value is CustomTestSourceChoice {
  return isRecord(value) && isNonEmptyString(value.source) && isNonNegativeSafeInteger(value.resources)
    && (value.sourceList == null || (isRecord(value.sourceList) && isNonEmptyString(value.sourceList.id) && isNonEmptyString(value.sourceList.name)))
    && isTimestamp(value.collectedAt) && typeof value.complete === "boolean"
    && Array.isArray(value.matchKeys) && value.matchKeys.every(isNonEmptyString)
    && Array.isArray(value.fields) && value.fields.every((choice) => isRecord(choice)
      && isNonEmptyString(choice.field) && isNonEmptyString(choice.valueType)
      && Array.isArray(choice.operators) && choice.operators.length > 0 && Array.isArray(choice.options));
}

/** The connected sources a custom test can judge, with the facts each one's conditions may read, and those not read yet. */
export async function readCustomTestSources(access: WorkspaceAccess, signal: AbortSignal): Promise<CustomTestSources> {
  const { sources, waiting } = await requestControlPayload(`${testsPath}/sources`, access, { signal });
  if (!Array.isArray(sources) || !sources.every(isSourceChoice)
    || !Array.isArray(waiting) || !waiting.every(isNonEmptyString)) throw new Error("Invalid custom test sources");
  return { sources, waiting: waiting as CustomTestSources["waiting"] };
}

/** What the conditions find in the data collected last. Nothing is saved. */
export async function previewCustomTest(access: WorkspaceAccess, conditions: CustomTestConditions,
  signal: AbortSignal): Promise<CustomTestPreview> {
  const { result, evaluation } = await sendJson(`${testsPath}/preview`, access, { conditions }, signal);
  if (!CHECK_STATUSES.has(result) || !isEvaluation(evaluation)) throw new Error("Invalid preview");
  return { result: result as CustomTestPreview["result"], evaluation };
}

/** Turns a test on connected data on; it is judged at once. */
export async function createCustomTest(access: WorkspaceAccess, input: NewCustomTest, requestId: string,
  signal: AbortSignal): Promise<CustomRuleDefinition> {
  const body: CreateCustomTestBody = { ...input, requestId };
  const { rule } = await sendJson(testsPath, access, body, signal);
  if (!isDefinition(rule) || !isConnectedTest(rule)) throw new Error("Invalid custom test");
  return rule;
}

/** Saves a new version of a test on connected data, made from `version`, its current one. */
export async function reviseCustomTest(access: WorkspaceAccess, ruleId: string, version: number, input: CustomTestRevision,
  requestId: string, signal: AbortSignal): Promise<CustomRuleDefinition> {
  const body: ReviseCustomTestBody = { ...input, version, requestId };
  const { rule } = await sendJson(`${testsPath}/${encodeURIComponent(ruleId)}/versions`, access, body, signal);
  if (!isDefinition(rule) || rule.id !== ruleId || !isConnectedTest(rule)) throw new Error("Invalid custom test");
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
    || !Array.isArray(payload.checkedControls) || !payload.checkedControls.every(isCheckedControl)
    || !(payload.owner === null || (isRecord(payload.owner) && isRecord(payload.owner.person)))
    || !isNullableTimestamp(payload.sourceDisconnectedAt)
    || !isCursor(payload.nextAfter)) {
    throw new ApiError(500);
  }
  return payload as CustomRuleDetail;
}

export function cadenceLabel(hours: number) {
  return translate("rules.interval", { count: hours, value: formatInlineCount(hours) });
}
