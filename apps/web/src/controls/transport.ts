import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { isPersonOf, type OptionalPeople } from "../people/personRecord";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isHandoverNote, isNonNegativeSafeInteger, isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { FreshnessState } from "../ui/status/FreshnessText";
import type { EvidenceInterval } from "./evidencePeriodsTransport";
export type { EvidenceInterval };
import { isEvidenceType, type EvidenceType, type EvidenceTypeFilter } from "./evidenceType";
import type { ReviewFilter, ReviewState } from "./reviewFilter";
import { listControlsAcrossFacetValues, needsFacetJoin } from "./previewMultiFacet";

type ControlsEndpoint = paths["/api/controls"];
type RevisionsEndpoint = paths["/api/controls/{id}/revisions"];
type ReassignOwnerEndpoint = paths["/api/controls/reassign-owner"];
export type ControlApplicability = "applicable" | "excluded";
export type ControlSort = "newest" | "title_asc" | "title_desc" | "next_review_asc" | "next_review_desc";
export type ControlFreshness = { state: FreshnessState; date: string | null };
export type ControlHealthState = components["schemas"]["ControlHealthState"];
export type ControlHealth = components["schemas"]["ControlHealth"];
export type ControlRetirement = components["schemas"]["ControlRetirement"];
export type ControlFramework = components["schemas"]["ControlFramework"];
export type ControlCheckStatus = Exclude<CheckResult, "not_run">;
export type ControlLatestCheck = components["schemas"]["ControlLatestCheck"];
export type ControlSectionCounts = components["schemas"]["ControlSectionCounts"];
export type ControlListFilters = {
  q?: string;
  applicability?: ControlApplicability;
  evidenceCadence?: EvidenceTypeFilter;
  freshness?: FreshnessState;
  framework?: string;
  owner?: string;
  review?: ReviewState;
  sort?: ControlSort;
  page?: number;
};
export type ControlFieldChange =
  | { field: "title"; before: string; after: string }
  | { field: "objective"; before: string; after: string }
  | { field: "scope"; before: string; after: string }
  | { field: "owner"; before: PersonRecord; after: PersonRecord }
  | { field: "applicability"; before: ControlApplicability; after: ControlApplicability }
  | { field: "applicability_rationale"; before: string | null; after: string | null }
  | { field: "next_review_on"; before: string; after: string }
  | { field: "evidence_cadence"; before: EvidenceType | null; after: EvidenceType | null }
  | { field: "automated_rule"; before: string | null; after: string | null }
  | { field: "evidence_interval"; before: EvidenceInterval | null; after: EvidenceInterval | null }
  | { field: "evidence_grace_days"; before: number | null; after: number | null }
  | { field: "evidence_assignee"; before: PersonRecord | null; after: PersonRecord | null }
  | { field: "review_interval_months"; before: number | null; after: number | null };
/** `owner` and `revisedBy` are absent from older releases, which send only the member IDs. */
export type Control = Omit<
  OptionalPeople<components["schemas"]["Control"], "owner" | "revisedBy">,
  "reviewState" | "freshness" | "latestCheck" | "frameworks" | "sectionCounts" | "requirementRefs"
> & {
  externalCode?: string | null;
  /** Identifiers of the active requirements the control is mapped to, in pack order (`CC6.1`). */
  requirementRefs?: string[];
  reviewState?: ReviewState | null;
  freshness?: ControlFreshness | null;
  health?: ControlHealth | null;
  retirement?: ControlRetirement | null;
  latestCheck?: ControlLatestCheck | null;
  frameworks?: ControlFramework[];
  sectionCounts?: ControlSectionCounts | null;
};
export type HandoverNote = components["schemas"]["HandoverNote"];
export type ControlRevision = Control & { changes?: ControlFieldChange[]; handover?: HandoverNote | null };
export type ControlPage = Omit<
  ControlsEndpoint["get"]["responses"][200]["content"]["application/json"],
  "controls" | "hasMore" | "owners" | "totalCount" | "frameworks"
> & {
  controls: Control[];
  hasMore: boolean;
  totalCount: number;
  owners: PersonRecord[];
  frameworks: ControlFramework[];
};
export type ControlDefinition = components["schemas"]["ControlDefinition"];
export type ControlWriteResult = { status: 200 | 201; control: Control };
type CreateControl = ControlsEndpoint["post"]["requestBody"]["content"]["application/json"];
type ReviseControl = RevisionsEndpoint["post"]["requestBody"]["content"]["application/json"];
type BulkReassignControlOwner = ReassignOwnerEndpoint["post"]["requestBody"]["content"]["application/json"];
export type ControlOwnerSkipReason = components["schemas"]["ControlOwnerSkipReason"];
export type ReassignedControl = components["schemas"]["ReassignedControl"];
export type SkippedControlOwner = components["schemas"]["SkippedControlOwner"];
export type BulkControlOwnerOutcome = components["schemas"]["BulkControlOwnerOutcome"];
export type BulkControlOwnerResult = { status: 200 | 201 } & BulkControlOwnerOutcome;
export type ControlHistoryPage = Omit<
  RevisionsEndpoint["get"]["responses"][200]["content"]["application/json"],
  "revisions"
> & { revisions: ControlRevision[] };
const controlsPath = "/api/controls";
const reassignOwnerPath = `${controlsPath}/reassign-owner`;
const REVIEW_STATES: ReadonlySet<string> = new Set<ReviewState>(["overdue", "due_soon", "upcoming"]);
const FRESHNESS_STATES: ReadonlySet<string> = new Set<FreshnessState>(["current", "due_soon", "stale", "never_provided"]);
const HEALTH_STATES: ReadonlySet<string> = new Set<ControlHealthState>([
  "retired",
  "excluded",
  "check_failed",
  "check_insufficient",
  "needs_work",
  "source_disconnected",
  "required_items_missing",
  "stale",
  "due_soon",
  "never_provided",
  "current",
]);
const CHECK_STATUSES: ReadonlySet<string> = new Set<ControlCheckStatus>(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const EVIDENCE_INTERVALS: ReadonlySet<string> = new Set<EvidenceInterval>(["monthly", "quarterly", "half_yearly", "yearly"]);

export class ControlScopeError extends Error {}

export { ApiError as ControlApiError } from "../shared/apiError";

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value);
}

export function isControlDate(value: unknown): value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith("0000")) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(date.getTime()) && date.toISOString().startsWith(`${value}T`);
}

export async function requestControlPayload(path: string, access: WorkspaceAccess, options: RequestInit) {
  return (await requestControlResponse(path, access, options)).payload;
}

export async function requestControlResponse(path: string, access: WorkspaceAccess, options: RequestInit) {
  return requestWorkspaceRoleResponse(path, access, "operator", options);
}

export async function requestWorkspaceRoleResponse(path: string, access: WorkspaceAccess,
  role: "operator" | "participant", options: RequestInit) {
  if (access.role !== role) throw new ControlScopeError();
  const { payload, status } = await request(path, options);
  requireScope(payload, access, role);
  return { payload, status };
}

function isApplicability(value: unknown): value is ControlApplicability {
  return value === "applicable" || value === "excluded";
}

function isReviewState(value: unknown): value is ReviewState {
  return typeof value === "string" && REVIEW_STATES.has(value);
}

export function isFreshnessState(value: unknown): value is FreshnessState {
  return typeof value === "string" && FRESHNESS_STATES.has(value);
}

function isControlFreshness(value: unknown): value is ControlFreshness {
  return isRecord(value) && isFreshnessState(value.state) && (value.date === null || isControlDate(value.date));
}

function isControlHealth(value: unknown): value is ControlHealth {
  return isRecord(value)
    && typeof value.state === "string" && HEALTH_STATES.has(value.state)
    && (value.evidenceDate === null || isControlDate(value.evidenceDate))
    && (value.latestCheckResult === null || (typeof value.latestCheckResult === "string" && CHECK_STATUSES.has(value.latestCheckResult)))
    && (value.latestCheckAt === null || isTimestamp(value.latestCheckAt))
    && (value.latestFailedCheckAt === undefined || value.latestFailedCheckAt === null || isTimestamp(value.latestFailedCheckAt))
    && isNonNegativeSafeInteger(value.failedChecks)
    && isNonNegativeSafeInteger(value.insufficientChecks)
    && isNonNegativeSafeInteger(value.notReportedChecks)
    && isNonNegativeSafeInteger(value.passedChecks)
    && isNonNegativeSafeInteger(value.missingRequiredItems)
    && isNonNegativeSafeInteger(value.totalRequiredItems)
    && (value.sourceProvider === null || typeof value.sourceProvider === "string")
    && typeof value.sourceDisconnected === "boolean"
    && typeof value.sourceExplicitlyDisconnected === "boolean"
    && isNonNegativeSafeInteger(value.openRemediationCount)
    && (value.openRemediationDueOn === null || isControlDate(value.openRemediationDueOn));
}

function isControlRetirement(value: unknown): value is ControlRetirement {
  return isRecord(value)
    && isTimestamp(value.retiredAt)
    && isValidMemberId(value.retiredByMemberId)
    && isPersonOf(value.retiredBy, value.retiredByMemberId)
    && (value.reason === null || typeof value.reason === "string");
}

function isControlFramework(value: unknown): value is ControlFramework {
  return isRecord(value) && isId(value.id) && typeof value.name === "string" && value.name.length > 0;
}

function isControlLatestCheck(value: unknown): value is ControlLatestCheck {
  return isRecord(value)
    && typeof value.checkId === "string"
    && typeof value.checkTitle === "string"
    && typeof value.result === "string" && CHECK_STATUSES.has(value.result)
    && isTimestamp(value.checkedAt);
}

function isControlSectionCounts(value: unknown): value is ControlSectionCounts {
  return isRecord(value)
    && isNonNegativeSafeInteger(value.evidenceItems)
    && isNonNegativeSafeInteger(value.openEvidenceRequests)
    && isNonNegativeSafeInteger(value.frameworkRequirements)
    && isNonNegativeSafeInteger(value.policies)
    && isNonNegativeSafeInteger(value.scopeEntries)
    && isNonNegativeSafeInteger(value.reviews)
    && isNonNegativeSafeInteger(value.activityEvents);
}

function isEvidenceInterval(value: unknown): value is EvidenceInterval {
  return typeof value === "string" && EVIDENCE_INTERVALS.has(value);
}

function isPersonRef(value: unknown): value is PersonRecord {
  return isRecord(value) && isValidMemberId(value.id) && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isControlFieldChange(value: unknown): value is ControlFieldChange {
  if (!isRecord(value) || typeof value.field !== "string") return false;
  const { before, after } = value;
  switch (value.field) {
    case "title":
    case "objective":
    case "scope":
      return typeof before === "string" && typeof after === "string";
    case "owner":
      return isPersonRef(before) && isPersonRef(after);
    case "applicability":
      return isApplicability(before) && isApplicability(after);
    case "applicability_rationale":
    case "automated_rule":
      return (before === null || typeof before === "string") && (after === null || typeof after === "string");
    case "next_review_on":
      return isControlDate(before) && isControlDate(after);
    case "evidence_cadence":
      return (before === null || isEvidenceType(before)) && (after === null || isEvidenceType(after));
    case "evidence_interval":
      return (before === null || isEvidenceInterval(before)) && (after === null || isEvidenceInterval(after));
    case "evidence_grace_days":
      return (before === null || isNonNegativeSafeInteger(before)) && (after === null || isNonNegativeSafeInteger(after));
    case "evidence_assignee":
      return (before === null || isPersonRef(before)) && (after === null || isPersonRef(after));
    case "review_interval_months":
      return (before === null || isPositiveSafeInteger(before)) && (after === null || isPositiveSafeInteger(after));
    default:
      return false;
  }
}

function isControl(value: unknown): value is Control {
  return isRecord(value) && isId(value.id) && typeof value.title === "string"
    && typeof value.objective === "string" && typeof value.scope === "string"
    && isValidMemberId(value.ownerMemberId) && typeof value.ownerActive === "boolean"
    && isApplicability(value.applicability)
    && (value.applicabilityRationale == null || typeof value.applicabilityRationale === "string")
    && isControlDate(value.nextReviewOn) && isValidMemberId(value.createdByMemberId)
    && isTimestamp(value.createdAt)
    && isPositiveSafeInteger(value.revision)
    && isTimestamp(value.revisedAt)
    && isValidMemberId(value.revisedByMemberId)
    && (value.revisedBy === undefined || isPersonOf(value.revisedBy, value.revisedByMemberId))
    && (value.evidenceAssignee == null
      || isPersonOf(value.evidenceAssignee, typeof value.evidenceAssigneeMemberId === "string" ? value.evidenceAssigneeMemberId : null))
    && (value.evidenceCadence == null || isEvidenceType(value.evidenceCadence))
    && (value.automatedRule == null || typeof value.automatedRule === "string")
    && (value.externalCode == null || typeof value.externalCode === "string")
    && (value.reviewDueOn == null || isControlDate(value.reviewDueOn))
    && (value.reviewIntervalMonths == null || isPositiveSafeInteger(value.reviewIntervalMonths))
    && (value.reviewState == null || isReviewState(value.reviewState))
    && (value.freshness == null || isControlFreshness(value.freshness))
    && (value.health == null || isControlHealth(value.health))
    && (value.retirement == null || isControlRetirement(value.retirement))
    && (value.latestCheck == null || isControlLatestCheck(value.latestCheck))
    && (value.frameworks === undefined || (Array.isArray(value.frameworks) && value.frameworks.every(isControlFramework)))
    && (value.requirementRefs === undefined
      || (Array.isArray(value.requirementRefs) && value.requirementRefs.every((ref) => typeof ref === "string")))
    && (value.sectionCounts == null || isControlSectionCounts(value.sectionCounts));
}

function isControlRevision(value: unknown): value is ControlRevision {
  if (!isControl(value)) return false;
  const { changes, handover } = value as Record<string, unknown>;
  return (changes === undefined || (Array.isArray(changes) && changes.every(isControlFieldChange)))
    && (handover === undefined || handover === null || isHandoverNote(handover));
}

function requireScope(payload: unknown, access: WorkspaceAccess, role: "operator" | "participant" = "operator"): asserts payload is Record<string, unknown> {
  if (!isRecord(payload) || !isRecord(payload.access) || access.role !== role
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
}

async function request(path: string, options: RequestInit): Promise<{ payload: unknown; status: number }> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  return { payload, status: response.status };
}

function decodeControlPage(payload: unknown, access: WorkspaceAccess): ControlPage {
  requireScope(payload, access);
  const { controls, nextBefore, hasMore, totalCount, owners, frameworks } = payload;
  if (
    !Array.isArray(controls) || !controls.every(isControl)
    || (nextBefore !== null && !isId(nextBefore))
    || (hasMore !== undefined && typeof hasMore !== "boolean")
    || (totalCount !== undefined && !isNonNegativeSafeInteger(totalCount))
    || (owners !== undefined && (!Array.isArray(owners) || !owners.every(isPersonRef)))
    || (frameworks !== undefined && (!Array.isArray(frameworks) || !frameworks.every(isControlFramework)))
  ) {
    throw new Error("Invalid control page");
  }
  const resolvedHasMore = hasMore ?? nextBefore !== null;
  return {
    access,
    controls,
    nextBefore,
    hasMore: resolvedHasMore,
    totalCount: totalCount ?? controls.length,
    owners: owners ?? [],
    frameworks: frameworks ?? [],
  };
}

export async function listControlsPage(
  access: WorkspaceAccess,
  filters: ControlListFilters,
  signal: AbortSignal,
): Promise<ControlPage> {
  // Preview (facet filter): several framework or owner values are read one value at a time and joined.
  if (needsFacetJoin(filters)) {
    return listControlsAcrossFacetValues(filters, (each) => listOneControlsPage(access, each, signal));
  }
  return listOneControlsPage(access, filters, signal);
}

async function listOneControlsPage(
  access: WorkspaceAccess,
  filters: ControlListFilters,
  signal: AbortSignal,
): Promise<ControlPage> {
  const query = new URLSearchParams();
  const needle = filters.q?.trim();
  if (needle) query.set("q", needle);
  if (filters.applicability) query.set("applicability", filters.applicability);
  if (filters.evidenceCadence) query.set("evidenceCadence", filters.evidenceCadence);
  if (filters.freshness) query.set("freshness", filters.freshness);
  if (filters.framework) query.set("framework", filters.framework);
  if (filters.owner) query.set("owner", filters.owner);
  if (filters.review) query.set("review", filters.review);
  if (filters.sort && filters.sort !== "newest") query.set("sort", filters.sort);
  if (filters.page !== undefined && filters.page > 1) query.set("page", String(filters.page));
  const path = query.size ? `${controlsPath}?${query}` : controlsPath;
  const { payload } = await request(path, { signal });
  return decodeControlPage(payload, access);
}

export async function listControls(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
  evidenceType?: EvidenceTypeFilter,
  reviewFilter?: ReviewFilter,
): Promise<ControlPage> {
  const query = new URLSearchParams();
  if (before) query.set("before", before);
  if (evidenceType) query.set("evidenceCadence", evidenceType);
  if (reviewFilter) {
    query.set("owner", reviewFilter.owner);
    query.set("review", reviewFilter.review);
  }
  const path = query.size ? `${controlsPath}?${query}` : controlsPath;
  const { payload } = await request(path, { signal });
  return decodeControlPage(payload, access);
}

export async function createControl(
  access: WorkspaceAccess,
  definition: ControlDefinition,
  requestId: string,
  signal: AbortSignal,
  reviewIntervalMonths?: number | null,
): Promise<ControlWriteResult> {
  const body: CreateControl = {
    ...definition,
    ...(reviewIntervalMonths != null ? { reviewIntervalMonths } : {}),
    requestId,
    workspaceId: access.workspaceId,
    memberId: access.memberId,
  };
  const { payload, status } = await request(controlsPath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  requireScope(payload, access);
  if (!isControl(payload.control) || (status !== 200 && status !== 201)) throw new Error("Invalid saved control");
  if (payload.control.createdByMemberId !== access.memberId || payload.control.revisedByMemberId !== access.memberId
    || payload.control.revision !== 1) throw new ControlScopeError();
  return { status, control: payload.control };
}

function revisionsPath(controlId: string) {
  return `${controlsPath}/${encodeURIComponent(controlId)}/revisions`;
}

export async function listControlRevisions(
  access: WorkspaceAccess,
  controlId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<ControlHistoryPage> {
  const path = before ? `${revisionsPath(controlId)}?${new URLSearchParams({ before })}` : revisionsPath(controlId);
  const { payload } = await request(path, { signal });
  requireScope(payload, access);
  const { revisions, nextBefore } = payload;
  if (!Array.isArray(revisions) || !revisions.every(isControlRevision) || (nextBefore !== null && !isId(nextBefore))) {
    throw new Error("Invalid control history");
  }
  if (revisions.some((revision) => revision.id !== controlId)) throw new ControlScopeError();
  return { access, revisions, nextBefore };
}

export async function reviseControl(
  access: WorkspaceAccess,
  controlId: string,
  expectedRevision: number,
  definition: ControlDefinition,
  requestId: string,
  signal: AbortSignal,
): Promise<ControlWriteResult> {
  const body: ReviseControl = { ...definition, expectedRevision, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const { payload, status } = await request(revisionsPath(controlId), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  requireScope(payload, access);
  if (!isControl(payload.control) || (status !== 200 && status !== 201)) throw new Error("Invalid saved revision");
  if (payload.control.id !== controlId || payload.control.revisedByMemberId !== access.memberId
    || payload.control.revision !== expectedRevision + 1) throw new ControlScopeError();
  return { status, control: payload.control };
}

function isReassignedControl(value: unknown): value is ReassignedControl {
  return isRecord(value)
    && isId(value.id)
    && typeof value.revision === "number"
    && Number.isSafeInteger(value.revision)
    && value.revision > 0;
}

function isSkippedControlOwner(value: unknown): value is SkippedControlOwner {
  return isRecord(value)
    && isId(value.id)
    && value.reason === "unchanged";
}

function decodeBulkControlOwnerOutcome(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
  sentControlIds: readonly string[],
): BulkControlOwnerOutcome {
  const { updated, skipped } = payload;
  if (!Array.isArray(updated) || !Array.isArray(skipped)) {
    throw new Error("Invalid bulk control owner reassignment response");
  }
  const known = new Set(sentControlIds);
  const seen = new Set<string>();
  const decodedUpdated: ReassignedControl[] = [];
  for (const item of updated) {
    if (!isReassignedControl(item) || !known.has(item.id) || seen.has(item.id)) {
      throw new Error("Invalid bulk control owner reassignment response");
    }
    seen.add(item.id);
    decodedUpdated.push({ id: item.id, revision: item.revision });
  }
  const decodedSkipped: SkippedControlOwner[] = [];
  for (const item of skipped) {
    if (!isSkippedControlOwner(item) || !known.has(item.id) || seen.has(item.id)) {
      throw new Error("Invalid bulk control owner reassignment response");
    }
    seen.add(item.id);
    decodedSkipped.push({ id: item.id, reason: item.reason });
  }
  return { access, updated: decodedUpdated, skipped: decodedSkipped };
}

export async function retireControl(
  access: WorkspaceAccess,
  controlId: string,
  requestId: string,
  reason: string | null,
  signal: AbortSignal,
): Promise<ControlWriteResult> {
  const body = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...(reason ? { reason } : {}),
  };
  const { payload, status } = await request(`${controlsPath}/${encodeURIComponent(controlId)}/retire`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  requireScope(payload, access);
  if (!isControl(payload.control) || (status !== 200 && status !== 201)) throw new Error("Invalid retired control");
  if (payload.control.id !== controlId || !payload.control.retirement) throw new ControlScopeError();
  return { status, control: payload.control };
}

export async function reassignControlOwners(
  access: WorkspaceAccess,
  controlIds: readonly string[],
  ownerMemberId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<BulkControlOwnerResult> {
  const body: BulkReassignControlOwner = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    controlIds: [...controlIds],
    ownerMemberId,
  };
  const { payload, status } = await requestControlResponse(reassignOwnerPath, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new Error("Invalid bulk control owner reassignment response");
  const outcome = decodeBulkControlOwnerOutcome(payload, access, controlIds);
  return { status, ...outcome };
}
