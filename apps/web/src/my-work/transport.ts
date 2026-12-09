import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { buildEngagementsSearch } from "../audit-engagements/helpers";
import { controlRecordHref } from "../controls/links";
import { reviewFilterHref } from "../controls/reviewFilter";
import { buildFindingsSearch } from "../external-findings/helpers";
import { packKey, parsePackKey } from "../framework-packs/transport";
import type { components } from "../generated/schema";
import {
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
} from "../internal-audits/route";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { evidenceHref } from "../overview-workflow/workflowState";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { scopedControlHref } from "../scoped-control-evidence/transport";
import { sameMemberScope } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import { vendorHref } from "../vendors/route";
import { views } from "../workspace-nav";

type Schemas = components["schemas"];
export const workScopes = ["mine", "everyone", "no_owner"] as const;
export type WorkScope = (typeof workScopes)[number];
export type WorkKind = Schemas["WorkKind"];
export type WorkAction = Schemas["WorkAction"];
export type WorkGroupKey = keyof Schemas["WorkGroups"];
export type WorkItem = Omit<
  Schemas["WorkItem"],
  "owner" | "ownerActive" | "canAssignOwner" | "canMoveDueDate"
> & {
  owner?: PersonRecord | null;
  ownerActive?: boolean;
  canAssignOwner?: boolean;
  canMoveDueDate?: boolean;
};
export type WorkGroup = Omit<Schemas["WorkGroup"], "items"> & { items: WorkItem[] };
export type WorkGroups = Record<WorkGroupKey, WorkGroup>;
export type MyWork = Omit<Schemas["MyWork"], "groups" | "scope"> & {
  groups: WorkGroups;
  scope?: WorkScope;
};
export type MyWorkPage = Omit<Schemas["MyWorkPage"], "group" | "scope"> & {
  group: WorkGroup;
  scope?: WorkScope;
};
export type MyWorkFilter = {
  scope?: WorkScope;
  kinds?: readonly WorkKind[];
};
export type WorkItemKey = {
  kind: WorkKind;
  id: string;
  parentId?: string | null;
};
export const bulkWorkSkipReasons = ["not_open", "unchanged", "not_movable"] as const;
export type BulkWorkSkipReason = (typeof bulkWorkSkipReasons)[number];
export type BulkWorkSkipped = WorkItemKey & { reason: BulkWorkSkipReason };
export type BulkWorkOutcome = {
  access: WorkspaceAccess;
  updated: WorkItemKey[];
  skipped: BulkWorkSkipped[];
};
type ConnectorProvider = Schemas["ConnectorProvider"];

const myWorkPath = "/api/my-work";
const myWorkBulkAssignOwnerPath = "/api/my-work/bulk/assign-owner";
const myWorkBulkDueDatePath = "/api/my-work/bulk/due-date";
const workActions: readonly WorkAction[] = [
  "review_control",
  "upload_evidence",
  "open_check",
  "decide_exception",
  "acknowledge_policy",
  "record_report",
  "review_audit",
  "record_vendor_review",
  "review_policy",
  "assign_owner",
  "open_connection",
  "verify_fix",
  "decide_risk_acceptance",
  "review_risk_acceptance",
  "open_management_review",
  "open_internal_audit",
  "open_corrective_action",
  "respond",
  "collect_evidence",
  "publish_policy",
  "complete_setup",
];
const datePattern = /^\d{4}-\d{2}-\d{2}$/;
const datedGroups: readonly WorkGroupKey[] = ["overdue", "dueSoon", "upcoming"];

/**
 * The groups in the order Home and My work list them: active work first, overdue and then waiting
 * on the member, then work by the date it comes due, then work with no date.
 */
export const workGroupKeys: readonly WorkGroupKey[] = ["overdue", "waiting", "dueSoon", "upcoming", "noDate"];
/** The path segment that names each group when the next page is requested. */
const groupPaths: Record<WorkGroupKey, Schemas["WorkState"]> = {
  overdue: "overdue",
  dueSoon: "due_soon",
  upcoming: "upcoming",
  waiting: "waiting",
  noDate: "no_date",
};
export const allWorkKinds: readonly WorkKind[] = [
  "control_review",
  "evidence_request",
  "remediation_task",
  "exception_decision",
  "expired_exception",
  "policy_acknowledgement",
  "finding",
  "engagement",
  "vendor_review",
  "vendor_certificate",
  "failed_check",
  "insufficient_evidence",
  "policy_approval",
  "control_owner",
  "risk_owner",
  "connector_attention",
  "risk_acceptance_decision",
  "risk_acceptance_review",
  "management_review",
  "internal_audit",
  "corrective_action",
  "review_follow_up",
  "setup_evidence",
  "setup_policy",
  "setup_step",
];
const workKinds = allWorkKinds;

/** The page of each connection whose health can ask an operator to act. */
const connectionViews: Record<ConnectorProvider, keyof typeof views | "github"> = {
  github: "github",
  google_workspace: "google-workspace",
  google_cloud: "google-cloud",
  slack: "slack",
  email_domain: "email-domains",
  azure: "azure",
  aws: "aws",
  entra: "entra",
  okta: "okta",
  rippling: "rippling",
  jumpcloud: "jumpcloud",
  supabase: "supabase",
  vercel: "vercel",
  cloudflare: "cloudflare",
  netlify: "netlify",
  heroku: "heroku",
  render: "render",
  digitalocean: "digitalocean",
  mongodb_atlas: "mongodb-atlas",
  intune: "intune",
  jamf_pro: "jamf-pro",
  kandji: "kandji",
  azure_devops: "azure-devops",
  bitbucket: "bitbucket",
  gitlab: "gitlab",
  crowdstrike_falcon: "crowdstrike-falcon",
  microsoft_defender_endpoint: "microsoft-defender-endpoint",
  datadog: "datadog",
  knowbe4: "knowbe4",
  onepassword: "onepassword",
  pagerduty: "pagerduty",
  bamboohr: "bamboohr",
  deel: "deel",
  jira: "jira",
  linear: "linear",
};

/** The response does not describe the signed-in member's own queue. */
export class MyWorkScopeError extends Error {
  constructor() {
    super("My work response does not match the signed-in member");
    this.name = "MyWorkScopeError";
  }
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && !value.includes("\0");
}

function isNullable<T>(value: unknown, test: (item: unknown) => item is T): value is T | null {
  return value === null || test(value);
}

function decodeOwner(value: unknown): PersonRecord | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (!isRecord(value)) throw new MyWorkScopeError();
  const { id, displayName, active } = value;
  if (!isText(id) || typeof displayName !== "string" || displayName.includes("\0")
    || (active !== undefined && typeof active !== "boolean")) {
    throw new MyWorkScopeError();
  }
  return active === undefined ? { id, displayName } : { id, displayName, active };
}

function decodeScope(value: unknown, expected?: WorkScope): WorkScope | undefined {
  if (value === undefined) return undefined;
  if (!workScopes.includes(value as WorkScope)) throw new MyWorkScopeError();
  if (expected && value !== expected) throw new MyWorkScopeError();
  return value as WorkScope;
}

function decodeItem(value: unknown, group: WorkGroupKey): WorkItem {
  if (!isRecord(value)) throw new MyWorkScopeError();
  const {
    kind, primaryAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, waitingSince, count, selfReported,
    owner, ownerActive, canAssignOwner, canMoveDueDate,
  } = value;
  const isDate = (item: unknown): item is string => typeof item === "string" && datePattern.test(item);
  const isRevision = (item: unknown): item is number => isNonNegativeSafeInteger(item) && item > 0;
  if (!workKinds.includes(kind as WorkKind) || !workActions.includes(primaryAction as WorkAction)
    || !isText(id) || !isNullable(parentId, isText) || !isNullable(revision, isRevision) || !isNullable(checkId, isText)
    || !isNullable(evidenceRevisionDigest, isText) || !isText(title) || !isNullable(detail, isText)
    || !isNullable(dueOn, isDate) || !isNullable(waitingSince, isDate) || !isNonNegativeSafeInteger(count) || count === 0
    || (dueOn !== null) !== datedGroups.includes(group) || (waitingSince !== null) !== (group === "waiting")
    || !(selfReported === undefined || selfReported === true)
    || (ownerActive !== undefined && typeof ownerActive !== "boolean")
    || (canAssignOwner !== undefined && typeof canAssignOwner !== "boolean")
    || (canMoveDueDate !== undefined && typeof canMoveDueDate !== "boolean")) {
    throw new MyWorkScopeError();
  }
  const decodedOwner = decodeOwner(owner);
  return {
    kind: kind as WorkKind, primaryAction: primaryAction as WorkAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, waitingSince, count,
    ...(selfReported ? { selfReported } : {}),
    ...(decodedOwner !== undefined ? { owner: decodedOwner } : {}),
    ...(ownerActive !== undefined ? { ownerActive } : {}),
    ...(canAssignOwner !== undefined ? { canAssignOwner } : {}),
    ...(canMoveDueDate !== undefined ? { canMoveDueDate } : {}),
  };
}

/** The first page of a group lists everything or says there is more; a later page may hold fewer than the total. */
function decodeGroup(value: unknown, group: WorkGroupKey, firstPage: boolean): WorkGroup {
  if (!isRecord(value) || !isNonNegativeSafeInteger(value.total) || !Array.isArray(value.items) || !isNullable(value.nextCursor, isText)) {
    throw new MyWorkScopeError();
  }
  const items = value.items.map((item) => decodeItem(item, group));
  const { total, nextCursor } = value;
  if (items.length > total || (nextCursor !== null && items.length === 0)
    || (firstPage && (nextCursor !== null) !== total > items.length)) {
    throw new MyWorkScopeError();
  }
  return { total, items, nextCursor };
}

function decodeMemberAccess(payload: Record<string, unknown>, access: WorkspaceAccess): WorkspaceAccess {
  const received = decodeWorkspaceAccess(payload.access);
  if (!sameMemberScope(received, access)) {
    throw new MyWorkScopeError();
  }
  return received;
}

export function decodeMyWork(payload: unknown, access: WorkspaceAccess, expectedScope?: WorkScope): MyWork {
  if (!isRecord(payload) || !isRecord(payload.groups) || !isTimestamp(payload.asOf)) throw new MyWorkScopeError();
  const received = decodeMemberAccess(payload, access);
  const scope = decodeScope(payload.scope, expectedScope);
  const days = payload.dueSoonDays;
  if (days !== null && (!isNonNegativeSafeInteger(days) || days === 0)) throw new MyWorkScopeError();
  const asked = payload.asked;
  if (!Array.isArray(asked) || !asked.every((kind) => workKinds.includes(kind as WorkKind))) throw new MyWorkScopeError();
  const groups = payload.groups;
  const decoded = Object.fromEntries(workGroupKeys.map((key) => [key, decodeGroup(groups[key], key, true)]));
  return {
    access: received,
    asOf: payload.asOf,
    dueSoonDays: days,
    asked: asked as WorkKind[],
    groups: decoded as WorkGroups,
    ...(scope !== undefined ? { scope } : {}),
  };
}

function decodeMyWorkPage(
  payload: unknown,
  access: WorkspaceAccess,
  group: WorkGroupKey,
  firstPage: boolean,
  expectedScope?: WorkScope,
): MyWorkPage {
  if (!isRecord(payload) || !isTimestamp(payload.asOf)) throw new MyWorkScopeError();
  const scope = decodeScope(payload.scope, expectedScope);
  return {
    access: decodeMemberAccess(payload, access),
    asOf: payload.asOf,
    group: decodeGroup(payload.group, group, firstPage),
    ...(scope !== undefined ? { scope } : {}),
  };
}

function queueSearchParams(filter?: MyWorkFilter, cursor?: string | null): URLSearchParams {
  const params = new URLSearchParams();
  if (cursor) params.set("cursor", cursor);
  if (filter?.scope && filter.scope !== "mine") params.set("scope", filter.scope);
  if (filter?.kinds && filter.kinds.length > 0) params.set("kind", filter.kinds.join(","));
  return params;
}

/** Fetches the queue for the requested scope and kind filter and checks that it belongs to the signed-in member. */
export async function loadMyWork(
  access: WorkspaceAccess,
  signal: AbortSignal,
  filter?: MyWorkFilter,
): Promise<MyWork> {
  const query = queueSearchParams(filter).toString();
  const response = await fetch(query ? `${myWorkPath}?${query}` : myWorkPath, { signal, cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json().catch(() => undefined);
  return decodeMyWork(payload, access, filter?.scope);
}

/** Fetches one page of a group for the requested scope and kind filter and checks that it belongs to the signed-in member. */
export async function loadMyWorkPage(
  access: WorkspaceAccess,
  group: WorkGroupKey,
  cursor: string | null,
  signal: AbortSignal,
  filter?: MyWorkFilter,
): Promise<MyWorkPage> {
  const query = queueSearchParams(filter, cursor).toString();
  const path = `${myWorkPath}/${groupPaths[group]}`;
  const response = await fetch(query ? `${path}?${query}` : path, { signal, cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json().catch(() => undefined);
  return decodeMyWorkPage(payload, access, group, cursor === null, filter?.scope);
}

/** One row of the queue: record IDs are unique within a kind. */
export function workItemKey(item: Pick<WorkItem, "kind" | "id">): string {
  return `${item.kind}:${item.id}`;
}

/** Builds the bulk API key for a selected work item. */
export function bulkWorkItemKey(item: Pick<WorkItem, "kind" | "id" | "parentId">): WorkItemKey {
  return item.kind === "evidence_request" && item.parentId
    ? { kind: item.kind, id: item.id, parentId: item.parentId }
    : { kind: item.kind, id: item.id };
}

/** Whether a queue row can be selected for a bulk owner or due-date update. */
export function isBulkSelectable(item: Pick<WorkItem, "count" | "canAssignOwner" | "canMoveDueDate">): boolean {
  return item.count === 1 && (item.canAssignOwner === true || item.canMoveDueDate === true);
}

function decodeBulkWorkItemKey(value: unknown, sentKeys: ReadonlySet<string>): WorkItemKey {
  if (!isRecord(value)) throw new MyWorkScopeError();
  const { kind, id, parentId } = value;
  if (!workKinds.includes(kind as WorkKind) || !isText(id)
    || (parentId !== undefined && !isNullable(parentId, isText))) {
    throw new MyWorkScopeError();
  }
  const key = `${kind}:${id}`;
  if (!sentKeys.has(key)) throw new MyWorkScopeError();
  return parentId !== undefined ? { kind: kind as WorkKind, id, parentId } : { kind: kind as WorkKind, id };
}

function decodeBulkWorkOutcome(
  payload: unknown,
  access: WorkspaceAccess,
  sent: readonly WorkItemKey[],
): BulkWorkOutcome {
  if (!isRecord(payload) || !Array.isArray(payload.updated) || !Array.isArray(payload.skipped)) {
    throw new MyWorkScopeError();
  }
  const received = decodeMemberAccess(payload, access);
  const sentKeys = new Set(sent.map(workItemKey));
  const updated = payload.updated.map((entry) => decodeBulkWorkItemKey(entry, sentKeys));
  const skipped = payload.skipped.map((entry) => {
    const key = decodeBulkWorkItemKey(entry, sentKeys);
    const reason = (entry as Record<string, unknown>).reason;
    if (!bulkWorkSkipReasons.includes(reason as BulkWorkSkipReason)) throw new MyWorkScopeError();
    return { ...key, reason: reason as BulkWorkSkipReason };
  });
  return { access: received, updated, skipped };
}

async function postBulkWork(
  path: string,
  access: WorkspaceAccess,
  items: readonly WorkItemKey[],
  fields: Record<string, unknown>,
  requestId: string,
  signal: AbortSignal,
): Promise<BulkWorkOutcome> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    signal,
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId,
      items,
      ...fields,
    }),
  });
  if (!response.ok) throw await readApiError(response);
  if (response.status !== 200 && response.status !== 201) throw new MyWorkScopeError();
  const payload: unknown = await response.json().catch(() => undefined);
  return decodeBulkWorkOutcome(payload, access, items);
}

/** Assigns one owner across up to 30 selected work items in one request. */
export function bulkAssignWorkOwner(
  access: WorkspaceAccess,
  items: readonly WorkItemKey[],
  ownerMemberId: string,
  reason: string | undefined,
  requestId: string,
  signal: AbortSignal,
): Promise<BulkWorkOutcome> {
  return postBulkWork(
    myWorkBulkAssignOwnerPath,
    access,
    items,
    { ownerMemberId, ...(reason ? { reason } : {}) },
    requestId,
    signal,
  );
}

/** Moves the due date of up to 30 selected work items in one request. */
export function bulkMoveWorkDueDate(
  access: WorkspaceAccess,
  items: readonly WorkItemKey[],
  dueOn: string,
  reason: string,
  requestId: string,
  signal: AbortSignal,
): Promise<BulkWorkOutcome> {
  return postBulkWork(
    myWorkBulkDueDatePath,
    access,
    items,
    { dueOn, reason },
    requestId,
    signal,
  );
}

/** The queue with the next page of one group added. Items the group already holds are not added twice. */
export function appendPage(queue: MyWork, key: WorkGroupKey, page: MyWorkPage): MyWork {
  const group = queue.groups[key];
  const known = new Set(group.items.map(workItemKey));
  const added = page.group.items.filter((item) => !known.has(workItemKey(item)));
  return {
    ...queue,
    groups: { ...queue.groups, [key]: { total: page.group.total, items: [...group.items, ...added], nextCursor: page.group.nextCursor } },
  };
}

/** Total items across every group. */
export function workTotal(groups: WorkGroups): number {
  return workGroupKeys.reduce((sum, key) => sum + groups[key].total, 0);
}

/** True when the row stands for every item of its kind in its group: the same task across many records. */
export function isGroupedRow(item: WorkItem): boolean {
  return item.count > 1;
}

/** The register filtered to exactly the records a grouped row counts. */
function groupedRowHref(group: WorkGroupKey, access: WorkspaceAccess): string {
  const state = groupPaths[group];
  return state === "overdue" || state === "due_soon" || state === "upcoming"
    ? reviewFilterHref(access.memberId, state)
    : views.controls.href;
}

/** URL of the place where the work is done: the record, or for a grouped row the filtered register. */
export function workRowHref(item: WorkItem, group: WorkGroupKey, access: WorkspaceAccess): string {
  return isGroupedRow(item) ? groupedRowHref(group, access) : workItemHref(item);
}

/** URL of one exception on the evidence revision of its failing check. */
function exceptionHref(checkId: string, evidenceRevisionDigest: string, exceptionId: string): string {
  return workspaceHref("evidence", { check: checkId, revision: evidenceRevisionDigest, exception: exceptionId });
}

/** URL of an open workspace setup step, routed strictly from its stable machine `(id, parentId)` tokens. */
function setupStepHref(item: Pick<WorkItem, "id" | "parentId">): string {
  switch (item.id) {
    case "frameworks_active":
      return workspaceHref("frameworks");
    case "scope_recorded":
      return workspaceHref("program-scope");
    case "applicability_recorded":
      return workspaceHref("applicability-statements");
    case "requirements_mapped": {
      if (item.parentId === "starter") return workspaceHref("controls", { starter: "frameworks" });
      const pack = parsePackKey(item.parentId);
      return pack ? workspaceHref("frameworks", { pack: packKey(pack) }) : workspaceHref("frameworks");
    }
    case "reviews_scheduled":
    case "evidence_collected":
      return workspaceHref("controls");
    case "policies_in_force":
    case "policies_acknowledged":
      return workspaceHref("policies");
    case "connectors_working":
      return workspaceHref("connectors");
    case "vendors_tiered":
      return workspaceHref("vendors");
    case "risks_assessed":
      return workspaceHref("risk-register");
    case "auditor_invited":
      return workspaceHref("engagements");
    default:
      return views.overview.href;
  }
}

/** URL of the place where the item is done. */
export function workItemHref(item: WorkItem): string {
  switch (item.kind) {
    case "control_review":
      return scopedControlHref(item.id, item.revision ?? 1);
    case "evidence_request":
      return item.parentId ? evidenceRequestHref(item.parentId, item.id) : views.controls.href;
    case "remediation_task":
      // A control review's item names its control, with the revision to open; a vendor finding's
      // names its vendor; a task with neither check nor parent belongs to an external finding.
      if (item.checkId) return evidenceHref(item.checkId);
      if (item.parentId && item.revision !== null) return scopedControlHref(item.parentId, item.revision);
      return item.parentId ? vendorHref(item.parentId, item.id) : views.findings.href;
    case "exception_decision":
      // The live check offers the decision; the exception's own revision is read-only history.
      return item.checkId ? evidenceHref(item.checkId) : views.evidence.href;
    case "expired_exception":
      return item.checkId && item.evidenceRevisionDigest
        ? exceptionHref(item.checkId, item.evidenceRevisionDigest, item.id)
        : views.evidence.href;
    case "policy_acknowledgement":
      return workspaceHref("assigned-policies", { assignment: item.id });
    case "finding":
      return hrefForViewSearch(buildFindingsSearch(item.id));
    case "engagement":
      return hrefForViewSearch(buildEngagementsSearch({ engagementId: item.id }));
    case "vendor_review":
    case "vendor_certificate":
      return vendorHref(item.id);
    case "failed_check":
    case "insufficient_evidence":
      return item.checkId ? evidenceHref(item.checkId) : views.evidence.href;
    case "policy_approval":
      return views.policies.href;
    case "control_owner":
      return scopedControlHref(item.id, item.revision ?? 1);
    case "risk_owner":
    case "risk_acceptance_decision":
    case "risk_acceptance_review":
      return views["risk-register"].href;
    case "connector_attention": {
      const view = Object.hasOwn(connectionViews, item.id)
        ? connectionViews[item.id as ConnectorProvider]
        : undefined;
      return view ? workspaceHref(view) : views.connectors.href;
    }
    case "management_review":
      return item.id === "cadence"
        ? governanceHref({ section: "reviews" })
        : managementReviewHref(item.id);
    case "internal_audit":
      return item.id === "cadence"
        ? governanceHref({ section: "audits" })
        : internalAuditHref(item.id);
    case "corrective_action":
      return nonconformityHref(item.id);
    case "review_follow_up":
      return item.checkId ? workspaceHref("evidence", { check: item.checkId, followUp: item.id }) : views.evidence.href;
    case "setup_evidence":
      return item.parentId ? controlRecordHref(item.parentId, { tab: "evidence" }) : views.controls.href;
    case "setup_policy":
      return views.policies.href;
    case "setup_step":
      return setupStepHref(item);
  }
}
