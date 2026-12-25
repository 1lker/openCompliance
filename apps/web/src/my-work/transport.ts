import { accessReviewsHref } from "../access-reviews/route";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { buildEngagementsSearch, engagementHref } from "../audit-engagements/helpers";
import { changeRecordHref } from "../change-records/route";
import { recordCommentsHref } from "../comments/links";
import { renewalHref } from "../check-exceptions/route";
import { controlRecordHref } from "../controls/links";
import { isReviewState, reviewFilterHref } from "../controls/reviewFilter";
import { dsrDetailHref } from "../data-subject-requests/route";
import { i18n } from "../i18n";
import { buildFindingsSearch } from "../external-findings/helpers";
import { packKey, parsePackKey } from "../framework-packs/transport";
import type { components } from "../generated/schema";
import { incidentDetailHref } from "../incidents/route";
import { formatMemberPeekParam } from "../members/links";
import {
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
} from "../internal-audits/route";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { evidenceHref } from "../overview-workflow/workflowState";
import { peopleHref } from "../people-register/route";
import { policyRecordHref } from "../policies/policyRoute";
import { buildRecordHref as processingActivityHref } from "../processing-activities/route";
import { riskRecordHref } from "../risk-register/route";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { scopedControlHref } from "../scoped-control-evidence/transport";
import { sameMemberScope } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import { vendorHref } from "../vendors/route";
import { vulnerabilityFullRecordHref } from "../vulnerabilities/route";
import { views } from "../workspace-nav";
import { lacksViewCapability, MANAGE_INCIDENTS_REQUIRES, meets, reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";

type Schemas = components["schemas"];
export type WorkScope = Schemas["WorkScope"];
export const workScopes: readonly WorkScope[] = ["mine", "everyone", "no_owner"];
export type WorkKind = Schemas["WorkKind"];
export type WorkAction = Schemas["WorkAction"];
/**
 * One urgency group. `records` counts every record its rows stand for (a grouped row of many reviews counts all of
 * them); an API that does not send it yet leaves it out, and the group then counts its rows.
 */
export type WorkGroup = Omit<Schemas["WorkGroup"], "records"> & { records?: number };
export type WorkGroups = { [Key in keyof Schemas["WorkGroups"]]: WorkGroup };
export type WorkGroupKey = keyof WorkGroups;
export type WorkState = Schemas["WorkState"];
export type WorkItem = Schemas["WorkItem"];
/**
 * `waitingKinds` counts the waiting group by kind and `waitingMore` holds each kind's first items past the group's
 * first page; an API that does not send them yet leaves both out.
 */
export type MyWork = Omit<Schemas["MyWork"], "groups" | "waitingKinds" | "waitingMore">
  & { groups: WorkGroups; waitingKinds?: Schemas["WaitingKind"][]; waitingMore?: WorkItem[] };
export type MyWorkPage = Omit<Schemas["MyWorkPage"], "group"> & { group: WorkGroup };
export type MyWorkFilter = {
  q?: string;
  scope?: WorkScope;
  kinds?: readonly WorkKind[];
};
export type WorkItemKey = Schemas["WorkItemKey"];
export type BulkWorkSkipReason = Schemas["BulkSkipReason"];
export const bulkWorkSkipReasons: readonly BulkWorkSkipReason[] = ["not_open", "unchanged", "not_movable"];
export type BulkWorkOutcome = Schemas["BulkWorkOutcome"];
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
  "record_retest",
  "assign_remediation",
  "review_audit",
  "record_vendor_review",
  "review_vendor_signals",
  "renew_vendor_agreement",
  "review_policy",
  "assign_owner",
  "open_connection",
  "verify_fix",
  "decide_risk_acceptance",
  "review_risk_acceptance",
  "review_risk",
  "accept_residual_risk",
  "open_management_review",
  "open_internal_audit",
  "open_corrective_action",
  "respond",
  "collect_evidence",
  "publish_policy",
  "complete_setup",
  "open_processing_activity",
  "open_data_subject_request",
  "open_vulnerability",
  "open_change_record",
  "open_incident",
  "open_incident_follow_up",
  "send_reminders",
  "start_renewal",
  "complete_training",
  "complete_task",
  "open_offboarding",
  "open_new_hire",
  "close_membership",
  "review_access",
  "sign_off_access_review",
  "answer_audit_request",
  "send_audit_answer",
  "decide_audit_answer",
  "review_evidence",
  "approve_change",
  "decide_vulnerability_acceptance",
  "confirm_false_positive",
  "open_risk_treatment",
  "record_policy_review",
  "revise_policy",
  "sign_document",
  "review_governance_record",
  "review_privacy_assessment",
  "approve_privacy_assessment",
  "complete_management_review_action",
];
const datePattern = /^\d{4}-\d{2}-\d{2}$/;
const datedGroups: readonly WorkGroupKey[] = ["overdue", "dueToday", "dueSoon", "upcoming"];

/**
 * The groups in the order Home and My work list them: active work first, overdue and then waiting
 * on the member, then work by the date it comes due, then work with no date.
 */
export const workGroupKeys: readonly WorkGroupKey[] = ["overdue", "waiting", "dueToday", "dueSoon", "upcoming", "noDate"];
/** The path segment that names each group when the next page is requested. */
const groupPaths: Record<WorkGroupKey, Schemas["WorkState"]> = {
  overdue: "overdue",
  dueToday: "due_today",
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
  "vendor_signal_change",
  "vendor_agreement_renewal",
  "failed_check",
  "insufficient_evidence",
  "policy_approval",
  "control_owner",
  "risk_owner",
  "connector_attention",
  "risk_acceptance_decision",
  "risk_acceptance_review",
  "risk_review",
  "risk_owner_acceptance",
  "management_review",
  "internal_audit",
  "corrective_action",
  "review_follow_up",
  "setup_evidence",
  "setup_policy",
  "setup_step",
  "processing_activity",
  "data_subject_request",
  "vulnerability",
  "change_record",
  "security_incident",
  "incident_report",
  "incident_follow_up",
  "policy_acknowledgements_overdue",
  "policy_acknowledgement_renewal",
  "training",
  "mention",
  "ad_hoc_task",
  "offboarding_overdue",
  "new_hire_step",
  "leaver_membership",
  "access_review",
  "audit_request",
  "evidence_review",
  "change_approval",
  "vulnerability_decision",
  "risk_treatment_item",
  "policy_review",
  "policy_publication",
  "policy_changes",
  "document_signature",
  "privacy_approval",
  "ai_system_review",
  "obligation_review",
  "process_review",
  "dpia_review",
  "transfer_assessment_review",
  "management_review_action",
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
  snyk: "snyk",
  sophos_central: "connectors",
  snowflake: "connectors",
  tenable_vm: "connectors",
  qualys_vmdr: "connectors",
  fleet: "connectors",
  personio: "connectors",
  auth0: "connectors",
  tailscale: "connectors",
  sentinelone: "connectors",
  oci: "connectors",
  anthropic: "connectors",
  openai: "connectors",
  clerk: "connectors",
  doppler: "connectors",
  hetzner: "connectors",
  terraform: "connectors",
  kubernetes: "connectors",
  sentry: "connectors",
  posthog: "connectors",
  notion: "connectors",
  confluence: "connectors",
  zendesk: "connectors",
  people_joins: "people-joins",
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

function decodeOwner(value: unknown): Schemas["PersonRef"] | null | undefined {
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
    kind, primaryAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, waitingSince, waitingSinceAt, count, selfReported,
    owner, ownerActive, canAssignOwner, canMoveDueDate,
  } = value;
  const isDate = (item: unknown): item is string => typeof item === "string" && datePattern.test(item);
  const isRevision = (item: unknown): item is number => isNonNegativeSafeInteger(item) && item > 0;
  if (!workKinds.includes(kind as WorkKind) || !workActions.includes(primaryAction as WorkAction)
    || !isText(id) || !isNullable(parentId, isText) || !isNullable(revision, isRevision) || !isNullable(checkId, isText)
    || !isNullable(evidenceRevisionDigest, isText) || !isText(title) || !isNullable(detail, isText)
    || !isNullable(dueOn, isDate) || !isNullable(waitingSince, isDate)
    || !(waitingSinceAt === undefined || isTimestamp(waitingSinceAt)) || !isNonNegativeSafeInteger(count) || count === 0
    || (dueOn !== null) !== datedGroups.includes(group) || (waitingSince !== null) !== (group === "waiting")
    || !(selfReported === undefined || selfReported === true)
    || (ownerActive !== undefined && ownerActive !== null && typeof ownerActive !== "boolean")
    || (canAssignOwner !== undefined && typeof canAssignOwner !== "boolean")
    || (canMoveDueDate !== undefined && typeof canMoveDueDate !== "boolean")) {
    throw new MyWorkScopeError();
  }
  // Older queues and standalone checks have no account. Never infer one from the subject.
  const account = value.checkAccount;
  const checkAccount = (kind === "failed_check" || kind === "insufficient_evidence")
    && checkId && !selfReported
    && isRecord(account) && isText(account.provider) && Object.hasOwn(connectionViews, account.provider)
    && isText(account.targetId) && typeof account.targetName === "string" && !account.targetName.includes("\0")
    ? { provider: account.provider as ConnectorProvider, targetId: account.targetId, targetName: account.targetName }
    : undefined;
  const decodedOwner = decodeOwner(owner);
  return {
    kind: kind as WorkKind, primaryAction: primaryAction as WorkAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, count,
    // The instant, where the server sends it, so every row shows the viewer's own day, as other screens do.
    waitingSince: waitingSinceAt ?? waitingSince,
    ...(checkAccount ? { checkAccount } : {}),
    ...(selfReported ? { selfReported } : {}),
    ...(decodedOwner !== undefined ? { owner: decodedOwner } : {}),
    ...(typeof ownerActive === "boolean" ? { ownerActive } : {}),
    ...(canAssignOwner !== undefined ? { canAssignOwner } : {}),
    ...(canMoveDueDate !== undefined ? { canMoveDueDate } : {}),
  };
}

/** The first page of a group lists everything or says there is more; a later page may hold fewer than the total. */
function decodeGroup(value: unknown, group: WorkGroupKey, firstPage: boolean): WorkGroup {
  if (!isRecord(value) || !isNonNegativeSafeInteger(value.total) || !Array.isArray(value.items) || !isNullable(value.nextCursor, isText)) {
    throw new MyWorkScopeError();
  }
  if (value.records !== undefined && (!isNonNegativeSafeInteger(value.records) || value.records < value.total)) {
    throw new MyWorkScopeError();
  }
  const items = value.items.map((item) => decodeItem(item, group));
  const { total, nextCursor } = value;
  if (items.length > total || (nextCursor !== null && items.length === 0)
    || (firstPage && (nextCursor !== null) !== total > items.length)) {
    throw new MyWorkScopeError();
  }
  return value.records === undefined ? { total, items, nextCursor } : { total, records: value.records, items, nextCursor };
}

function decodeWaitingKind(value: unknown): Schemas["WaitingKind"] {
  if (!isRecord(value) || !workKinds.includes(value.kind as WorkKind) || !isNonNegativeSafeInteger(value.records)) {
    throw new MyWorkScopeError();
  }
  return { kind: value.kind as WorkKind, records: value.records };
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
  const { groups, waitingKinds, waitingMore } = payload;
  if ((waitingKinds !== undefined && !Array.isArray(waitingKinds)) || (waitingMore !== undefined && !Array.isArray(waitingMore))) {
    throw new MyWorkScopeError();
  }
  // A server that predates the Due today group sends none, and its due-today work sits in the other groups.
  const decoded = Object.fromEntries(workGroupKeys.map((key) => [
    key,
    key === "dueToday" && groups[key] === undefined ? { total: 0, items: [], nextCursor: null } : decodeGroup(groups[key], key, true),
  ]));
  return {
    access: received,
    asOf: payload.asOf,
    dueSoonDays: days,
    asked: asked as WorkKind[],
    groups: decoded as WorkGroups,
    ...(waitingKinds !== undefined ? { waitingKinds: waitingKinds.map(decodeWaitingKind) } : {}),
    ...(waitingMore !== undefined ? { waitingMore: waitingMore.map((item) => decodeItem(item, "waiting")) } : {}),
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
  if (filter?.q) {
    params.set("q", filter.q);
    params.set("language", i18n.language);
  }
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
  return (item.kind === "evidence_request" || item.kind === "vendor_agreement_renewal") && item.parentId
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
  body: Schemas["BulkAssignWorkOwner"] | Schemas["BulkMoveWorkDueDate"],
  signal: AbortSignal,
): Promise<BulkWorkOutcome> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    signal,
    body: JSON.stringify(body),
  });
  if (!response.ok) throw await readApiError(response);
  if (response.status !== 200 && response.status !== 201) throw new MyWorkScopeError();
  const payload: unknown = await response.json().catch(() => undefined);
  return decodeBulkWorkOutcome(payload, access, body.items);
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
  const body: Schemas["BulkAssignWorkOwner"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    items: [...items],
    ownerMemberId,
    ...(reason ? { reason } : {}),
  };
  return postBulkWork(myWorkBulkAssignOwnerPath, access, body, signal);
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
  const body: Schemas["BulkMoveWorkDueDate"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    items: [...items],
    dueOn,
    reason,
  };
  return postBulkWork(myWorkBulkDueDatePath, access, body, signal);
}

/** The records a group's rows stand for: a row of many reviews counts every review (its rows, from an API that does not say). */
export function groupRecords(group: WorkGroup): number {
  return group.records ?? group.total;
}

/** Records across every group, the count My work and Home both show. */
export function workRecordTotal(groups: WorkGroups): number {
  return workGroupKeys.reduce((sum, key) => sum + groupRecords(groups[key]), 0);
}

/** True when the row stands for every item of its kind in its group: the same task across many records. */
export function isGroupedRow(item: WorkItem): boolean {
  return item.count > 1;
}

/** The register filtered to exactly the records a grouped row counts. */
function groupedRowHref(group: WorkGroupKey, access: WorkspaceAccess): string {
  const state = groupPaths[group];
  return isReviewState(state) ? reviewFilterHref(access.memberId, state) : views.controls.href;
}

/** URL of the place where the work is done: the record, or for a grouped row the filtered register. */
export function workRowHref(item: WorkItem, group: WorkGroupKey, access: WorkspaceAccess): string {
  return isGroupedRow(item) ? groupedRowHref(group, access) : workItemHref(item, access);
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
    case "responsibilities_assigned":
      return workspaceHref("responsibilities");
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

/** The comments of the record a mention names in its `parentId`. */
function mentionHref(parentId: string | null): string {
  const id = parentId ?? "";
  const kind = id.slice(0, Math.max(0, id.indexOf(":")));
  const rest = id.slice(kind.length + 1);
  if (!rest) return views["my-work"].href;
  switch (kind) {
    case "control":
    case "policy":
    case "risk":
    case "vendor":
      return recordCommentsHref(kind, rest, null);
    case "evidence_request": {
      const [controlId, requestId] = rest.split(":");
      // The request's peek shows its comments, also to a member without the Controls page.
      return controlId && requestId
        ? workspaceHref("my-work", { peek: `evidence_request:${requestId}:${controlId}` })
        : views["my-work"].href;
    }
    default:
      return views["my-work"].href;
  }
}

/** How the API names the external finding a remediation task belongs to: `finding:<finding ID>`. */
export const FINDING_PARENT = "finding:";

/** How the API names an auditor's follow-up on an engagement record: `engagement:<follow-up ID>`. */
const ENGAGEMENT_FOLLOW_UP = "engagement:";

/**
 * The owner of an incident follow-up or of a risk's treatment action who does not manage the incident or the risk
 * completes it over My work: neither record offers them a way to do it.
 */
export function opensOwnAction(item: WorkItem, access: WorkspaceAccess): boolean {
  if (!item.parentId || item.owner?.id !== access.memberId) return false;
  if (item.kind === "incident_follow_up") return !meets(access, MANAGE_INCIDENTS_REQUIRES);
  return item.kind === "risk_treatment_item" && !reachesSection(access, "manageRisks");
}

/** The view a remediation task's record opens in: its check's, its DSR's, its control's (a control review names a revision), its vendor's or a finding's. */
export function taskRecordView(item: WorkItem): "evidence" | "controls" | "vendors" | "findings" | "data-subject-requests" {
  if (item.checkId) return "evidence";
  if (!item.parentId || item.parentId.startsWith(FINDING_PARENT)) return "findings";
  if (item.parentId.startsWith("dsr:")) return "data-subject-requests";
  return item.revision !== null ? "controls" : "vendors";
}

/** URL of the place where the item is done. */
export function workItemHref(item: WorkItem, access?: WorkspaceAccess): string {
  if (access && opensOwnAction(item, access)) return views["my-work"].href;
  // The owner of a fix who cannot open the record it belongs to does it over My work, narrowed to that task.
  if (access && item.kind === "remediation_task" && lacksViewCapability(access, taskRecordView(item))) {
    return workspaceHref("my-work", { q: item.title });
  }
  switch (item.kind) {
    case "control_review":
      return scopedControlHref(item.id, item.revision ?? 1);
    case "evidence_request":
      return item.parentId ? evidenceRequestHref(item.parentId, item.id) : views.controls.href;
    case "remediation_task":
      // A control review's item names its control, with the revision to open; a DSR item names
      // its request as `dsr:<id>`; an external finding's names it as `finding:<id>`; a vendor
      // finding's names its vendor.
      if (item.checkId) return evidenceHref(item.checkId);
      if (item.parentId?.startsWith("dsr:")) return dsrDetailHref(item.parentId.slice(4));
      if (item.parentId?.startsWith(FINDING_PARENT)) {
        return hrefForViewSearch(buildFindingsSearch(item.parentId.slice(FINDING_PARENT.length), "remediation"));
      }
      if (item.parentId && item.revision !== null) return scopedControlHref(item.parentId, item.revision);
      return item.parentId ? vendorHref(item.parentId, item.id) : views.findings.href;
    case "exception_decision":
      // The live check offers the decision; the exception's own revision is read-only history.
      return item.checkId ? evidenceHref(item.checkId) : views.evidence.href;
    case "expired_exception":
      // The live check opens the exception's renewal, which names its owner; the exception's own
      // revision is read-only history.
      return item.checkId ? renewalHref(item.checkId, item.id) : views.evidence.href;
    case "policy_acknowledgement": {
      const isOwn = !access || item.owner == null || item.owner.id === access.memberId;
      if (!isOwn || (access && isRoleRestricted(access, "assigned-policies"))) {
        return item.parentId
          ? policyRecordHref(item.parentId, { tab: "acknowledgements" })
          : views.policies.href;
      }
      return workspaceHref("assigned-policies", { assignment: item.id });
    }
    case "finding":
      return hrefForViewSearch(buildFindingsSearch(
        item.id,
        item.primaryAction === "assign_remediation" ? "remediation" : undefined,
      ));
    case "engagement":
      return hrefForViewSearch(buildEngagementsSearch({ engagementId: item.id }));
    case "vendor_agreement_renewal":
      return item.parentId ? vendorHref(item.parentId, null, "agreements") : workspaceHref("vendors");
    case "vendor_signal_change":
      return vendorHref(item.id, null, "signals");
    case "vendor_review":
    case "vendor_certificate":
      return vendorHref(item.id);
    case "failed_check":
    case "insufficient_evidence":
      return item.checkId ? evidenceHref(item.checkId) : views.evidence.href;
    case "policy_approval":
      return workspaceHref("policies", { policy: item.id });
    case "control_owner":
      return scopedControlHref(item.id, item.revision ?? 1);
    // The item is the risk that has no owner who may own it; its record shows the owner whichever tab is open.
    case "risk_owner":
      return riskRecordHref(item.id);
    // A periodic review is recorded from the risk's own page.
    case "risk_review":
      return riskRecordHref(item.id);
    // A review opens its risk, where the risk's owner can also be named when it has none.
    case "risk_acceptance_review":
    case "risk_acceptance_decision":
    case "risk_owner_acceptance":
      return riskRecordHref(item.id, "acceptance");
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
      // A follow-up on an engagement record names its engagement and opens its thread there.
      if (item.parentId && item.id.startsWith(ENGAGEMENT_FOLLOW_UP)) {
        return engagementHref({ engagementId: item.parentId, followUpId: item.id.slice(ENGAGEMENT_FOLLOW_UP.length) });
      }
      return item.checkId ? workspaceHref("evidence", { check: item.checkId, followUp: item.id }) : views.evidence.href;
    case "setup_evidence":
      return item.parentId ? controlRecordHref(item.parentId, { tab: "evidence" }) : views.controls.href;
    case "setup_policy":
      return views.policies.href;
    case "setup_step":
      return setupStepHref(item);
    case "processing_activity":
      return processingActivityHref(item.id);
    case "data_subject_request":
      return dsrDetailHref(item.id);
    case "vulnerability":
      return vulnerabilityFullRecordHref(item.id);
    case "change_record":
      return changeRecordHref(item.id);
    case "security_incident":
      // Without a deadline it is listed because its owner cannot open it, not for its breach clock.
      return incidentDetailHref(item.id, { tab: item.dueOn ? "breach" : "details" });
    // The next report of a law names its incident and opens the reports.
    case "incident_report":
      return item.parentId ? incidentDetailHref(item.parentId, { tab: "reporting" }) : views.incidents.href;
    case "incident_follow_up":
      return item.parentId
        ? incidentDetailHref(item.parentId, { tab: "details" })
        : views.incidents.href;
    // The policy owner's follow-up of an open round opens the policy's acknowledgements, where the
    // round's reminders and its renewal are sent.
    case "policy_acknowledgements_overdue":
      return policyRecordHref(item.id, { tab: "acknowledgements", status: "overdue" });
    case "policy_acknowledgement_renewal":
      return policyRecordHref(item.id, { tab: "acknowledgements" });
    // A training is done over My work: its peek opens the material and records the member's completion.
    case "training":
      return workspaceHref("my-work", { peek: workItemKey(item) });
    // A mention names its record as `<kind>:<id>`, or `evidence_request:<control ID>:<request ID>`, and opens its comments.
    case "mention":
      return mentionHref(item.parentId);
    // A free-form task is done over My work: its peek completes it.
    case "ad_hoc_task":
      return workspaceHref("my-work", { peek: workItemKey(item) });
    // A leaver with overdue access removals opens their offboarding record on the Leavers tab.
    case "offboarding_overdue":
      return peopleHref({ tab: "leavers", peek: item.id });
    // Open onboarding steps open the new hire's checklist on the New hires tab.
    case "new_hire_step":
      return peopleHref({ tab: "new-hires", peek: item.id });
    // A leaver who can still sign in opens as a member, where the membership is closed.
    case "leaver_membership":
      return workspaceHref("members", { peek: formatMemberPeekParam(item.id) });
    case "access_review":
      return accessReviewsHref({ reviewId: item.id });
    case "evidence_review":
      return item.parentId ? evidenceRequestHref(item.parentId, item.id) : views.controls.href;
    case "change_approval":
      return changeRecordHref(item.id);
    case "vulnerability_decision":
      return item.parentId ? vulnerabilityFullRecordHref(item.parentId, { tab: "closure" }) : views.vulnerabilities.href;
    // The treatment plan is on the risk's first tab.
    case "risk_treatment_item":
      return item.parentId ? riskRecordHref(item.parentId) : views["risk-register"].href;
    case "ai_system_review":
      return workspaceHref("governance", { tab: "ai-systems", record: item.id });
    case "obligation_review":
      return workspaceHref("governance", { record: item.id });
    case "process_review":
      return workspaceHref("governance", { tab: "business-impact", record: item.id });
    // The item's ID starts with its register; the parent is the assessment, or the activity of a screening.
    case "privacy_approval": {
      if (!item.parentId) return views["processing-activities"].href;
      if (item.id.startsWith("screening:")) return processingActivityHref(item.parentId, { tab: "dpia" });
      return workspaceHref(item.id.startsWith("transfer:") ? "transfer-assessments" : "dpias", { record: item.parentId });
    }
    case "dpia_review":
      return workspaceHref("dpias", { record: item.id });
    case "transfer_assessment_review":
      return workspaceHref("transfer-assessments", { record: item.id });
    case "management_review_action":
      return item.parentId ? managementReviewHref(item.parentId, "decisions") : governanceHref({ section: "reviews" });
    case "document_signature":
      return workspaceHref("assigned-policies");
    case "policy_publication":
    case "policy_changes":
    case "policy_review":
      return workspaceHref("policies", { policy: item.id });
    // Requests without an owner are one row for their engagement, which opens the list they are shared out from.
    case "audit_request":
      return item.parentId
        ? engagementHref({
          engagementId: item.parentId,
          section: "requests",
          requestId: item.primaryAction === "assign_owner" ? undefined : item.id,
        })
        : views.engagements.href;
  }
}
