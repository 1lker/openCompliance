import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { buildEngagementsSearch, isRecord, isTimestamp } from "../audit-engagements/helpers";
import { buildFindingsSearch } from "../external-findings/helpers";
import type { components } from "../generated/schema";
import { exceptionHref } from "../needs-attention/transport";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { evidenceHref } from "../overview-workflow/workflowState";
import { hrefForViewSearch } from "../routes/paths";
import { scopedControlHref } from "../scoped-control-evidence/transport";
import { vendorHref } from "../vendors/route";
import { views } from "../workspace-nav";

type Schemas = components["schemas"];
export type MyWork = Schemas["MyWork"];
export type WorkItem = Schemas["WorkItem"];
export type WorkKind = Schemas["WorkKind"];
export type WorkAction = Schemas["WorkAction"];
export type WorkGroup = Schemas["WorkGroup"];
export type WorkGroups = Schemas["WorkGroups"];
export type WorkGroupKey = keyof WorkGroups;
export type MyWorkPage = Schemas["MyWorkPage"];

const myWorkPath = "/api/my-work";
const workActions: readonly WorkAction[] = [
  "review_control",
  "upload_evidence",
  "open_check",
  "decide_exception",
  "acknowledge_policy",
  "record_report",
  "review_audit",
  "record_vendor_review",
];
const datePattern = /^\d{4}-\d{2}-\d{2}$/;
const datedGroups: readonly WorkGroupKey[] = ["overdue", "dueSoon", "upcoming"];

export const workGroupKeys: readonly WorkGroupKey[] = ["overdue", "dueSoon", "upcoming", "waiting", "noDate"];
/** The path segment that names each group when the next page is requested. */
const groupPaths: Record<WorkGroupKey, Schemas["WorkState"]> = {
  overdue: "overdue",
  dueSoon: "due_soon",
  upcoming: "upcoming",
  waiting: "waiting",
  noDate: "no_date",
};
const workKinds: readonly WorkKind[] = [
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
];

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

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isNullable<T>(value: unknown, test: (item: unknown) => item is T): value is T | null {
  return value === null || test(value);
}

function decodeItem(value: unknown, group: WorkGroupKey): WorkItem {
  if (!isRecord(value)) throw new MyWorkScopeError();
  const { kind, primaryAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, waitingSince } = value;
  const isDate = (item: unknown): item is string => typeof item === "string" && datePattern.test(item);
  const isRevision = (item: unknown): item is number => isCount(item) && item > 0;
  if (!workKinds.includes(kind as WorkKind) || !workActions.includes(primaryAction as WorkAction)
    || !isText(id) || !isNullable(parentId, isText) || !isNullable(revision, isRevision) || !isNullable(checkId, isText)
    || !isNullable(evidenceRevisionDigest, isText) || !isText(title) || !isNullable(detail, isText)
    || !isNullable(dueOn, isDate) || !isNullable(waitingSince, isDate)
    || (dueOn !== null) !== datedGroups.includes(group) || (waitingSince !== null) !== (group === "waiting")) {
    throw new MyWorkScopeError();
  }
  return {
    kind: kind as WorkKind, primaryAction: primaryAction as WorkAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, waitingSince,
  };
}

/** The first page of a group lists everything or says there is more; a later page may hold fewer than the total. */
function decodeGroup(value: unknown, group: WorkGroupKey, firstPage: boolean): WorkGroup {
  if (!isRecord(value) || !isCount(value.total) || !Array.isArray(value.items) || !isNullable(value.nextCursor, isText)) {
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
  if (received.workspaceId !== access.workspaceId || received.memberId !== access.memberId || received.role !== access.role) {
    throw new MyWorkScopeError();
  }
  return received;
}

export function decodeMyWork(payload: unknown, access: WorkspaceAccess): MyWork {
  if (!isRecord(payload) || !isRecord(payload.groups) || !isTimestamp(payload.asOf)) throw new MyWorkScopeError();
  const received = decodeMemberAccess(payload, access);
  const days = payload.dueSoonDays;
  if (days !== null && (!isCount(days) || days === 0)) throw new MyWorkScopeError();
  const groups = payload.groups;
  const decoded = Object.fromEntries(workGroupKeys.map((key) => [key, decodeGroup(groups[key], key, true)]));
  return { access: received, asOf: payload.asOf, dueSoonDays: days, groups: decoded as WorkGroups };
}

function decodeMyWorkPage(payload: unknown, access: WorkspaceAccess, group: WorkGroupKey): MyWorkPage {
  if (!isRecord(payload) || !isTimestamp(payload.asOf)) throw new MyWorkScopeError();
  return {
    access: decodeMemberAccess(payload, access),
    asOf: payload.asOf,
    group: decodeGroup(payload.group, group, false),
  };
}

/** Fetches the signed-in member's queue and checks that it belongs to them. */
export async function loadMyWork(access: WorkspaceAccess, signal: AbortSignal): Promise<MyWork> {
  const response = await fetch(myWorkPath, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status);
  return decodeMyWork(payload, access);
}

/** Fetches the page of one group that follows `cursor` and checks that it belongs to the signed-in member. */
export async function loadMyWorkPage(
  access: WorkspaceAccess,
  group: WorkGroupKey,
  cursor: string,
  signal: AbortSignal,
): Promise<MyWorkPage> {
  const query = new URLSearchParams({ cursor });
  const response = await fetch(`${myWorkPath}/${groupPaths[group]}?${query}`, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status);
  return decodeMyWorkPage(payload, access, group);
}

/** One row of the queue: record IDs are unique within a kind. */
export function workItemKey(item: WorkItem): string {
  return `${item.kind}:${item.id}`;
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

/** URL of the place where the item is done. */
export function workItemHref(item: WorkItem): string {
  switch (item.kind) {
    case "control_review":
      return scopedControlHref(item.id, item.revision ?? 1);
    case "evidence_request":
      return item.parentId ? evidenceRequestHref(item.parentId, item.id) : views.controls.href;
    case "remediation_task":
      // A vendor finding's item names its vendor as parent.
      return item.checkId ? evidenceHref(item.checkId) : item.parentId ? vendorHref(item.parentId, item.id) : views.evidence.href;
    case "exception_decision":
    case "expired_exception":
      return item.checkId && item.evidenceRevisionDigest
        ? exceptionHref(item.checkId, item.evidenceRevisionDigest, item.id)
        : views.evidence.href;
    case "policy_acknowledgement":
      return views["assigned-policies"].href;
    case "finding":
      return hrefForViewSearch(buildFindingsSearch(item.id));
    case "engagement":
      return hrefForViewSearch(buildEngagementsSearch({ engagementId: item.id }));
    case "vendor_review":
    case "vendor_certificate":
      return vendorHref(item.id);
  }
}
