import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { buildEngagementsSearch, isRecord, isTimestamp } from "../audit-engagements/helpers";
import { buildFindingsSearch } from "../external-findings/helpers";
import type { components } from "../generated/schema";
import { exceptionHref } from "../needs-attention/transport";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { evidenceHref } from "../overview-workflow/workflowState";
import { scopedControlHref } from "../scoped-control-evidence/transport";
import { views } from "../workspace-nav";

type Schemas = components["schemas"];
export type MyWork = Schemas["MyWork"];
export type WorkItem = Schemas["WorkItem"];
export type WorkKind = Schemas["WorkKind"];
export type WorkAction = Schemas["WorkAction"];
export type WorkGroup = Schemas["WorkGroup"];
export type WorkGroups = Schemas["WorkGroups"];
export type WorkGroupKey = keyof WorkGroups;

const myWorkPath = "/api/my-work";
/** The most items the server returns in one group. */
export const groupItemLimit = 30;
const workActions: readonly WorkAction[] = [
  "review_control",
  "upload_evidence",
  "open_check",
  "decide_exception",
  "acknowledge_policy",
  "record_report",
  "review_audit",
];
const datePattern = /^\d{4}-\d{2}-\d{2}$/;

export const workGroupKeys: readonly WorkGroupKey[] = ["overdue", "dueSoon", "upcoming", "noDate"];
const workKinds: readonly WorkKind[] = [
  "control_review",
  "evidence_request",
  "remediation_task",
  "exception_decision",
  "policy_acknowledgement",
  "finding",
  "engagement",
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
  const { kind, primaryAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, daysLate } = value;
  const isDate = (item: unknown): item is string => typeof item === "string" && datePattern.test(item);
  const isRevision = (item: unknown): item is number => isCount(item) && item > 0;
  if (!workKinds.includes(kind as WorkKind) || !workActions.includes(primaryAction as WorkAction)
    || !isText(id) || !isNullable(parentId, isText) || !isNullable(revision, isRevision) || !isNullable(checkId, isText)
    || !isNullable(evidenceRevisionDigest, isText) || !isText(title) || !isNullable(detail, isText)
    || !isNullable(dueOn, isDate) || !isNullable(daysLate, isRevision)
    || (dueOn === null) !== (group === "noDate") || (daysLate !== null) !== (group === "overdue")) {
    throw new MyWorkScopeError();
  }
  return {
    kind: kind as WorkKind, primaryAction: primaryAction as WorkAction, id, parentId, revision, checkId, evidenceRevisionDigest, title, detail, dueOn, daysLate,
  };
}

function decodeGroup(value: unknown, group: WorkGroupKey): WorkGroup {
  if (!isRecord(value) || !isCount(value.total) || typeof value.partial !== "boolean" || !Array.isArray(value.items)
    || value.items.length > groupItemLimit) {
    throw new MyWorkScopeError();
  }
  const items = value.items.map((item) => decodeItem(item, group));
  if (value.partial !== value.total > items.length || (!value.partial && items.length !== value.total)) {
    throw new MyWorkScopeError();
  }
  return { total: value.total, partial: value.partial, items };
}

export function decodeMyWork(payload: unknown, access: WorkspaceAccess): MyWork {
  if (!isRecord(payload) || !isRecord(payload.groups) || !isTimestamp(payload.asOf)) throw new MyWorkScopeError();
  const received = decodeWorkspaceAccess(payload.access);
  const days = payload.dueSoonDays;
  if (received.workspaceId !== access.workspaceId || received.memberId !== access.memberId
    || received.role !== access.role
    || (days !== null && (!isCount(days) || days === 0))) {
    throw new MyWorkScopeError();
  }
  const groups = payload.groups;
  const decoded = Object.fromEntries(workGroupKeys.map((key) => [key, decodeGroup(groups[key], key)]));
  return { access: received, asOf: payload.asOf, dueSoonDays: days, groups: decoded as WorkGroups };
}

/** Fetches the signed-in member's queue and checks that it belongs to them. */
export async function loadMyWork(access: WorkspaceAccess, signal: AbortSignal): Promise<MyWork> {
  const response = await fetch(myWorkPath, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status);
  return decodeMyWork(payload, access);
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
      return item.checkId ? evidenceHref(item.checkId) : views.evidence.href;
    case "exception_decision":
      return item.checkId && item.evidenceRevisionDigest
        ? exceptionHref(item.checkId, item.evidenceRevisionDigest, item.id)
        : views.evidence.href;
    case "policy_acknowledgement":
      return views["assigned-policies"].href;
    case "finding":
      return `/${buildFindingsSearch(item.id)}`;
    case "engagement":
      return `/${buildEngagementsSearch({ engagementId: item.id })}`;
  }
}
