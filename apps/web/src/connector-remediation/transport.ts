import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../remediation/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError, readApiError } from "../shared/apiError";
import { isHandoverNote, isOptionalString, isRecord } from "../shared/decoders";
import { REMEDIATION_LOOKUP_TIMEOUT_MS, REQUEST_TIMEOUT_MS } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";

/** Query keys of the remediation tasks each connector check's screen lists, scoped to the signed-in session. */
export const connectorRemediationKeys = {
  all: (access: WorkspaceAccess) => ["connector-remediation", ...sessionScopeKey(access)] as const,
  check: (access: WorkspaceAccess, checkId: string) => [...connectorRemediationKeys.all(access), checkId] as const,
};

export type RemediationSourceKind =
  | "github_scheduled_check"
  | "connector_check"
  | "prowler_finding"
  | "external_finding"
  | "review_disposition"
  | "vendor_finding"
  | "control_review"
  | "nonconformity"
  | "data_subject_request";

export type Severity = "critical" | "high" | "medium" | "low";

export const severities: readonly Severity[] = ["critical", "high", "medium", "low"];

export type FixDocument = { id: string; version: number; title?: string; uploadedThrough?: string };

export type RemediationHistoryEntry = {
  /** "fixed": the assignee recorded the fix document; "returned": program management sent it back; "verified": the task closed; "closed_without_proof": program management closed a disconnected connector's task with a note. */
  kind: "assigned" | "fixed" | "returned" | "verified" | "closed_without_proof";
  actor: PersonRecord | null;
  owner: PersonRecord | null;
  recordedAt: string;
  /** On the opening assignment: what the operator saw and chose. */
  severity?: Severity;
  defaultDueOn?: string;
  dueOn?: string;
  dueReason?: string;
  /** On a recorded, returned, or verified fix: the evidence document named on that step. */
  fixDocument?: FixDocument | null;
  /** On a returned fix or a closure by decision: the reason or note recorded with it. */
  note?: string;
  /** On an assignment a member handover wrote: who held the task before, and the reason given. */
  handover?: { reason: string; from: PersonRecord };
};

/** The vendor review finding a task was opened from. */
export type VendorSource = {
  vendorId: string;
  vendorName: string;
  reviewId: string;
  reviewedOn: string;
  findingId: string;
  findingTitle: string;
};

/** The default due date of each severity for one source, from the day it was discovered. */
export type DueDateDefaults = {
  discoveredOn: string;
  today: string;
  defaults: { severity: Severity; dueOn: string }[];
};

/** One remediation task of a subject (for a connector check: provider, rule and target), never of one run. */
export type RemediationTask = {
  id: string;
  sourceKind: RemediationSourceKind;
  sourceId: string;
  checkId: string | null;
  title: string;
  targetName: string | null;
  provider: string | null;
  ruleId?: string | null;
  connectorDisconnected?: boolean;
  connectorDisconnectedAt?: string | null;
  closedConnectorDisconnectedAt?: string | null;
  /** When the open task's test began to pass with resources left out of it, which proves no fix. */
  resourcesLeftOutAt?: string | null;
  failedAt: string;
  owner: PersonRecord | null;
  unowned: boolean;
  severity: Severity | null;
  defaultDueOn: string | null;
  dueOn: string | null;
  dueReason: string | null;
  overdue: boolean;
  /** "fixed": the fix document is recorded and waits for program management to verify it; the task still counts as open. */
  status: "open" | "fixed" | "verified" | "closed_without_proof";
  closedBy: "run" | "evidence" | "decision" | "effectiveness_review" | "without_proof" | null;
  proofRunId?: string | null;
  proofCheckId: string | null;
  proofCheckedAt: string | null;
  fixDocument: FixDocument | null;
  fixedAt: string | null;
  fixedBy: PersonRecord | null;
  /** The member who recorded the fix also verified it, as only a workspace with no other program management allows. */
  selfVerified: boolean;
  /** Opened for the failing test's owner by the job that follows failing tests, not by a person. */
  openedAutomatically?: boolean;
  /** The member who recorded the fix may verify it: no other member holds program management. */
  fixerMayVerify: boolean;
  closureNote: string | null;
  vendor: VendorSource | null;
  verifiedAt: string | null;
  verifiedBy: PersonRecord | null;
  history: RemediationHistoryEntry[];
};

const tasksPath = "/api/remediations";
const closedBy = ["run", "evidence", "decision", "effectiveness_review", "without_proof"] as const;
const dueDatesPath = "/api/remediations/due-dates";
const isoDay = /^\d{4}-\d{2}-\d{2}$/;

function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && (severities as readonly string[]).includes(value);
}

async function json(response: Response): Promise<unknown> {
  if (!response.ok) throw await readApiError(response);
  return response.json();
}

function isPerson(value: unknown): value is PersonRecord {
  return isRecord(value) && typeof value.id === "string" && typeof value.displayName === "string"
    && typeof value.active === "boolean";
}

function isOptionalPerson(value: unknown): value is PersonRecord | null | undefined {
  return value == null || isPerson(value);
}

function decodeFixDocument(value: unknown): FixDocument | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || typeof value.id !== "string"
    || typeof value.version !== "number" || (value.title !== undefined && typeof value.title !== "string")) {
    throw new ApiError(500);
  }
  const { uploadedThrough } = value;
  if (uploadedThrough !== undefined && (typeof uploadedThrough !== "string" || uploadedThrough.trim() === "")) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    version: value.version,
    title: value.title,
    ...(uploadedThrough !== undefined ? { uploadedThrough } : {}),
  };
}

function decodeHandover(value: unknown): RemediationHistoryEntry["handover"] {
  if (value === undefined || value === null) return undefined;
  if (!isRecord(value) || !isHandoverNote(value) || !isPerson(value.from)) throw new ApiError(500);
  return { reason: value.reason, from: value.from };
}

function decodeHistoryEntry(value: unknown): RemediationHistoryEntry {
  if (!isRecord(value)
    || (value.kind !== "assigned" && value.kind !== "fixed" && value.kind !== "returned"
      && value.kind !== "verified" && value.kind !== "closed_without_proof")
    || !isOptionalPerson(value.actor) || !isOptionalPerson(value.owner) || typeof value.recordedAt !== "string"
    || (value.severity !== undefined && !isSeverity(value.severity))
    || !isOptionalString(value.note)) {
    throw new ApiError(500);
  }
  const handover = decodeHandover(value.handover);
  return {
    kind: value.kind,
    actor: value.actor ?? null,
    owner: value.owner ?? null,
    recordedAt: value.recordedAt,
    ...(value.severity !== undefined ? { severity: value.severity } : {}),
    ...(typeof value.defaultDueOn === "string" ? { defaultDueOn: value.defaultDueOn } : {}),
    ...(typeof value.dueOn === "string" ? { dueOn: value.dueOn } : {}),
    ...(typeof value.dueReason === "string" ? { dueReason: value.dueReason } : {}),
    ...(value.fixDocument !== undefined ? { fixDocument: decodeFixDocument(value.fixDocument) } : {}),
    ...(typeof value.note === "string" ? { note: value.note } : {}),
    ...(handover ? { handover } : {}),
  };
}

function isVendorSource(value: unknown): value is VendorSource {
  return isRecord(value) && typeof value.vendorId === "string" && typeof value.vendorName === "string"
    && typeof value.reviewId === "string" && typeof value.reviewedOn === "string"
    && typeof value.findingId === "string" && typeof value.findingTitle === "string";
}

function decodeTask(value: unknown): RemediationTask {
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.sourceKind !== "string"
    || typeof value.sourceId !== "string"
    || (value.status !== "open" && value.status !== "fixed" && value.status !== "verified"
      && value.status !== "closed_without_proof")
    || typeof value.unowned !== "boolean" || typeof value.failedAt !== "string" || !isOptionalPerson(value.owner)
    || !isOptionalPerson(value.verifiedBy) || !isOptionalPerson(value.fixedBy) || (value.history != null && !Array.isArray(value.history))) {
    throw new ApiError(500);
  }
  const { connectorDisconnected, connectorDisconnectedAt, closedConnectorDisconnectedAt, resourcesLeftOutAt } = value;
  if ((connectorDisconnected !== undefined && typeof connectorDisconnected !== "boolean")
    || !isOptionalString(connectorDisconnectedAt)
    || !isOptionalString(closedConnectorDisconnectedAt)
    || !isOptionalString(resourcesLeftOutAt)) {
    throw new ApiError(500);
  }
  const history = ((value.history ?? []) as unknown[]).map(decodeHistoryEntry);
  const text = (field: unknown) => (typeof field === "string" ? field : null);
  const fixDocument = decodeFixDocument(value.fixDocument);
  return {
    id: value.id,
    sourceKind: value.sourceKind as RemediationSourceKind,
    sourceId: value.sourceId,
    checkId: text(value.checkId),
    title: text(value.title) ?? "",
    targetName: text(value.targetName),
    provider: text(value.provider),
    ...(text(value.ruleId) !== null ? { ruleId: text(value.ruleId) } : {}),
    ...(connectorDisconnected !== undefined ? { connectorDisconnected } : {}),
    ...(connectorDisconnectedAt !== undefined ? { connectorDisconnectedAt } : {}),
    ...(closedConnectorDisconnectedAt !== undefined ? { closedConnectorDisconnectedAt } : {}),
    ...(resourcesLeftOutAt !== undefined ? { resourcesLeftOutAt } : {}),
    failedAt: value.failedAt,
    owner: value.owner ?? null,
    unowned: value.unowned,
    severity: isSeverity(value.severity) ? value.severity : null,
    defaultDueOn: text(value.defaultDueOn),
    dueOn: text(value.dueOn),
    dueReason: text(value.dueReason),
    overdue: value.overdue === true,
    status: value.status,
    closedBy: closedBy.find((item) => item === value.closedBy) ?? null,
    ...(text(value.proofRunId) !== null ? { proofRunId: text(value.proofRunId) } : {}),
    proofCheckId: text(value.proofCheckId),
    proofCheckedAt: text(value.proofCheckedAt),
    fixDocument,
    fixedAt: text(value.fixedAt),
    fixedBy: value.fixedBy ?? null,
    selfVerified: value.selfVerified === true,
    openedAutomatically: value.openedAutomatically === true,
    fixerMayVerify: value.fixerMayVerify === true,
    closureNote: text(value.closureNote),
    vendor: isVendorSource(value.vendor) ? value.vendor : null,
    verifiedAt: text(value.verifiedAt),
    verifiedBy: value.verifiedBy ?? null,
    history,
  };
}

/** A check's tasks, and whether the check can take a new one now; undefined for a member who opens none. */
export type CheckTasks = { tasks: RemediationTask[]; takesTask: boolean | undefined };

/**
 * The tasks of a check's subject: the open task first, then closed ones, newest first. A later
 * failing run of the same rule and target shows the same task as the run it was assigned on.
 */
export async function loadCheckTasks(checkId: string, signal?: AbortSignal): Promise<CheckTasks> {
  return withRequestTimeout(signal, REMEDIATION_LOOKUP_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}?${new URLSearchParams({ checkId })}`, {
      signal: fetchSignal, cache: "no-store",
    }));
    if (!isRecord(body) || !Array.isArray(body.tasks)) throw new ApiError(500);
    return { tasks: body.tasks.map(decodeTask), takesTask: typeof body.takesTask === "boolean" ? body.takesTask : undefined };
  });
}

/** Loads a check's tasks while confirming the response matches the active workspace and member scope. */
export async function loadCheckTasksInScope(
  checkId: string,
  workspaceId: string,
  memberId: string,
  signal?: AbortSignal,
): Promise<{ status: "ok"; tasks: RemediationTask[] } | { status: "scope_mismatch" }> {
  return withRequestTimeout(signal, REMEDIATION_LOOKUP_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}?${new URLSearchParams({ checkId })}`, {
      signal: fetchSignal, cache: "no-store",
    }));
    if (!isRecord(body) || !Array.isArray(body.tasks)) throw new ApiError(500);
    if (body.workspaceId !== workspaceId || body.memberId !== memberId) {
      return { status: "scope_mismatch" };
    }
    return { status: "ok", tasks: body.tasks.map(decodeTask) };
  });
}

/** The tasks a source opened, the open one first: a vendor finding or a control review opens at most one. */
export async function loadSourceTasks(
  sourceKind: RemediationSourceKind, sourceId: string, signal?: AbortSignal,
): Promise<RemediationTask[]> {
  return withRequestTimeout(signal, REMEDIATION_LOOKUP_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}?${new URLSearchParams({ sourceKind, sourceId })}`, {
      signal: fetchSignal, cache: "no-store",
    }));
    if (!isRecord(body) || !Array.isArray(body.tasks)) throw new ApiError(500);
    return body.tasks.map(decodeTask);
  });
}

/** The default due date of each severity for a source that can take a task now. */
export async function loadDueDates(
  sourceKind: RemediationSourceKind, sourceId: string, signal?: AbortSignal,
): Promise<DueDateDefaults> {
  return withRequestTimeout(signal, REMEDIATION_LOOKUP_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${dueDatesPath}?${new URLSearchParams({ sourceKind, sourceId })}`, {
      signal: fetchSignal, cache: "no-store",
    }));
    if (!isRecord(body) || typeof body.discoveredOn !== "string" || typeof body.today !== "string"
      || !isoDay.test(body.today) || !Array.isArray(body.defaults)
      || !body.defaults.every((item) => isRecord(item) && isSeverity(item.severity)
        && typeof item.dueOn === "string" && isoDay.test(item.dueOn))) {
      throw new ApiError(500);
    }
    return body as DueDateDefaults;
  });
}

/**
 * Assigns or reassigns the open task of the check's subject. A new task takes the severity's
 * default due date unless another date is sent with a reason; reassigning sends the task's own
 * severity, and the server keeps severity and due date fixed.
 */
export function assignTask(
  access: WorkspaceAccess,
  input: {
    requestId: string; sourceKind: RemediationSourceKind; sourceId: string; ownerMemberId: string;
    /** Who owned the open task when it was read, empty for none; anyone else by now makes the server refuse. */
    expectedOwnerMemberId?: string; severity?: Severity; dueOn?: string; dueReason?: string;
  },
  signal?: AbortSignal,
): Promise<RemediationTask> {
  return withRequestTimeout(signal, REQUEST_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(tasksPath, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
      signal: fetchSignal,
    }));
    return decodeTask(body);
  });
}

/** Closes a task whose source closes by decision (a vendor finding or a control review), with the operator's note. */
export function closeTask(
  access: WorkspaceAccess, taskId: string, note: string, signal?: AbortSignal,
): Promise<RemediationTask> {
  return withRequestTimeout(signal, REQUEST_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}/${encodeURIComponent(taskId)}/close`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, note }),
      signal: fetchSignal,
    }));
    return decodeTask(body);
  });
}

/**
 * Verifies the fix shown on `task`, which closes it; a replay on a verified task answers with it. Refused when the fix
 * was replaced since `task` was read.
 */
export function verifyTaskFix(access: WorkspaceAccess, task: RemediationTask, signal?: AbortSignal): Promise<RemediationTask> {
  return withRequestTimeout(signal, REQUEST_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}/${encodeURIComponent(task.id)}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        expectedFixedAt: task.fixedAt,
      }),
      signal: fetchSignal,
    }));
    return decodeTask(body);
  });
}

/**
 * Sends the fix shown on `task` back to its assignee with a required reason; the task reopens and keeps the returned
 * fix in history. Refused when the fix was replaced since `task` was read.
 */
export function sendBackTaskFix(
  access: WorkspaceAccess, task: RemediationTask, reason: string, signal?: AbortSignal,
): Promise<RemediationTask> {
  return withRequestTimeout(signal, REQUEST_TIMEOUT_MS, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}/${encodeURIComponent(task.id)}/send-back`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        reason,
        expectedFixedAt: task.fixedAt,
      }),
      signal: fetchSignal,
    }));
    return decodeTask(body);
  });
}
