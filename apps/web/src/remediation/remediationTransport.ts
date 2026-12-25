import type { components } from "../generated/schema";
import { decodeSelfReported, type SelfReportedSource, type WorkspaceAccess } from "../api";
import type { DueDateDefaults, Severity, VendorSource } from "../connector-remediation/transport";
import { declaredContentType, sha256, type Classification } from "../evidence-documents/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { ApiError, readApiError } from "../shared/apiError";
import { isHandoverNote, isRecord } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";

export type { VendorSource };
export type DataSubjectRequestSource = components["schemas"]["DataSubjectRequestSource"];
export type ControlReviewSource = {
  controlId: string;
  controlRevision: number;
  reviewId: string;
};

export type FindingDetail = { scope: string; reportSummary: string | null; assessedOn: string | null };

export type TaskCheckResult = "passed" | "failed" | "insufficient_evidence" | "not_applicable";
export type TaskObservation = { label: string; detail: string; recordedAt: string };
export type FixDocumentRef = { id: string; version: number; title?: string; uploadedThrough?: string };
export type TaskHistoryKind = "assigned" | "fixed" | "returned" | "verified" | "closed_without_proof";

export type TaskHistoryEntry = {
  kind: TaskHistoryKind;
  actor: PersonRecord | null;
  owner: PersonRecord | null;
  recordedAt: string;
  severity?: Severity;
  defaultDueOn?: string;
  dueOn?: string;
  dueReason?: string;
  note: string | null;
  fixDocument: FixDocumentRef | null;
  /** On an assignment a member handover wrote: who held the task before, and the reason given. */
  handover?: TaskHandover;
};

export type TaskHandover = { reason: string; from: PersonRecord };

/**
 * A remediation task with its source, assignment, due date, recorded fix, verification, optional
 * check details, and full history including returned fixes and send-back reasons.
 */
export type RemediationTaskRecord = {
  id: string;
  sourceKind: string;
  sourceId: string;
  checkId: string | null;
  title: string;
  provider?: string | null;
  ruleId?: string | null;
  failedAt: string;
  owner: PersonRecord | null;
  unowned: boolean;
  severity: Severity | null;
  defaultDueOn: string | null;
  dueOn: string | null;
  dueReason: string | null;
  overdue: boolean;
  status: "open" | "fixed" | "verified" | "closed_without_proof";
  closedBy: "run" | "evidence" | "decision" | "not_relevant" | "effectiveness_review" | "without_proof" | null;
  proofCheckId?: string | null;
  proofCheckedAt?: string | null;
  closureNote?: string | null;
  connectorDisconnected?: boolean;
  connectorDisconnectedAt?: string | null;
  closedConnectorDisconnectedAt?: string | null;
  /** When the open task's test began to pass with resources left out of it, which proves no fix. */
  resourcesLeftOutAt?: string | null;
  fixDocument: FixDocumentRef | null;
  fixedAt: string | null;
  fixedBy: PersonRecord | null;
  selfVerified: boolean;
  /** Opened for the failing test's owner by the job that follows failing tests, not by a person. */
  openedAutomatically?: boolean;
  fixerMayVerify: boolean;
  verifiedAt: string | null;
  verifiedBy: PersonRecord | null;
  vendor?: VendorSource | null;
  dataSubjectRequest?: DataSubjectRequestSource | null;
  controlReview?: ControlReviewSource | null;
  /** What the external finding is about; sent only to the task's owner while the task is open. */
  findingDetail?: FindingDetail;
  checkDetail: {
    result: TaskCheckResult;
    description: string;
    observations: TaskObservation[];
    selfReported?: SelfReportedSource;
  } | null;
  history: TaskHistoryEntry[];
};

const TASKS_PATH = "/api/remediations";
const DUE_DATES_PATH = "/api/remediations/due-dates";
const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];
const HISTORY_KINDS: readonly TaskHistoryKind[] = ["assigned", "fixed", "returned", "verified", "closed_without_proof"];
const CLOSURES = ["run", "evidence", "decision", "not_relevant", "effectiveness_review", "without_proof"] as const;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

/**
 * True for a PR-scoped `github.change-approval` connector check task, which closes by a verified
 * fix document, a recorded decision with a note, or a later passing capture of the same PR.
 */
export function isRetrospectiveConnectorTask(
  task: Pick<RemediationTaskRecord, "sourceKind" | "ruleId">,
): boolean {
  return task.sourceKind === "connector_check" && task.ruleId === "github.change-approval";
}

/** The sources a recorded fix document closes; other automated sources close by a passing run, control reviews by decision. */
export function closesByFixDocument(task: Pick<RemediationTaskRecord, "sourceKind" | "ruleId">): boolean {
  return task.sourceKind === "review_disposition"
    || task.sourceKind === "external_finding"
    || task.sourceKind === "vendor_finding"
    || task.sourceKind === "data_subject_request"
    || isRetrospectiveConnectorTask(task);
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && (SEVERITIES as readonly string[]).includes(value);
}

function isHistoryKind(value: unknown): value is TaskHistoryKind {
  return typeof value === "string" && (HISTORY_KINDS as readonly string[]).includes(value);
}

function requireRecord(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ApiError(500);
  return value;
}

function requireText(value: unknown): string {
  if (typeof value !== "string") throw new ApiError(500);
  return value;
}

function optionalText(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return requireText(value);
}

function decodePerson(value: unknown): PersonRecord | null {
  if (value === null || value === undefined) return null;
  const person = requireRecord(value);
  if (typeof person.id !== "string" || typeof person.displayName !== "string") {
    throw new ApiError(500);
  }
  if (person.active !== undefined && typeof person.active !== "boolean") {
    throw new ApiError(500);
  }
  return {
    id: person.id,
    displayName: person.displayName,
    ...(person.active !== undefined ? { active: person.active } : {}),
  };
}

function decodeFixDocument(value: unknown): FixDocumentRef | null {
  if (value === null || value === undefined) return null;
  const document = requireRecord(value);
  if (typeof document.id !== "string" || typeof document.version !== "number" || (document.title !== undefined && typeof document.title !== "string")) {
    throw new ApiError(500);
  }
  const { uploadedThrough } = document;
  if (uploadedThrough !== undefined && (typeof uploadedThrough !== "string" || uploadedThrough.trim() === "")) {
    throw new ApiError(500);
  }
  return {
    id: document.id,
    version: document.version,
    title: document.title,
    ...(uploadedThrough !== undefined ? { uploadedThrough } : {}),
  };
}

function decodeProvider(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string" || value.trim() === "") {
    throw new ApiError(500);
  }
  return value;
}

function decodeVendorSource(value: unknown): VendorSource | null {
  if (value === null || value === undefined) return null;
  const vendor = requireRecord(value);
  const vendorId = requireText(vendor.vendorId);
  const vendorName = requireText(vendor.vendorName);
  const reviewId = requireText(vendor.reviewId);
  const reviewedOn = requireText(vendor.reviewedOn);
  const findingId = requireText(vendor.findingId);
  const findingTitle = requireText(vendor.findingTitle);
  if (!vendorId.trim() || !vendorName.trim() || !reviewId.trim() || !ISO_DAY.test(reviewedOn) || !findingId.trim() || !findingTitle.trim()) {
    throw new ApiError(500);
  }
  return { vendorId, vendorName, reviewId, reviewedOn, findingId, findingTitle };
}

function decodeDataSubjectRequestSource(value: unknown): DataSubjectRequestSource | null {
  if (value === null || value === undefined) return null;
  const dsr = requireRecord(value);
  const dsrId = requireText(dsr.dsrId);
  const requesterRef = requireText(dsr.requesterRef);
  const scopeEntryId = requireText(dsr.scopeEntryId);
  const systemName = requireText(dsr.systemName);
  const systemKind = requireText(dsr.systemKind);
  if (
    !dsrId.trim()
    || !requesterRef.trim()
    || !scopeEntryId.trim()
    || !systemName.trim()
    || !systemKind.trim()
    || !Array.isArray(dsr.requestTypes)
    || !dsr.requestTypes.every((item): item is string => typeof item === "string" && item.trim() !== "")
  ) {
    throw new ApiError(500);
  }
  return {
    dsrId,
    requesterRef,
    requestTypes: dsr.requestTypes,
    scopeEntryId,
    systemName,
    systemKind,
  };
}

function decodeCheck(value: unknown): RemediationTaskRecord["checkDetail"] {
  if (value === null || value === undefined) return null;
  const check = requireRecord(value);
  const result = check.result;
  if (
    result !== "passed"
    && result !== "failed"
    && result !== "insufficient_evidence"
    && result !== "not_applicable"
  ) {
    throw new ApiError(500);
  }
  if (!Array.isArray(check.observations)) throw new ApiError(500);
  let selfReported: SelfReportedSource | undefined;
  if (check.selfReported !== undefined && check.selfReported !== null) {
    try {
      selfReported = decodeSelfReported(check.selfReported);
    } catch {
      throw new ApiError(500);
    }
  }
  return {
    result,
    description: requireText(check.description),
    observations: check.observations.map((item) => {
      const observation = requireRecord(item);
      return {
        label: requireText(observation.label),
        detail: requireText(observation.detail),
        recordedAt: requireText(observation.recordedAt),
      };
    }),
    ...(selfReported !== undefined ? { selfReported } : {}),
  };
}

function decodeFindingDetail(value: unknown): FindingDetail {
  const finding = requireRecord(value);
  return {
    scope: requireText(finding.scope),
    reportSummary: optionalText(finding.reportSummary),
    assessedOn: optionalText(finding.assessedOn),
  };
}

function decodeHandover(value: unknown): TaskHandover | undefined {
  if (value === undefined || value === null) return undefined;
  const handover = requireRecord(value);
  const from = decodePerson(handover.from);
  if (!isHandoverNote(handover) || from === null) throw new ApiError(500);
  return { reason: handover.reason, from };
}

function decodeHistoryEntry(value: unknown): TaskHistoryEntry {
  const entry = requireRecord(value);
  if (!isHistoryKind(entry.kind) || typeof entry.recordedAt !== "string") {
    throw new ApiError(500);
  }
  if (entry.severity !== undefined && !isSeverity(entry.severity)) {
    throw new ApiError(500);
  }
  if (entry.note !== undefined && entry.note !== null && typeof entry.note !== "string") {
    throw new ApiError(500);
  }
  const handover = decodeHandover(entry.handover);
  return {
    kind: entry.kind,
    actor: decodePerson(entry.actor),
    owner: decodePerson(entry.owner),
    recordedAt: entry.recordedAt,
    ...(entry.severity !== undefined ? { severity: entry.severity } : {}),
    ...(typeof entry.defaultDueOn === "string" ? { defaultDueOn: entry.defaultDueOn } : {}),
    ...(typeof entry.dueOn === "string" ? { dueOn: entry.dueOn } : {}),
    ...(typeof entry.dueReason === "string" ? { dueReason: entry.dueReason } : {}),
    note: optionalText(entry.note),
    fixDocument: decodeFixDocument(entry.fixDocument),
    ...(handover ? { handover } : {}),
  };
}

function decodeHistory(value: unknown): TaskHistoryEntry[] {
  if (value === null || value === undefined) return [];
  if (!Array.isArray(value)) throw new ApiError(500);
  return value.map(decodeHistoryEntry);
}

export function decodeRemediationTask(value: unknown, expectedId?: string): RemediationTaskRecord {
  const task = requireRecord(value);
  const { connectorDisconnected } = task;
  if (
    typeof task.id !== "string"
    || (expectedId !== undefined && task.id !== expectedId)
    || (task.status !== "open" && task.status !== "fixed" && task.status !== "verified"
      && task.status !== "closed_without_proof")
    || (connectorDisconnected !== undefined && typeof connectorDisconnected !== "boolean")
  ) {
    throw new ApiError(500);
  }
  const ruleId = task.ruleId !== undefined ? optionalText(task.ruleId) : undefined;
  const proofCheckId = task.proofCheckId !== undefined ? optionalText(task.proofCheckId) : undefined;
  const proofCheckedAt = task.proofCheckedAt !== undefined ? optionalText(task.proofCheckedAt) : undefined;
  const closureNote = task.closureNote !== undefined ? optionalText(task.closureNote) : undefined;
  const connectorDisconnectedAt = task.connectorDisconnectedAt !== undefined
    ? optionalText(task.connectorDisconnectedAt)
    : undefined;
  const closedConnectorDisconnectedAt = task.closedConnectorDisconnectedAt !== undefined
    ? optionalText(task.closedConnectorDisconnectedAt)
    : undefined;
  return {
    id: task.id,
    sourceKind: requireText(task.sourceKind),
    sourceId: optionalText(task.sourceId) ?? "",
    checkId: optionalText(task.checkId),
    title: requireText(task.title),
    provider: decodeProvider(task.provider),
    ...(ruleId !== undefined ? { ruleId } : {}),
    failedAt: optionalText(task.failedAt) ?? "",
    owner: decodePerson(task.owner),
    unowned: task.unowned === true,
    severity: isSeverity(task.severity) ? task.severity : null,
    defaultDueOn: optionalText(task.defaultDueOn),
    dueOn: typeof task.dueOn === "string" ? task.dueOn : null,
    dueReason: optionalText(task.dueReason),
    overdue: task.overdue === true,
    status: task.status,
    closedBy: CLOSURES.find((closure) => closure === task.closedBy) ?? null,
    ...(proofCheckId !== undefined ? { proofCheckId } : {}),
    ...(proofCheckedAt !== undefined ? { proofCheckedAt } : {}),
    ...(closureNote !== undefined ? { closureNote } : {}),
    ...(connectorDisconnected !== undefined ? { connectorDisconnected } : {}),
    ...(connectorDisconnectedAt !== undefined ? { connectorDisconnectedAt } : {}),
    ...(closedConnectorDisconnectedAt !== undefined ? { closedConnectorDisconnectedAt } : {}),
    ...(task.resourcesLeftOutAt !== undefined ? { resourcesLeftOutAt: optionalText(task.resourcesLeftOutAt) } : {}),
    fixDocument: decodeFixDocument(task.fixDocument),
    fixedAt: optionalText(task.fixedAt),
    fixedBy: decodePerson(task.fixedBy),
    selfVerified: task.selfVerified === true,
    openedAutomatically: task.openedAutomatically === true,
    fixerMayVerify: task.fixerMayVerify === true,
    verifiedAt: optionalText(task.verifiedAt),
    verifiedBy: decodePerson(task.verifiedBy),
    vendor: decodeVendorSource(task.vendor),
    ...(task.dataSubjectRequest !== undefined
      ? { dataSubjectRequest: decodeDataSubjectRequestSource(task.dataSubjectRequest) }
      : {}),
    ...(task.controlReview !== undefined
      ? { controlReview: decodeControlReviewSource(task.controlReview) }
      : {}),
    ...(task.findingDetail !== undefined ? { findingDetail: decodeFindingDetail(task.findingDetail) } : {}),
    checkDetail: decodeCheck(task.checkDetail),
    history: decodeHistory(task.history),
  };
}

function taskPath(id: string, action?: string) {
  return `${TASKS_PATH}/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;
}

async function parseJson(response: Response): Promise<unknown> {
  if (!response.ok) {
    throw await readApiError(response);
  }
  return response.json();
}

/** Reads a single remediation task by ID for the signed-in member. */
export async function readRemediationTask(id: string, signal?: AbortSignal): Promise<RemediationTaskRecord> {
  const response = await fetch(taskPath(id), {
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    signal,
  });
  return decodeRemediationTask(await parseJson(response), id);
}

function decodeControlReviewSource(value: unknown): ControlReviewSource | null {
  if (value === null || value === undefined) return null;
  const source = requireRecord(value);
  if (
    typeof source.controlId !== "string"
    || !isProgramRecordId(source.controlId)
    || typeof source.controlRevision !== "number"
    || !Number.isInteger(source.controlRevision)
    || source.controlRevision < 1
    || typeof source.reviewId !== "string"
    || !isProgramRecordId(source.reviewId)
  ) {
    throw new ApiError(500);
  }
  return {
    controlId: source.controlId,
    controlRevision: source.controlRevision,
    reviewId: source.reviewId,
  };
}

/**
 * Uploads a fix document to the task and records it as the fix (initial or replacement).
 * Reusing `requestId` on retry after a refusal reuses the stored document.
 */
export async function recordRemediationFix(
  access: WorkspaceAccess,
  taskId: string,
  upload: { file: File; title: string; classification: Classification; requestId: string },
  signal?: AbortSignal,
): Promise<RemediationTaskRecord> {
  const bytes = await upload.file.arrayBuffer();
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId: upload.requestId,
    title: upload.title,
    classification: upload.classification,
    fileName: upload.file.name,
    sha256: await sha256(bytes),
  });
  const stored = requireRecord(await parseJson(await fetch(`${taskPath(taskId, "documents")}?${params}`, {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": declaredContentType(upload.file) || "application/octet-stream" },
    body: bytes,
    signal,
  })));
  const documentId = requireRecord(stored.document).id;
  const documentVersion = requireRecord(stored.version).version;
  if (!isProgramRecordId(documentId) || typeof documentVersion !== "number") {
    throw new ApiError(500);
  }
  const fixed = await parseJson(await fetch(taskPath(taskId, "fix"), {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      documentId,
      documentVersion,
    }),
    signal,
  }));
  return decodeRemediationTask(fixed, taskId);
}

/** Verifies the fix that was read on a task, closing it; refused when the fix was replaced since. */
export async function verifyRemediationFix(
  access: WorkspaceAccess,
  task: Pick<RemediationTaskRecord, "id" | "fixedAt">,
  signal?: AbortSignal,
): Promise<RemediationTaskRecord> {
  const payload = await parseJson(await fetch(taskPath(task.id, "verify"), {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, expectedFixedAt: task.fixedAt }),
    signal,
  }));
  return decodeRemediationTask(payload, task.id);
}

/** Sends a recorded fix back to the assignee as open with a required reason; history is preserved. */
export async function sendBackRemediationFix(
  access: WorkspaceAccess,
  task: Pick<RemediationTaskRecord, "id" | "fixedAt">,
  reason: string,
  signal?: AbortSignal,
): Promise<RemediationTaskRecord> {
  const payload = await parseJson(await fetch(taskPath(task.id, "send-back"), {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, expectedFixedAt: task.fixedAt, reason }),
    signal,
  }));
  return decodeRemediationTask(payload, task.id);
}

/** Closes a task that supports decision closure with the operator's written note. */
export async function closeRemediationTask(
  access: WorkspaceAccess,
  taskId: string,
  note: string,
  signal?: AbortSignal,
  notRelevant = false,
): Promise<RemediationTaskRecord> {
  const payload = await parseJson(await fetch(taskPath(taskId, "close"), {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      note,
      ...(notRelevant ? { notRelevant: true } : {}),
    }),
    signal,
  }));
  return decodeRemediationTask(payload, taskId);
}

/** Loads remediation tasks linked to an external finding. Returns null when unavailable (404 / non-JSON). */
export async function loadFindingRemediationTasks(
  findingId: string,
  signal?: AbortSignal,
): Promise<RemediationTaskRecord[] | null> {
  const params = new URLSearchParams({ sourceKind: "external_finding", sourceId: findingId });
  const response = await fetch(`${TASKS_PATH}?${params}`, {
    signal,
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
  });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw await readApiError(response);
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) return null;
  const payload: unknown = await response.json();
  if (!isRecord(payload) || !Array.isArray(payload.tasks)) {
    throw new ApiError(500);
  }
  return payload.tasks.map((item) => decodeRemediationTask(item));
}

/** Loads default due dates per severity for assigning a remediation task to an external finding. */
export async function loadFindingDueDates(
  findingId: string,
  signal?: AbortSignal,
): Promise<DueDateDefaults> {
  const params = new URLSearchParams({ sourceKind: "external_finding", sourceId: findingId });
  const payload = await parseJson(await fetch(`${DUE_DATES_PATH}?${params}`, {
    signal,
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
  }));
  if (
    !isRecord(payload)
    || typeof payload.discoveredOn !== "string"
    || typeof payload.today !== "string"
    || !ISO_DAY.test(payload.today)
    || !Array.isArray(payload.defaults)
    || !payload.defaults.every(
      (item) => isRecord(item) && isSeverity(item.severity) && typeof item.dueOn === "string" && ISO_DAY.test(item.dueOn),
    )
  ) {
    throw new ApiError(500);
  }
  return payload as DueDateDefaults;
}

/** Opens or reassigns the remediation task for an external finding. */
export async function assignFindingRemediation(
  access: WorkspaceAccess,
  input: {
    requestId: string;
    findingId: string;
    ownerMemberId: string;
    /** Who owned the open task when it was read, empty for none; anyone else by now makes the server refuse. */
    expectedOwnerMemberId?: string;
    severity?: Severity;
    dueOn?: string;
    dueReason?: string;
  },
  signal?: AbortSignal,
): Promise<RemediationTaskRecord> {
  const { findingId, ...rest } = input;
  const payload = await parseJson(await fetch(TASKS_PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      sourceKind: "external_finding",
      sourceId: findingId,
      ...rest,
    }),
    signal,
  }));
  return decodeRemediationTask(payload);
}
